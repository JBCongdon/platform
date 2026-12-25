package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opentdf/platform/protocol/go/policy"
	attrs "github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/service/internal/access/v2/obligations"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/logger"
)

// ErrPolicyGraphNotLoaded reports a decision requested before the policy graph's first load.
var ErrPolicyGraphNotLoaded = errors.New("access: policy graph not loaded")

// PolicyGraphEngine is a relationship engine whose graph the PolicyGraph maintains.
type PolicyGraphEngine interface {
	plotrelations.Engine
	plotrelations.Syncer
}

// PolicyGraphConfig selects the policy features the graph's decision points evaluate.
type PolicyGraphConfig struct {
	AllowDirectEntitlements   bool
	AllowDynamicValueMappings bool
	NamespacedPolicy          bool
	// RefreshInterval is how often policy is read and its changes committed to the graph.
	RefreshInterval time.Duration
}

// PolicyGraph keeps the whole entitlement policy in the relationship engine as one long-lived
// graph. Policy has no change feed, so the graph polls the policy store, projects every definition,
// and commits only the scopes whose content changed. Each refresh publishes a PolicySnapshot bound
// to the revision it left current; decisions read that revision and never sync.
type PolicyGraph struct {
	logger *logger.Logger
	store  EntitlementPolicyStore
	engine PolicyGraphEngine
	config PolicyGraphConfig

	// mu serializes refreshes and guards synced and reconciled.
	mu sync.Mutex
	// synced holds a fingerprint of each non-empty scope the engine is known to hold.
	synced map[string]string
	// reconciled is false until a complete sync succeeds, and again after any engine failure,
	// when the engine's content is unknown.
	reconciled bool
	// failed is set by decisions that found the engine failing, without waiting on mu.
	failed atomic.Bool

	current atomic.Pointer[PolicySnapshot]
	stale   chan struct{}
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// PolicySnapshot is the policy one graph revision holds, ready to decide with.
type PolicySnapshot struct {
	pdp                           *PolicyDecisionPoint
	obligationsPDP                *obligations.ObligationsPolicyDecisionPoint
	registeredResources           []*policy.RegisteredResource
	registeredResourceValuesByFQN map[string]*policy.RegisteredResourceValue
	// mappingsBySelector indexes active subject mappings by each external selector their
	// condition sets read, as the policy database's selector index does.
	mappingsBySelector map[string][]*policy.SubjectMapping

	// Revision and Digest identify the graph content the snapshot reads.
	Revision uint64
	Digest   string
	// ScopesSent is the number of scopes the refresh that made this snapshot sent to the engine.
	ScopesSent int
	// Changed reports whether that refresh committed a new revision.
	Changed  bool
	LoadedAt time.Time
}

// graphPin binds a decision point to one revision of the maintained graph.
type graphPin struct {
	revision uint64
	digest   string
	// grants and depth per definition FQN: the grant edge types a definition's scopes hold and
	// the path depth its hierarchy needs.
	grants map[string]map[string]*policy.Action
	depth  map[string]int
	// failed tells the graph that the engine no longer serves this revision as expected.
	failed func()
}

// NewPolicyGraph returns a graph that loads policy on first use and then refreshes it every
// RefreshInterval. Loading waits for first use because the policy services it reads may start
// after it, in the same process.
func NewPolicyGraph(
	ctx context.Context,
	log *logger.Logger,
	store EntitlementPolicyStore,
	engine PolicyGraphEngine,
	config PolicyGraphConfig,
) (*PolicyGraph, error) {
	if store == nil || engine == nil {
		return nil, errors.New("access: policy graph requires a policy store and an engine")
	}
	if log == nil {
		var err error
		log, err = logger.NewLogger(defaultFallbackLoggerConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize policy graph logger: %w", err)
		}
	}
	g := &PolicyGraph{
		logger: log,
		store:  store,
		engine: engine,
		config: config,
		synced: make(map[string]string),
		stale:  make(chan struct{}, 1),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	if config.RefreshInterval > 0 {
		go g.run(context.WithoutCancel(ctx))
	} else {
		close(g.done)
	}
	return g, nil
}

// Current returns the newest snapshot, loading the graph first if no load has succeeded yet.
// Snapshots are immutable and safe to share.
func (g *PolicyGraph) Current(ctx context.Context) (*PolicySnapshot, error) {
	if s := g.current.Load(); s != nil {
		return s, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.current.Load(); s != nil {
		return s, nil
	}
	s, err := g.refreshLocked(ctx)
	if err != nil {
		return nil, errors.Join(ErrPolicyGraphNotLoaded, err)
	}
	return s, nil
}

// Stop ends refreshing. The engine is the caller's to close.
func (g *PolicyGraph) Stop() {
	g.once.Do(func() { close(g.stop) })
	<-g.done
}

// Refresh reads policy, commits the scopes whose content changed and publishes a snapshot of the
// revision the engine then holds. With nothing changed, it publishes the current revision again.
func (g *PolicyGraph) Refresh(ctx context.Context) (*PolicySnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refreshLocked(ctx)
}

func (g *PolicyGraph) refreshLocked(ctx context.Context) (*PolicySnapshot, error) {
	snapshot, desired, pin, err := g.load(ctx)
	if err != nil {
		return nil, err
	}

	var send []plotrelations.Scope
	if g.failed.Swap(false) {
		g.reconciled = false
	}
	complete := !g.reconciled
	for _, id := range slices.Sorted(maps.Keys(desired)) {
		if complete || g.synced[id] != desired[id].fingerprint {
			send = append(send, desired[id].scope)
		}
	}
	if !complete {
		for _, id := range slices.Sorted(maps.Keys(g.synced)) {
			if _, ok := desired[id]; !ok {
				send = append(send, plotrelations.Scope{ID: id})
			}
		}
	}

	previous := g.current.Load()
	committed := false
	if len(send) == 0 && previous != nil {
		pin.revision, pin.digest = previous.Revision, previous.Digest
	} else {
		response, err := g.engine.Sync(ctx, send, complete)
		if err != nil {
			g.reconciled = false
			return nil, fmt.Errorf("%w: %w", ErrRelationshipEngine, err)
		}
		pin.revision, pin.digest, committed = response.Revision, response.Digest, response.Changed
		g.synced = make(map[string]string, len(desired))
		for id, scope := range desired {
			g.synced[id] = scope.fingerprint
		}
		g.reconciled = true
	}
	snapshot.pdp.graph = pin
	snapshot.Revision, snapshot.Digest = pin.revision, pin.digest
	snapshot.ScopesSent, snapshot.Changed = len(send), committed
	snapshot.LoadedAt = time.Now()
	g.current.Store(snapshot)
	if len(send) > 0 {
		attrs := []any{
			slog.Uint64("revision", pin.revision),
			slog.String("digest", pin.digest),
			slog.Int("scopes_sent", len(send)),
			slog.Bool("complete", complete),
		}
		if committed {
			g.logger.InfoContext(ctx, "policy graph committed a policy change", attrs...)
		} else {
			g.logger.InfoContext(ctx, "policy graph reconciled; the engine already held this policy", attrs...)
		}
	}
	return snapshot, nil
}

// run refreshes every RefreshInterval, and at once after a decision reports an engine failure.
func (g *PolicyGraph) run(ctx context.Context) {
	defer close(g.done)
	ticker := time.NewTicker(g.config.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-ticker.C:
		case <-g.stale:
		}
		refreshCtx, cancel := context.WithTimeout(ctx, g.config.RefreshInterval)
		if _, err := g.Refresh(refreshCtx); err != nil {
			g.logger.ErrorContext(refreshCtx, "policy graph refresh failed; decisions keep reading the last revision",
				slog.Any("error", err))
		}
		cancel()
	}
}

// markFailed records that the engine failed or no longer serves a published revision, so the next
// refresh, started now, reconciles the engine's whole content.
func (g *PolicyGraph) markFailed() {
	g.failed.Store(true)
	select {
	case g.stale <- struct{}{}:
	default:
	}
}

type desiredScope struct {
	scope       plotrelations.Scope
	fingerprint string
}

// load reads all entitlement policy, builds the decision points and projects every definition.
func (g *PolicyGraph) load(ctx context.Context) (*PolicySnapshot, map[string]desiredScope, *graphPin, error) {
	attributes, err := g.store.ListAllAttributes(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list attributes: %w", err)
	}
	subjectMappings, err := g.store.ListAllSubjectMappings(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list subject mappings: %w", err)
	}
	var dynamicValueMappings []*policy.DynamicValueMapping
	if g.config.AllowDynamicValueMappings {
		dynamicValueMappings, err = g.store.ListAllDynamicValueMappings(ctx)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to list dynamic value mappings: %w", err)
		}
	}
	registeredResources, err := g.store.ListAllRegisteredResources(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list registered resources: %w", err)
	}
	allObligations, err := g.store.ListAllObligations(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list obligations: %w", err)
	}

	pdp, err := NewPolicyDecisionPoint(ctx, g.logger, attributes, subjectMappings, registeredResources,
		g.config.AllowDirectEntitlements, g.config.NamespacedPolicy,
		WithDynamicValueMappings(dynamicValueMappings, g.config.AllowDynamicValueMappings),
		WithRelationshipEngine(g.engine))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create policy decision point: %w", err)
	}
	registeredResourceValuesByFQN, err := buildRegisteredResourceValuesByFQN(registeredResources, g.config.NamespacedPolicy)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to index registered resources: %w", err)
	}
	obligationsPDP, err := obligations.NewObligationsPolicyDecisionPoint(ctx, g.logger,
		make(map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue),
		registeredResourceValuesByFQN, allObligations)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create obligations policy decision point: %w", err)
	}

	desired, pin := pdp.projectGraph()
	pin.failed = g.markFailed
	return &PolicySnapshot{
		pdp:                           pdp,
		obligationsPDP:                obligationsPDP,
		registeredResources:           registeredResources,
		registeredResourceValuesByFQN: registeredResourceValuesByFQN,
		mappingsBySelector:            pdp.mappingsBySelector(),
	}, desired, pin, nil
}

// projectGraph projects every definition into the scopes a maintained graph holds, and records the
// grant edge types and depth each definition's queries need. Empty scopes are left out: a scope the
// graph does not hold and an empty one read the same.
func (p *PolicyDecisionPoint) projectGraph() (map[string]desiredScope, *graphPin) {
	carried := make(map[string][]string)
	all := make(map[string]bool, len(p.allEntitleableAttributesByValueFQN))
	for _, fqn := range slices.Sorted(maps.Keys(p.allEntitleableAttributesByValueFQN)) {
		all[fqn] = true
		definitionFQN := p.allEntitleableAttributesByValueFQN[fqn].GetAttribute().GetFqn()
		carried[definitionFQN] = append(carried[definitionFQN], fqn)
	}
	pin := &graphPin{
		grants: make(map[string]map[string]*policy.Action, len(p.allAttributesByDefinitionFQN)),
		depth:  make(map[string]int, len(p.allAttributesByDefinitionFQN)),
	}
	desired := make(map[string]desiredScope)
	for _, definitionFQN := range slices.Sorted(maps.Keys(p.allAttributesByDefinitionFQN)) {
		definition := p.allAttributesByDefinitionFQN[definitionFQN]
		if definition == nil {
			continue
		}
		grants := make(map[string]*policy.Action)
		depth := relationBaseDepth
		for _, projected := range p.projectDefinition(definition, carried[definitionFQN], all) {
			maps.Copy(grants, projected.grants)
			depth = max(depth, projected.depth)
			if len(projected.scope.Nodes) == 0 && len(projected.scope.Edges) == 0 {
				continue
			}
			scope := canonicalScope(projected.scope)
			desired[scope.ID] = desiredScope{scope: scope, fingerprint: scopeFingerprint(scope)}
		}
		pin.grants[definitionFQN] = grants
		pin.depth[definitionFQN] = min(depth, relationMaxDepth)
	}
	return desired, pin
}

// mappingsBySelector indexes the subject mappings on active values of active definitions by the
// external selectors their condition sets read.
func (p *PolicyDecisionPoint) mappingsBySelector() map[string][]*policy.SubjectMapping {
	index := make(map[string][]*policy.SubjectMapping)
	for _, fqn := range slices.Sorted(maps.Keys(p.allEntitleableAttributesByValueFQN)) {
		for _, sm := range p.allEntitleableAttributesByValueFQN[fqn].GetValue().GetSubjectMappings() {
			if active := sm.GetAttributeValue().GetActive(); active != nil && !active.GetValue() {
				continue
			}
			selectors := make(map[string]bool)
			for _, set := range sm.GetSubjectConditionSet().GetSubjectSets() {
				for _, group := range set.GetConditionGroups() {
					for _, condition := range group.GetConditions() {
						if selector := condition.GetSubjectExternalSelectorValue(); selector != "" {
							selectors[selector] = true
						}
					}
				}
			}
			for selector := range selectors {
				index[selector] = append(index[selector], sm)
			}
		}
	}
	return index
}

// matchSubjectMappings returns the mappings whose condition sets read any of the selectors, each
// once, as the policy database's MatchSubjectMappings does.
func (s *PolicySnapshot) matchSubjectMappings(selectors []string) []*policy.SubjectMapping {
	seen := make(map[*policy.SubjectMapping]bool)
	var matched []*policy.SubjectMapping
	for _, selector := range selectors {
		for _, sm := range s.mappingsBySelector[selector] {
			if !seen[sm] {
				seen[sm] = true
				matched = append(matched, sm)
			}
		}
	}
	return matched
}

// definitionsNeed unions the grant edge types and depth the definitions' queries need.
func (pin *graphPin) definitionsNeed(definitions []*policy.Attribute) (map[string]*policy.Action, int) {
	grants := make(map[string]*policy.Action)
	depth := relationBaseDepth
	for _, definition := range definitions {
		maps.Copy(grants, pin.grants[definition.GetFqn()])
		depth = max(depth, pin.depth[definition.GetFqn()])
	}
	return grants, depth
}

// reach runs every query at the pinned revision and checks the engine still holds the content the
// pin was taken from. Any failure fails the decision closed and tells the graph to reconcile.
func (pin *graphPin) reach(
	ctx context.Context,
	engine plotrelations.Engine,
	requests []plotrelations.ReachRequest,
) ([]*plotrelations.ReachResponse, uint64, string, error) {
	responses := make([]*plotrelations.ReachResponse, len(requests))
	for i, request := range requests {
		at := pin.revision
		request.At = &at
		response, err := reachChecked(ctx, engine, request)
		if err == nil && (response.Revision != pin.revision || response.Digest != pin.digest) {
			err = fmt.Errorf("%w: revision %d reads digest %s, the policy graph published %s",
				ErrRelationshipEngine, response.Revision, response.Digest, pin.digest)
		}
		if err != nil {
			if pin.failed != nil {
				pin.failed()
			}
			return nil, 0, "", err
		}
		responses[i] = response
	}
	return responses, pin.revision, pin.digest, nil
}

// canonicalScope orders a scope's nodes and edges so equal content has one encoding.
func canonicalScope(scope plotrelations.Scope) plotrelations.Scope {
	nodes := slices.Clone(scope.Nodes)
	slices.SortFunc(nodes, func(a, b plotrelations.Node) int {
		return strings.Compare(a.ID+"\x00"+a.Label, b.ID+"\x00"+b.Label)
	})
	edges := slices.Clone(scope.Edges)
	slices.SortFunc(edges, func(a, b plotrelations.Edge) int {
		return strings.Compare(a.Source+"\x00"+a.Type+"\x00"+a.Target, b.Source+"\x00"+b.Type+"\x00"+b.Target)
	})
	return plotrelations.Scope{ID: scope.ID, Nodes: nodes, Edges: slices.Compact(edges)}
}

func scopeFingerprint(scope plotrelations.Scope) string {
	h := sha256.New()
	for _, n := range scope.Nodes {
		fmt.Fprintf(h, "n\x00%s\x00%s\x00", n.ID, n.Label)
	}
	for _, e := range scope.Edges {
		fmt.Fprintf(h, "e\x00%s\x00%s\x00%s\x00", e.Source, e.Type, e.Target)
	}
	return hex.EncodeToString(h.Sum(nil))
}
