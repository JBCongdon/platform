package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/opentdf/platform/lib/flattening"
	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	attrs "github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/internal/subjectmappingbuiltin"
	"github.com/opentdf/platform/service/logger"
	"google.golang.org/protobuf/proto"
)

// Relationship projection vocabulary. Plot stores these as opaque strings; the
// meaning of a path is decided here, by the attribute rules.
const (
	relationEngineName = "plot"

	relationEdgeMatched   = "matched"   // entity -> subject mapping (request overlay only)
	relationEdgeDominates = "dominates" // hierarchy value -> next lower value
	relationGrantPrefix   = "grants:"   // subject mapping or entity -> attribute value, per action

	relationScopePrefix   = "definition:"      // scope of a hierarchy definition
	relationValueScope    = "attribute-value:" // scope of one value of any other rule
	relationValuePrefix   = "value:"
	relationMappingPrefix = "subject-mapping:"
	relationEntityPrefix  = "entity:"
	// A registered resource value acting as a subject, and its grant nodes.
	relationRegisteredPrefix = "registered-resource:"

	// Base path length entity -> subject mapping -> value, before hierarchy hops.
	relationBaseDepth = 2
	relationMaxDepth  = 64
)

// ErrRelationshipEngine reports a decision that could not be evaluated because the relationship
// engine failed. Decisions fail closed: the request errors instead of permitting.
var ErrRelationshipEngine = errors.New("access: relationship engine failed")

// RelationEvidence records which relationship graph revision answered a resource decision and the
// paths that entitled each resource attribute value. Paths are evidence; the attribute rule decides.
type RelationEvidence struct {
	Engine   string         `json:"engine"`
	Revision uint64         `json:"revision"`
	Digest   string         `json:"digest"`
	Paths    []RelationPath `json:"paths,omitempty"`
}

// RelationPath is the shortest entitling path to one attribute value.
type RelationPath struct {
	AttributeValueFQN string               `json:"attribute_value"`
	Steps             []plotrelations.Step `json:"steps"`
}

// WithRelationshipEngine makes attribute rules read entitlement from the engine's relationship
// paths instead of an in-process entitlements map, for decisions and entitlement listings, with
// entities or registered resource values as subjects. Subject conditions are still evaluated in Go.
func WithRelationshipEngine(engine plotrelations.Engine) PDPOption {
	return func(o *pdpOptions) {
		o.relations = engine
	}
}

// entitlementReach answers whether the requested action is entitled on an attribute value for the
// namespace that the value's definition requires. For hierarchy values, reachable means entitled at
// that value or a hierarchically higher one.
type entitlementReach interface {
	reachable(valueFQN, requiredNamespaceFQN string) bool
}

type projectedScope struct {
	scope  plotrelations.Scope
	grants map[string]*policy.Action // grant edge type -> representative action
	depth  int
}

type relationReach struct {
	revision uint64
	digest   string
	paths    map[string]map[string][]plotrelations.Step // namespace FQN -> value FQN -> path
}

func (r *relationReach) reachable(valueFQN, requiredNamespaceFQN string) bool {
	return r.paths[requiredNamespaceFQN][valueFQN] != nil
}

func (r *relationReach) evidence(requiredNamespace func(string) string, valueFQNs []string) *RelationEvidence {
	evidence := &RelationEvidence{Engine: relationEngineName, Revision: r.revision, Digest: r.digest}
	for _, fqn := range valueFQNs {
		if steps := r.paths[requiredNamespace(fqn)][fqn]; steps != nil {
			evidence.Paths = append(evidence.Paths, RelationPath{AttributeValueFQN: fqn, Steps: steps})
		}
	}
	return evidence
}

func validRule(rule policy.AttributeRuleTypeEnum) bool {
	switch rule {
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY:
		return true
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED:
		return false
	default:
		return false
	}
}

// relationRule applies an attribute definition rule to relationship reachability.
func relationRule(
	reach entitlementReach,
	action *policy.Action,
	resourceValueFQNs []string,
	definition *policy.Attribute,
	requiredNamespaceFQN string,
) []EntitlementFailure {
	if len(resourceValueFQNs) == 0 {
		return nil
	}
	failures := make([]EntitlementFailure, 0, len(resourceValueFQNs))
	for _, fqn := range resourceValueFQNs {
		if !reach.reachable(fqn, requiredNamespaceFQN) {
			failures = append(failures, EntitlementFailure{AttributeValueFQN: fqn, ActionName: action.GetName()})
		}
	}

	switch definition.GetRule() {
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF:
		if len(failures) < len(resourceValueFQNs) {
			return nil
		}
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY:
		// Dominance edges make the highest resource value reachable exactly when some value at or
		// above it is entitled. Without an indexed resource value, any entitled definition value
		// satisfies the rule, as in hierarchyRule.
		highest := ""
		for _, value := range definition.GetValues() {
			if slices.Contains(resourceValueFQNs, value.GetFqn()) {
				highest = value.GetFqn()
				break
			}
		}
		if highest != "" && reach.reachable(highest, requiredNamespaceFQN) {
			return nil
		}
		if highest == "" && slices.ContainsFunc(definition.GetValues(), func(value *policy.Value) bool {
			return reach.reachable(value.GetFqn(), requiredNamespaceFQN)
		}) {
			return nil
		}
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED:
	}
	return failures
}

// grantEdgeType names the grant edge for one exact action identity, so that action matching can be
// decided here by isRequestedActionMatch and expressed to Plot as a set of allowed edge types.
func grantEdgeType(action *policy.Action) string {
	var b strings.Builder
	b.WriteString(relationGrantPrefix)
	b.WriteString(strings.TrimSpace(action.GetName()))
	if id := action.GetId(); id != "" {
		b.WriteString(";id=")
		b.WriteString(id)
	}
	if ns := action.GetNamespace(); ns != nil && (ns.GetId() != "" || ns.GetFqn() != "") {
		b.WriteString(";ns=")
		b.WriteString(ns.GetId())
		b.WriteString("@")
		b.WriteString(ns.GetFqn())
	}
	return b.String()
}

// subjectMappingNode names a subject mapping's node. It is qualified by the mapped value so that a
// mapping moved to another definition never collides with the node its old scope still owns.
func subjectMappingNode(valueFQN string, index int, sm *policy.SubjectMapping) string {
	if id := sm.GetId(); id != "" {
		return relationMappingPrefix + id + "@" + valueFQN
	}
	return fmt.Sprintf("%s#%d@%s", relationMappingPrefix, index, valueFQN)
}

// registeredGrant is one action a registered resource value holds on an attribute value.
type registeredGrant struct {
	subjectFQN string
	action     *policy.Action
}

// registeredResourceNode names the node through which a registered resource value, acting as a
// subject, holds grants on one attribute value. Like a subject mapping node it lives in the
// definition's scope; only the subject's matched edge to it is request data.
func registeredResourceNode(subjectFQN, valueFQN string) string {
	return relationRegisteredPrefix + subjectFQN + "@" + valueFQN
}

// indexRegisteredGrants inverts registered resource values into grants per attribute value, so a
// definition projection can include them. Every lookup key (including legacy FQNs) is a subject.
func indexRegisteredGrants(byFQN map[string]*policy.RegisteredResourceValue) map[string][]registeredGrant {
	index := make(map[string][]registeredGrant)
	for _, subjectFQN := range slices.Sorted(maps.Keys(byFQN)) {
		for _, aav := range byFQN[subjectFQN].GetActionAttributeValues() {
			valueFQN := aav.GetAttributeValue().GetFqn()
			index[valueFQN] = append(index[valueFQN], registeredGrant{subjectFQN: subjectFQN, action: aav.GetAction()})
		}
	}
	return index
}

// scopeBuilder accumulates one Plot scope.
type scopeBuilder struct {
	projectedScope
	seen map[string]bool
}

func newScopeBuilder(id string) *scopeBuilder {
	return &scopeBuilder{
		projectedScope: projectedScope{
			scope:  plotrelations.Scope{ID: id},
			grants: make(map[string]*policy.Action),
			depth:  relationBaseDepth,
		},
		seen: make(map[string]bool),
	}
}

func (b *scopeBuilder) node(id, label string) {
	if !b.seen[id] {
		b.seen[id] = true
		b.scope.Nodes = append(b.scope.Nodes, plotrelations.Node{ID: id, Label: label})
	}
}

func (b *scopeBuilder) grant(source, target string, action *policy.Action) {
	grant := grantEdgeType(action)
	b.grants[grant] = action
	b.scope.Edges = append(b.scope.Edges, plotrelations.Edge{Source: source, Type: grant, Target: target})
}

// projectValue adds one attribute value, its subject mappings and its registered resource grants.
// Subject condition sets stay in Go: they are predicates over entity claims, not relationships.
func (p *PolicyDecisionPoint) projectValue(b *scopeBuilder, valueFQN string) {
	valueNode := relationValuePrefix + valueFQN
	b.node(valueNode, "attribute-value")
	for index, sm := range p.allEntitleableAttributesByValueFQN[valueFQN].GetValue().GetSubjectMappings() {
		mappingNode := subjectMappingNode(valueFQN, index, sm)
		b.node(mappingNode, "subject-mapping")
		for _, action := range sm.GetActions() {
			b.grant(mappingNode, valueNode, action)
		}
	}
	for _, rg := range p.registeredGrants[valueFQN] {
		node := registeredResourceNode(rg.subjectFQN, valueFQN)
		b.node(node, "registered-resource")
		b.grant(node, valueNode, rg.action)
	}
}

// projectDefinition projects one attribute definition into the Plot scopes that hold it.
//
// A hierarchy is one scope, because its dominance edges join its values and Plot keeps every edge
// inside one scope; policy reads always return a hierarchy with all of its values. Any other rule
// is one scope per value. A request-scoped PDP knows only the values the request names, so a
// definition-wide scope would be rewritten with a different subset by each request, and the
// revision would move without any policy change. A value scope is complete whenever it is
// projected, so the graph changes only when policy does.
//
// Value scopes are synced only for the values the queries target. The others are left as they
// are: no query reads them, and each is synced afresh whenever one does. A decision therefore
// costs the same with thousands of values in a definition as with a handful.
//
// The scopes of the other layout are sent empty, which releases their nodes if the definition's
// rule changed and costs nothing otherwise. Values carried by the request but missing from the
// definition's value list (a subject mapping on an unlisted value) are included.
func (p *PolicyDecisionPoint) projectDefinition(
	definition *policy.Attribute,
	carried []string,
	targets map[string]bool,
) []projectedScope {
	hierarchy := definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY
	ordered := definition.GetValues()
	listed := make(map[string]bool, len(ordered))
	var valueFQNs []string
	for _, value := range ordered {
		listed[value.GetFqn()] = true
		if hierarchy || targets[value.GetFqn()] {
			valueFQNs = append(valueFQNs, value.GetFqn())
		}
	}
	for _, fqn := range carried {
		if !listed[fqn] && (hierarchy || targets[fqn]) {
			valueFQNs = append(valueFQNs, fqn)
		}
	}

	if !hierarchy {
		scopes := make([]projectedScope, 0, len(valueFQNs)+1)
		scopes = append(scopes, newScopeBuilder(relationScopePrefix+definition.GetFqn()).projectedScope)
		for _, valueFQN := range valueFQNs {
			b := newScopeBuilder(relationValueScope + valueFQN)
			p.projectValue(b, valueFQN)
			scopes = append(scopes, b.projectedScope)
		}
		return scopes
	}

	b := newScopeBuilder(relationScopePrefix + definition.GetFqn())
	for i := 1; i < len(ordered); i++ {
		b.scope.Edges = append(b.scope.Edges, plotrelations.Edge{
			Source: relationValuePrefix + ordered[i-1].GetFqn(),
			Type:   relationEdgeDominates,
			Target: relationValuePrefix + ordered[i].GetFqn(),
		})
	}
	b.depth = relationBaseDepth + max(len(ordered)-1, 0)
	scopes := make([]projectedScope, 0, len(valueFQNs)+1)
	for _, valueFQN := range valueFQNs {
		p.projectValue(b, valueFQN)
		scopes = append(scopes, newScopeBuilder(relationValueScope+valueFQN).projectedScope)
	}
	return append(scopes, b.projectedScope)
}

// projectScopes projects each definition once for queries that target the given values, returning
// the scopes to sync, every grant edge type they contain and the path depth their hierarchies need.
func (p *PolicyDecisionPoint) projectScopes(
	definitions []*policy.Attribute,
	requested map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	targets []string,
) ([]plotrelations.Scope, map[string]*policy.Action, int) {
	targeted := make(map[string]bool, len(targets))
	for _, fqn := range targets {
		targeted[fqn] = true
	}
	// The values the request carries, grouped by definition once rather than once per definition.
	carried := make(map[string][]string)
	for _, fqn := range slices.Sorted(maps.Keys(requested)) {
		definitionFQN := requested[fqn].GetAttribute().GetFqn()
		carried[definitionFQN] = append(carried[definitionFQN], fqn)
	}
	grants := make(map[string]*policy.Action)
	depth := relationBaseDepth
	projected := make(map[string]bool)
	var sync []plotrelations.Scope
	for _, definition := range definitions {
		if definition == nil || projected[definition.GetFqn()] {
			continue
		}
		projected[definition.GetFqn()] = true
		for _, scope := range p.projectDefinition(definition, carried[definition.GetFqn()], targeted) {
			sync = append(sync, scope.scope)
			maps.Copy(grants, scope.grants)
			depth = max(depth, scope.depth)
		}
	}
	slices.SortFunc(sync, func(a, b plotrelations.Scope) int { return strings.Compare(a.ID, b.ID) })
	return sync, grants, min(depth, relationMaxDepth)
}

// relationSubject is who a query reaches from: its node, the projected grant nodes it satisfies
// (matched subject mappings, or its own registered resource grants) and grants that exist only for
// this request (direct and dynamic entitlements, or caller-supplied subject mappings).
type relationSubject struct {
	node    string
	matched []string
	direct  map[string][]*policy.Action
	// values holds every value a matched or direct mapping is on.
	values map[string]bool
}

func (s relationSubject) empty() bool {
	return len(s.matched) == 0 && len(s.direct) == 0
}

// overlay returns the subject's request-only edges and the grant edge types they introduce.
func (s relationSubject) overlay() ([]plotrelations.Edge, map[string]*policy.Action) {
	edges := make([]plotrelations.Edge, 0, len(s.matched)+len(s.direct))
	for _, node := range s.matched {
		edges = append(edges, plotrelations.Edge{Source: s.node, Type: relationEdgeMatched, Target: node})
	}
	grants := make(map[string]*policy.Action)
	for _, fqn := range slices.Sorted(maps.Keys(s.direct)) {
		for _, a := range s.direct[fqn] {
			grant := grantEdgeType(a)
			grants[grant] = a
			edges = append(edges, plotrelations.Edge{Source: s.node, Type: grant, Target: relationValuePrefix + fqn})
		}
	}
	return edges, grants
}

// entitySubject evaluates subject condition sets against the entity, exactly as
// EvaluateSubjectMappingsWithActions does. A matching mapping that the projection holds becomes a
// matched edge; one it does not hold (a caller-supplied mapping) becomes a request-only grant.
func (p *PolicyDecisionPoint) entitySubject(
	candidates map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	entityRepresentation *entityresolutionV2.EntityRepresentation,
	skipValue func(string) bool,
) (relationSubject, error) {
	subject := relationSubject{
		node:   relationEntityPrefix + entityRepresentation.GetOriginalId(),
		direct: make(map[string][]*policy.Action),
		values: make(map[string]bool),
	}
	valueFQNs := slices.Sorted(maps.Keys(candidates))
	matched := make(map[string]bool)
	for _, entity := range entityRepresentation.GetAdditionalProps() {
		flattened, err := flattening.Flatten(entity.AsMap())
		if err != nil {
			return subject, fmt.Errorf("failure to flatten entity for relationship evaluation: %w", err)
		}
		for _, valueFQN := range valueFQNs {
			if skipValue != nil && skipValue(valueFQN) {
				continue
			}
			for index, sm := range candidates[valueFQN].GetValue().GetSubjectMappings() {
				key := fmt.Sprintf("%s#%d", valueFQN, index)
				if matched[key] {
					continue
				}
				ok, err := subjectSetsMatch(sm, flattened)
				if err != nil {
					return subject, err
				}
				if !ok {
					continue
				}
				matched[key] = true
				subject.values[valueFQN] = true
				if node, projected := p.projectedMappingNode(valueFQN, sm); projected {
					subject.matched = append(subject.matched, node)
				} else {
					subject.direct[valueFQN] = append(subject.direct[valueFQN], sm.GetActions()...)
				}
			}
		}
	}
	return subject, nil
}

func subjectSetsMatch(sm *policy.SubjectMapping, flattened flattening.Flattened) (bool, error) {
	for _, subjectSet := range sm.GetSubjectConditionSet().GetSubjectSets() {
		result, err := subjectmappingbuiltin.EvaluateSubjectSet(subjectSet, flattened)
		if err != nil {
			return false, err
		}
		if !result {
			return false, nil
		}
	}
	return true, nil
}

// projectedMappingNode finds the node the projection gives a subject mapping on a value.
func (p *PolicyDecisionPoint) projectedMappingNode(valueFQN string, sm *policy.SubjectMapping) (string, bool) {
	for index, candidate := range p.allEntitleableAttributesByValueFQN[valueFQN].GetValue().GetSubjectMappings() {
		if candidate == sm || (sm.GetId() != "" && candidate.GetId() == sm.GetId()) || proto.Equal(candidate, sm) {
			return subjectMappingNode(valueFQN, index, candidate), true
		}
	}
	return "", false
}

// registeredSubject is a registered resource value acting as a subject: it reaches its own grant
// nodes, except on deactivated values, which are dropped as in the in-process path. A grant on a
// value whose definition is not in policy has no scope to live in, so it is a request-only grant.
func (p *PolicyDecisionPoint) registeredSubject(ctx context.Context, subjectFQN string, value *policy.RegisteredResourceValue) relationSubject {
	subject := relationSubject{
		node:   relationEntityPrefix + relationRegisteredPrefix + subjectFQN,
		direct: make(map[string][]*policy.Action),
	}
	for _, aav := range value.GetActionAttributeValues() {
		valueFQN := aav.GetAttributeValue().GetFqn()
		if p.isDeactivatedValueFQN(ctx, valueFQN) {
			continue
		}
		if p.definitionOf(valueFQN, nil) == nil {
			subject.direct[valueFQN] = append(subject.direct[valueFQN], aav.GetAction())
			continue
		}
		node := registeredResourceNode(subjectFQN, valueFQN)
		if !slices.Contains(subject.matched, node) {
			subject.matched = append(subject.matched, node)
		}
	}
	return subject
}

// relationScopes returns what queries over the definitions need: the scopes to sync first, the
// grant edge types the definitions hold and the path depth their hierarchies need. A PDP that reads
// a maintained graph syncs nothing; the graph already holds every definition.
func (p *PolicyDecisionPoint) relationScopes(
	definitions []*policy.Attribute,
	requested map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	targets []string,
) ([]plotrelations.Scope, map[string]*policy.Action, int) {
	if p.graph == nil {
		return p.projectScopes(definitions, requested, targets)
	}
	grants, depth := p.graph.definitionsNeed(definitions)
	return nil, grants, depth
}

// reachPinned runs queries that must read one revision. With a maintained graph every query reads
// the PDP's revision. Otherwise the first syncs and the rest read its revision; when the engine
// can, it holds the engine for all of them, so concurrent decisions cannot move the revision in
// between and turn the pinned reads into reads of history.
func (p *PolicyDecisionPoint) reachPinned(
	ctx context.Context,
	sync []plotrelations.Scope,
	requests []plotrelations.ReachRequest,
) ([]*plotrelations.ReachResponse, uint64, string, error) {
	if p.graph != nil {
		return p.graph.reach(ctx, p.relations, requests)
	}
	pinner, ok := p.relations.(plotrelations.Pinner)
	if !ok || len(requests) < 2 {
		return reachSequence(ctx, p.relations, sync, requests)
	}
	var (
		responses []*plotrelations.ReachResponse
		revision  uint64
		digest    string
	)
	err := pinner.Pinned(ctx, func(engine plotrelations.Engine) error {
		var err error
		responses, revision, digest, err = reachSequence(ctx, engine, sync, requests)
		return err
	})
	return responses, revision, digest, err
}

func reachSequence(
	ctx context.Context,
	engine plotrelations.Engine,
	sync []plotrelations.Scope,
	requests []plotrelations.ReachRequest,
) ([]*plotrelations.ReachResponse, uint64, string, error) {
	responses := make([]*plotrelations.ReachResponse, len(requests))
	var revision uint64
	var digest string
	for i, request := range requests {
		if i == 0 {
			request.Sync = sync
		} else {
			pinned := revision
			request.At = &pinned
		}
		response, err := reachChecked(ctx, engine, request)
		if err != nil {
			return nil, 0, "", err
		}
		revision, digest = response.Revision, response.Digest
		responses[i] = response
	}
	return responses, revision, digest, nil
}

// reachChecked sends one reach request and checks that the answer covers its targets in order.
func reachChecked(ctx context.Context, engine plotrelations.Engine, request plotrelations.ReachRequest) (*plotrelations.ReachResponse, error) {
	response, err := engine.Reach(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRelationshipEngine, err)
	}
	if len(response.Results) != len(request.Targets) {
		return nil, fmt.Errorf("%w: %d results for %d targets", ErrRelationshipEngine, len(response.Results), len(request.Targets))
	}
	for j, result := range response.Results {
		if result.Target != request.Targets[j] {
			return nil, fmt.Errorf("%w: result %q for target %q", ErrRelationshipEngine, result.Target, request.Targets[j])
		}
	}
	return response, nil
}

func valueNodes(fqns []string) []string {
	nodes := make([]string, len(fqns))
	for i, fqn := range fqns {
		nodes[i] = relationValuePrefix + fqn
	}
	return nodes
}

// reachRelations asks Plot which decisionable attribute values the subject can reach for the
// action, once per required namespace, syncing the definition scopes the answer depends on.
func (p *PolicyDecisionPoint) reachRelations(
	ctx context.Context,
	l *logger.Logger,
	subject relationSubject,
	action *policy.Action,
	decisionable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
) (*relationReach, error) {
	overlay, grants := subject.overlay()

	// Group targets by the namespace each definition requires for action matching.
	targetsByNamespace := make(map[string][]string)
	definitions := make([]*policy.Attribute, 0, len(decisionable))
	for fqn, attributeAndValue := range decisionable {
		definition := attributeAndValue.GetAttribute()
		definitions = append(definitions, definition)
		namespaceFQN := definition.GetNamespace().GetFqn()
		targetsByNamespace[namespaceFQN] = append(targetsByNamespace[namespaceFQN], fqn)
		if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			for _, value := range definition.GetValues() {
				targetsByNamespace[namespaceFQN] = append(targetsByNamespace[namespaceFQN], value.GetFqn())
			}
		}
	}
	var allTargets []string
	for _, fqns := range targetsByNamespace {
		allTargets = append(allTargets, fqns...)
	}
	sync, projectedGrants, depth := p.relationScopes(definitions, decisionable, allTargets)
	maps.Copy(grants, projectedGrants)

	namespaces := slices.Sorted(maps.Keys(targetsByNamespace))
	targets := make([][]string, len(namespaces))
	requests := make([]plotrelations.ReachRequest, len(namespaces))
	for i, namespaceFQN := range namespaces {
		edgeTypes := []string{relationEdgeMatched, relationEdgeDominates}
		for grant, candidate := range grants {
			if isRequestedActionMatch(ctx, l, action, namespaceFQN, candidate, p.namespacedPolicy) {
				edgeTypes = append(edgeTypes, grant)
			}
		}
		slices.Sort(edgeTypes)
		targets[i] = slices.Compact(slices.Sorted(slices.Values(targetsByNamespace[namespaceFQN])))
		requests[i] = plotrelations.ReachRequest{
			Sources:   []string{subject.node},
			Overlay:   overlay,
			EdgeTypes: edgeTypes,
			Targets:   valueNodes(targets[i]),
			MaxDepth:  depth,
		}
	}
	responses, revision, digest, err := p.reachPinned(ctx, sync, requests)
	if err != nil {
		return nil, err
	}

	reach := &relationReach{revision: revision, digest: digest, paths: make(map[string]map[string][]plotrelations.Step)}
	for i, namespaceFQN := range namespaces {
		byValue := make(map[string][]plotrelations.Step, len(targets[i]))
		for j, result := range responses[i].Results {
			if result.Path != nil {
				byValue[targets[i][j]] = result.Path
			}
		}
		reach.paths[namespaceFQN] = byValue
	}
	l.DebugContext(ctx, "relationship engine answered",
		slog.String("engine", relationEngineName),
		slog.Uint64("revision", reach.revision),
		slog.String("digest", reach.digest),
		slog.Int("matched", len(subject.matched)),
	)
	return reach, nil
}

// reachEntitlements lists every action the subject holds on the target values: one query per grant
// edge type, all reading one revision. With comprehensive hierarchy, dominance edges carry each
// grant to the values below it, as populateLowerValuesIfHierarchy does in process.
func (p *PolicyDecisionPoint) reachEntitlements(
	ctx context.Context,
	l *logger.Logger,
	subject relationSubject,
	requested map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	definitions []*policy.Attribute,
	targetFQNs []string,
	comprehensive bool,
) (map[string][]*policy.Action, error) {
	entitled := make(map[string][]*policy.Action)
	if subject.empty() || len(targetFQNs) == 0 {
		return entitled, nil
	}
	overlay, grants := subject.overlay()
	sync, projectedGrants, depth := p.relationScopes(definitions, requested, targetFQNs)
	maps.Copy(grants, projectedGrants)

	targets := valueNodes(targetFQNs)
	grantTypes := slices.Sorted(maps.Keys(grants))
	requests := make([]plotrelations.ReachRequest, len(grantTypes))
	for i, grant := range grantTypes {
		edgeTypes := []string{relationEdgeMatched, grant}
		if comprehensive {
			edgeTypes = append(edgeTypes, relationEdgeDominates)
		}
		slices.Sort(edgeTypes)
		requests[i] = plotrelations.ReachRequest{
			Sources:   []string{subject.node},
			Overlay:   overlay,
			EdgeTypes: edgeTypes,
			Targets:   targets,
			MaxDepth:  depth,
		}
	}
	responses, revision, digest, err := p.reachPinned(ctx, sync, requests)
	if err != nil {
		return nil, err
	}
	for i, grant := range grantTypes {
		action := grants[grant]
		for j, result := range responses[i].Results {
			if result.Path == nil {
				continue
			}
			fqn := targetFQNs[j]
			if !slices.ContainsFunc(entitled[fqn], func(a *policy.Action) bool { return a.GetName() == action.GetName() }) {
				entitled[fqn] = append(entitled[fqn], action)
			}
		}
	}
	l.DebugContext(ctx, "relationship engine listed entitlements",
		slog.String("engine", relationEngineName),
		slog.Uint64("revision", revision),
		slog.String("digest", digest),
		slog.Int("grant_types", len(grantTypes)),
	)
	return entitled, nil
}

// entitlementTargets lists the values an entitlement listing can return: the requested values and,
// with comprehensive hierarchy, every value of their hierarchy definitions.
func entitlementTargets(definitions []*policy.Attribute, requested []string, comprehensive bool) []string {
	targets := slices.Clone(requested)
	if comprehensive {
		for _, definition := range definitions {
			if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
				for _, value := range definition.GetValues() {
					targets = append(targets, value.GetFqn())
				}
			}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(targets)))
}

// reachableTargets narrows a listing's targets to the values a path from the subject can reach:
// hierarchy values, which dominance joins, and the values the subject's own mappings are on. Any
// other value's scope holds only its own mappings, so no path reaches it. Listing over thousands
// of values then costs what the subject holds rather than what policy holds.
func reachableTargets(targets []string, hierarchyValues map[string]bool, subject relationSubject) []string {
	return slices.DeleteFunc(slices.Clone(targets), func(fqn string) bool {
		return !hierarchyValues[fqn] && !subject.values[fqn]
	})
}

// definitionsOf returns the policy definition of each value, preferring the PDP's copy.
func (p *PolicyDecisionPoint) definitionsOf(valueFQNs []string, requested map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue) []*policy.Attribute {
	seen := make(map[string]bool)
	definitions := make([]*policy.Attribute, 0)
	for _, fqn := range valueFQNs {
		definition := p.definitionOf(fqn, requested)
		if definition != nil && !seen[definition.GetFqn()] {
			seen[definition.GetFqn()] = true
			definitions = append(definitions, definition)
		}
	}
	return definitions
}

// definitionOf finds a value's definition, preferring the PDP's copy; nil when policy lacks it.
func (p *PolicyDecisionPoint) definitionOf(valueFQN string, requested map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue) *policy.Attribute {
	definition := requested[valueFQN].GetAttribute()
	if definition == nil {
		definition = p.allEntitleableAttributesByValueFQN[valueFQN].GetAttribute()
	}
	if definition == nil {
		definition, _ = getDefinition(valueFQN, p.allAttributesByDefinitionFQN)
	}
	if canonical, ok := p.allAttributesByDefinitionFQN[definition.GetFqn()]; ok {
		return canonical
	}
	return definition
}

// entitlementsList converts reached actions to the response shape, dropping deactivated values.
func (p *PolicyDecisionPoint) entitlementsList(ctx context.Context, entitled map[string][]*policy.Action) map[string]*authz.EntityEntitlements_ActionsList {
	out := make(map[string]*authz.EntityEntitlements_ActionsList, len(entitled))
	for fqn, actions := range entitled {
		if p.isDeactivatedValueFQN(ctx, fqn) {
			continue
		}
		out[fqn] = &authz.EntityEntitlements_ActionsList{Actions: actions}
	}
	return out
}

// getEntitlementsViaRelations lists each entity's entitlements from relationship paths.
func (p *PolicyDecisionPoint) getEntitlementsViaRelations(
	ctx context.Context,
	l *logger.Logger,
	entityRepresentations []*entityresolutionV2.EntityRepresentation,
	entitleable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	comprehensive bool,
) ([]*authz.EntityEntitlements, error) {
	requested := slices.Sorted(maps.Keys(entitleable))
	definitions := p.definitionsOf(requested, entitleable)
	targets := entitlementTargets(definitions, requested, comprehensive)
	hierarchyValues := make(map[string]bool)
	for _, definition := range definitions {
		if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			for _, value := range definition.GetValues() {
				hierarchyValues[value.GetFqn()] = true
			}
		}
	}
	skip := func(fqn string) bool { return p.isDeactivatedValueFQN(ctx, fqn) }

	byID := make(map[string]*authz.EntityEntitlements)
	order := make([]string, 0, len(entityRepresentations))
	for _, er := range entityRepresentations {
		subject, err := p.entitySubject(entitleable, er, skip)
		if err != nil {
			return nil, fmt.Errorf("error evaluating subject mappings for entitlement: %w", err)
		}
		entitled, err := p.reachEntitlements(ctx, l, subject, entitleable, definitions, reachableTargets(targets, hierarchyValues, subject), comprehensive)
		if err != nil {
			return nil, err
		}
		id := er.GetOriginalId()
		if _, ok := byID[id]; !ok {
			order = append(order, id)
		}
		byID[id] = &authz.EntityEntitlements{EphemeralId: id, ActionsPerAttributeValueFqn: p.entitlementsList(ctx, entitled)}
	}
	result := make([]*authz.EntityEntitlements, 0, len(order))
	for _, id := range order {
		result = append(result, byID[id])
	}
	return result, nil
}

// getRegisteredEntitlementsViaRelations lists a registered resource value's entitlements from
// relationship paths.
func (p *PolicyDecisionPoint) getRegisteredEntitlementsViaRelations(
	ctx context.Context,
	l *logger.Logger,
	subjectFQN string,
	value *policy.RegisteredResourceValue,
	comprehensive bool,
) ([]*authz.EntityEntitlements, error) {
	requestedSet := make(map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue)
	for _, aav := range value.GetActionAttributeValues() {
		fqn := aav.GetAttributeValue().GetFqn()
		requestedSet[fqn] = p.allEntitleableAttributesByValueFQN[fqn]
	}
	requested := slices.Sorted(maps.Keys(requestedSet))
	definitions := p.definitionsOf(requested, requestedSet)
	targets := entitlementTargets(definitions, requested, comprehensive)
	entitled, err := p.reachEntitlements(ctx, l, p.registeredSubject(ctx, subjectFQN, value), requestedSet, definitions, targets, comprehensive)
	if err != nil {
		return nil, err
	}
	return []*authz.EntityEntitlements{{
		EphemeralId:                 subjectFQN,
		ActionsPerAttributeValueFqn: p.entitlementsList(ctx, entitled),
	}}, nil
}

// resourceValueFQNsForEvidence lists the attribute values a resource decision depended on.
func (p *PolicyDecisionPoint) resourceValueFQNsForEvidence(resource *authz.Resource) []string {
	switch resource.GetResource().(type) {
	case *authz.Resource_AttributeValues_:
		return resource.GetAttributeValues().GetFqns()
	case *authz.Resource_RegisteredResourceValueFqn:
		value := p.allRegisteredResourceValuesByFQN[strings.ToLower(resource.GetRegisteredResourceValueFqn())]
		fqns := make([]string, 0, len(value.GetActionAttributeValues()))
		for _, aav := range value.GetActionAttributeValues() {
			fqns = append(fqns, aav.GetAttributeValue().GetFqn())
		}
		return fqns
	default:
		return nil
	}
}
