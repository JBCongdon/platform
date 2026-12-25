package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

// testRelationEngine, when set, is attached to every PDP built by newTestPDP so the existing
// decision scenarios also run with entitlement read from relationship paths.
var testRelationEngine plotrelations.Engine

func newTestPDP(
	ctx context.Context,
	l *logger.Logger,
	allAttributeDefinitions []*policy.Attribute,
	allSubjectMappings []*policy.SubjectMapping,
	allRegisteredResources []*policy.RegisteredResource,
	allowDirectEntitlements bool,
	namespacedPolicy bool,
	opts ...PDPOption,
) (*PolicyDecisionPoint, error) {
	if testRelationEngine != nil {
		opts = append(opts, WithRelationshipEngine(testRelationEngine))
	}
	return NewPolicyDecisionPoint(ctx, l, allAttributeDefinitions, allSubjectMappings, allRegisteredResources, allowDirectEntitlements, namespacedPolicy, opts...)
}

// relationEngines returns the reference engine, plus the real Plot sidecar when PLOT_RELATIONS_BIN
// names a plot-relations executable.
func relationEngines() map[string]func(t *testing.T) plotrelations.Engine {
	engines := map[string]func(t *testing.T) plotrelations.Engine{
		"reference": func(*testing.T) plotrelations.Engine { return newFakeRelations() },
	}
	if bin := os.Getenv("PLOT_RELATIONS_BIN"); bin != "" {
		engines["plot"] = func(t *testing.T) plotrelations.Engine {
			client, err := plotrelations.NewClient(plotrelations.Config{Command: bin, Timeout: 10 * time.Second})
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			return client
		}
	}
	return engines
}

// TestPDPSuiteWithRelationshipEngine runs every PDP scenario with entitlement read from
// relationship paths. The expectations are the in-process ones, so this is a differential test.
func TestPDPSuiteWithRelationshipEngine(t *testing.T) {
	for name, engine := range relationEngines() {
		t.Run(name, func(t *testing.T) {
			testRelationEngine = engine(t)
			t.Cleanup(func() { testRelationEngine = nil })
			suite.Run(t, new(PDPTestSuite))
		})
	}
}

func relationTestAction(name string) *policy.Action { return &policy.Action{Name: name} }

func relationTestEntity(t *testing.T, claims map[string]any) *entityresolutionV2.EntityRepresentation {
	t.Helper()
	props, err := structpb.NewStruct(claims)
	require.NoError(t, err)
	return &entityresolutionV2.EntityRepresentation{OriginalId: "e1", AdditionalProps: []*structpb.Struct{props}}
}

func relationTestMapping(id, valueFQN, claim, want string, actions ...string) *policy.SubjectMapping {
	acts := make([]*policy.Action, 0, len(actions))
	for _, name := range actions {
		acts = append(acts, relationTestAction(name))
	}
	return &policy.SubjectMapping{
		Id:             id,
		AttributeValue: &policy.Value{Fqn: valueFQN},
		Actions:        acts,
		SubjectConditionSet: &policy.SubjectConditionSet{SubjectSets: []*policy.SubjectSet{{
			ConditionGroups: []*policy.ConditionGroup{{
				BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
				Conditions: []*policy.Condition{{
					SubjectExternalSelectorValue: claim,
					Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
					SubjectExternalValues:        []string{want},
				}},
			}},
		}}},
	}
}

// TestRelationshipEngineEvidenceAndRevocation checks the evidence carried by a decision and that a
// policy change observed by the next PDP revokes access at a new revision.
func TestRelationshipEngineEvidenceAndRevocation(t *testing.T) {
	for name, engine := range relationEngines() {
		t.Run(name, func(t *testing.T) { testRelationEvidenceAndRevocation(t, engine(t)) })
	}
}

func testRelationEvidenceAndRevocation(t *testing.T, engine plotrelations.Engine) {
	ctx := t.Context()
	const (
		ns    = "https://example.org"
		def   = ns + "/attr/level"
		top   = def + "/value/top"
		mid   = def + "/value/mid"
		low   = def + "/value/low"
		claim = ".clearance"
	)
	definition := &policy.Attribute{
		Fqn:       def,
		Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Namespace: &policy.Namespace{Fqn: ns, Name: "example.org"},
		Values:    []*policy.Value{{Fqn: top, Value: "top"}, {Fqn: mid, Value: "mid"}, {Fqn: low, Value: "low"}},
	}
	resource := &authz.Resource{
		EphemeralId: "doc",
		Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{low}}},
	}
	entity := relationTestEntity(t, map[string]any{"clearance": "top"})

	decide := func(mappings ...*policy.SubjectMapping) *ResourceDecision {
		pdp, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(), []*policy.Attribute{definition}, mappings, nil, false, false,
			WithRelationshipEngine(engine))
		require.NoError(t, err)
		decision, _, err := pdp.GetDecision(ctx, entity, relationTestAction("read"), []*authz.Resource{resource})
		require.NoError(t, err)
		require.Len(t, decision.Results, 1)
		return &decision.Results[0]
	}

	granted := decide(relationTestMapping("sm-top", top, claim, "top", "read"))
	require.True(t, granted.Entitled)
	require.NotNil(t, granted.RelationEvidence)
	require.Equal(t, "plot", granted.RelationEvidence.Engine)
	require.Len(t, granted.RelationEvidence.Paths, 1)
	steps := granted.RelationEvidence.Paths[0].Steps
	nodes := make([]string, len(steps))
	for i, step := range steps {
		nodes[i] = step.Node
	}
	require.Equal(t, []string{"entity:e1", "subject-mapping:sm-top@" + top, "value:" + top, "value:" + mid, "value:" + low}, nodes)
	require.Equal(t, "grants:read", steps[2].Via)
	first := granted.RelationEvidence.Revision

	// The same policy answers at the same revision.
	again := decide(relationTestMapping("sm-top", top, claim, "top", "read"))
	require.Equal(t, first, again.RelationEvidence.Revision)
	require.Equal(t, granted.RelationEvidence.Digest, again.RelationEvidence.Digest)

	// Narrowing the mapping's actions revokes read at a new revision.
	revoked := decide(relationTestMapping("sm-top", top, claim, "top", "create"))
	require.False(t, revoked.Entitled)
	require.Greater(t, revoked.RelationEvidence.Revision, first)
	require.Empty(t, revoked.RelationEvidence.Paths)

	// A non-matching claim yields no path even though the mapping exists.
	denied := decide(relationTestMapping("sm-top", top, claim, "secret", "read"))
	require.False(t, denied.Entitled)

	// Moving the mapping to another definition must not collide with the node the old
	// definition scope still owns.
	const otherDef = ns + "/attr/project"
	other := &policy.Attribute{
		Fqn:       otherDef,
		Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Namespace: definition.GetNamespace(),
		Values:    []*policy.Value{{Fqn: otherDef + "/value/x", Value: "x"}},
	}
	pdp, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(), []*policy.Attribute{other},
		[]*policy.SubjectMapping{relationTestMapping("sm-top", otherDef+"/value/x", claim, "top", "read")}, nil, false, false,
		WithRelationshipEngine(engine))
	require.NoError(t, err)
	moved, _, err := pdp.GetDecision(ctx, entity, relationTestAction("read"), []*authz.Resource{{
		Resource: &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{otherDef + "/value/x"}}},
	}})
	require.NoError(t, err)
	require.True(t, moved.Results[0].Entitled)
}

// TestRelationshipEngineRequestScopedPolicy checks that request-scoped PDPs, which know only the
// values their request names, do not rewrite each other's projection: the revision moves only when
// policy does, and a definition's rule can change without stranding node ownership.
func TestRelationshipEngineRequestScopedPolicy(t *testing.T) {
	for name, engine := range relationEngines() {
		t.Run(name, func(t *testing.T) { testRequestScopedPolicy(t, engine(t)) })
	}
}

func testRequestScopedPolicy(t *testing.T, engine plotrelations.Engine) {
	ctx := t.Context()
	const (
		ns      = "https://example.org"
		project = ns + "/attr/project"
		apollo  = project + "/value/apollo"
		gemini  = project + "/value/gemini"
		level   = ns + "/attr/level"
		top     = level + "/value/top"
		low     = level + "/value/low"
	)
	namespace := &policy.Namespace{Fqn: ns, Name: "example.org"}
	mappings := []*policy.SubjectMapping{
		relationTestMapping("sm-apollo", apollo, ".project", "apollo", "read"),
		relationTestMapping("sm-top", top, ".clearance", "top", "read"),
	}
	entity := relationTestEntity(t, map[string]any{"project": "apollo", "clearance": "top"})
	levelRule := policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY

	// decide builds a PDP the way the targeted policy read does: the anyOf definition lists only the
	// requested value, the hierarchy lists every value, and only their subject mappings are loaded.
	decide := func(projectValue string) *ResourceDecision {
		definitions := []*policy.Attribute{
			{
				Fqn: project, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Namespace: namespace,
				Values: []*policy.Value{{Fqn: projectValue}},
			},
			{
				Fqn: level, Rule: levelRule, Namespace: namespace,
				Values: []*policy.Value{{Fqn: top}, {Fqn: low}},
			},
		}
		var loaded []*policy.SubjectMapping
		for _, sm := range mappings {
			if fqn := sm.GetAttributeValue().GetFqn(); fqn == projectValue || strings.HasPrefix(fqn, level+"/") {
				loaded = append(loaded, sm)
			}
		}
		pdp, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(), definitions, loaded, nil, false, false,
			WithRelationshipEngine(engine))
		require.NoError(t, err)
		decision, _, err := pdp.GetDecision(ctx, entity, relationTestAction("read"), []*authz.Resource{{
			EphemeralId: "doc",
			Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{projectValue, low}}},
		}})
		require.NoError(t, err)
		require.Len(t, decision.Results, 1)
		return &decision.Results[0]
	}

	require.True(t, decide(apollo).Entitled)
	// The first projection of gemini may add its value to the graph; after that, alternating
	// requests read one unchanged graph.
	require.False(t, decide(gemini).Entitled)
	settled := decide(apollo)
	require.True(t, settled.Entitled)
	for _, value := range []string{gemini, apollo, gemini} {
		again := decide(value)
		require.Equal(t, settled.RelationEvidence.Revision, again.RelationEvidence.Revision, value)
		require.Equal(t, settled.RelationEvidence.Digest, again.RelationEvidence.Digest, value)
	}

	// Changing the hierarchy to anyOf moves its values into value scopes and back again; decide
	// fails if a sync is refused. Without dominance, holding top no longer entitles low.
	levelRule = policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF
	require.False(t, decide(apollo).Entitled)
	levelRule = policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY
	require.True(t, decide(apollo).Entitled)
}

func TestRelationshipEngineFailsClosed(t *testing.T) {
	ctx := t.Context()
	const def = "https://example.org/attr/a"
	pdp, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(),
		[]*policy.Attribute{{
			Fqn:       def,
			Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Namespace: &policy.Namespace{Fqn: "https://example.org"},
			Values:    []*policy.Value{{Fqn: def + "/value/x", Value: "x"}},
		}},
		[]*policy.SubjectMapping{relationTestMapping("sm", def+"/value/x", ".c", "y", "read")},
		nil, false, false, WithRelationshipEngine(failingRelations{}))
	require.NoError(t, err)
	decision, _, err := pdp.GetDecision(ctx, relationTestEntity(t, map[string]any{"c": "y"}), relationTestAction("read"),
		[]*authz.Resource{{Resource: &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{def + "/value/x"}}}}})
	require.ErrorIs(t, err, ErrRelationshipEngine)
	require.Nil(t, decision)

	entitlements, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{relationTestEntity(t, map[string]any{"c": "y"})}, nil, true)
	require.ErrorIs(t, err, ErrRelationshipEngine)
	require.Nil(t, entitlements)

	registered, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(),
		[]*policy.Attribute{{
			Fqn:       def,
			Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Namespace: &policy.Namespace{Fqn: "https://example.org"},
			Values:    []*policy.Value{{Fqn: def + "/value/x", Value: "x"}},
		}},
		[]*policy.SubjectMapping{}, []*policy.RegisteredResource{relationTestRegisteredResource("svc", "v", def+"/value/x", "read")},
		false, false, WithRelationshipEngine(failingRelations{}))
	require.NoError(t, err)
	subject := createRegisteredResourceValueFQN("", "svc", "v")
	_, _, err = registered.GetDecisionRegisteredResource(ctx, subject, relationTestAction("read"),
		[]*authz.Resource{{Resource: &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{def + "/value/x"}}}}})
	require.ErrorIs(t, err, ErrRelationshipEngine)
	_, err = registered.GetEntitlementsRegisteredResource(ctx, subject, false)
	require.ErrorIs(t, err, ErrRelationshipEngine)
}

func TestRelationshipEngineRegisteredResourceSubject(t *testing.T) {
	for name, engine := range relationEngines() {
		t.Run(name, func(t *testing.T) { testRegisteredResourceSubject(t, engine(t)) })
	}
}

// testRegisteredResourceSubject checks that a registered resource value acting as a subject is
// entitled through its own grant node, with evidence, and loses access when its grant changes.
func testRegisteredResourceSubject(t *testing.T, engine plotrelations.Engine) {
	ctx := t.Context()
	const (
		ns  = "https://example.org"
		def = ns + "/attr/level"
		top = def + "/value/top"
		low = def + "/value/low"
	)
	definition := &policy.Attribute{
		Fqn:       def,
		Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Namespace: &policy.Namespace{Fqn: ns, Name: "example.org"},
		Values:    []*policy.Value{{Fqn: top, Value: "top"}, {Fqn: low, Value: "low"}},
	}
	subject := createRegisteredResourceValueFQN("", "svc", "v")
	pdpWith := func(action string) *PolicyDecisionPoint {
		pdp, err := NewPolicyDecisionPoint(ctx, logger.CreateTestLogger(), []*policy.Attribute{definition}, []*policy.SubjectMapping{},
			[]*policy.RegisteredResource{relationTestRegisteredResource("svc", "v", top, action)}, false, false, WithRelationshipEngine(engine))
		require.NoError(t, err)
		return pdp
	}
	resource := []*authz.Resource{{
		EphemeralId: "doc",
		Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{low}}},
	}}

	decision, _, err := pdpWith("read").GetDecisionRegisteredResource(ctx, subject, relationTestAction("read"), resource)
	require.NoError(t, err)
	require.True(t, decision.AllPermitted)
	evidence := decision.Results[0].RelationEvidence
	require.NotNil(t, evidence)
	require.Len(t, evidence.Paths, 1)
	nodes := make([]string, 0, len(evidence.Paths[0].Steps))
	for _, step := range evidence.Paths[0].Steps {
		nodes = append(nodes, step.Node)
	}
	require.Equal(t, []string{"entity:registered-resource:" + subject, "registered-resource:" + subject + "@" + top, "value:" + top, "value:" + low}, nodes)

	listed, err := pdpWith("read").GetEntitlementsRegisteredResource(ctx, subject, true)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, []string{low, top}, slices.Sorted(maps.Keys(listed[0].GetActionsPerAttributeValueFqn())))

	revoked, _, err := pdpWith("create").GetDecisionRegisteredResource(ctx, subject, relationTestAction("read"), resource)
	require.NoError(t, err)
	require.False(t, revoked.AllPermitted)
	require.Greater(t, revoked.Results[0].RelationEvidence.Revision, evidence.Revision)
	require.Empty(t, revoked.Results[0].RelationEvidence.Paths)
}

func relationTestRegisteredResource(name, value, valueFQN, action string) *policy.RegisteredResource {
	return &policy.RegisteredResource{
		Name: name,
		Values: []*policy.RegisteredResourceValue{{
			Value: value,
			ActionAttributeValues: []*policy.RegisteredResourceValue_ActionAttributeValue{{
				Action:         relationTestAction(action),
				AttributeValue: &policy.Value{Fqn: valueFQN},
			}},
		}},
	}
}

type failingRelations struct{}

func (failingRelations) Reach(context.Context, plotrelations.ReachRequest) (*plotrelations.ReachResponse, error) {
	return nil, plotrelations.ErrUnavailable
}

// fakeRelations is a reference implementation of the plot-relations protocol semantics: scoped
// replacement, request overlays, allowed edge types, depth limits and shortest paths. It omits
// history beyond the current revision.
type fakeRelations struct {
	mu       sync.Mutex
	scopes   map[string]plotrelations.Scope
	revision uint64
}

func newFakeRelations() *fakeRelations {
	return &fakeRelations{scopes: make(map[string]plotrelations.Scope)}
}

func (f *fakeRelations) Reach(_ context.Context, request plotrelations.ReachRequest) (*plotrelations.ReachResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(request.EdgeTypes) == 0 {
		return nil, errors.New("edgeTypes required")
	}
	if request.At != nil && *request.At != f.revision {
		return nil, errors.New("history not supported by reference engine")
	}
	changed, err := f.applySync(request.Sync)
	if err != nil {
		return nil, err
	}

	allowed := make(map[string]bool, len(request.EdgeTypes))
	for _, t := range request.EdgeTypes {
		allowed[t] = true
	}
	adjacency := make(map[string][]plotrelations.Edge)
	add := func(edge plotrelations.Edge) {
		if allowed[edge.Type] {
			adjacency[edge.Source] = append(adjacency[edge.Source], edge)
		}
	}
	for _, scope := range f.scopes {
		for _, edge := range scope.Edges {
			add(edge)
		}
	}
	for _, edge := range request.Overlay {
		add(edge)
	}
	for source := range adjacency {
		sort.Slice(adjacency[source], func(i, j int) bool {
			a, b := adjacency[source][i], adjacency[source][j]
			if a.Type != b.Type {
				return a.Type < b.Type
			}
			return a.Target < b.Target
		})
	}

	maxDepth := request.MaxDepth
	if maxDepth == 0 {
		maxDepth = 8
	}
	type parent struct{ from, via string }
	parents := make(map[string]*parent)
	depth := make(map[string]int)
	queue := []string{}
	for _, source := range request.Sources {
		if _, ok := depth[source]; !ok {
			depth[source] = 0
			parents[source] = nil
			queue = append(queue, source)
		}
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if depth[node] >= maxDepth {
			continue
		}
		for _, edge := range adjacency[node] {
			if _, seen := depth[edge.Target]; seen {
				continue
			}
			depth[edge.Target] = depth[node] + 1
			parents[edge.Target] = &parent{from: node, via: edge.Type}
			queue = append(queue, edge.Target)
		}
	}

	response := &plotrelations.ReachResponse{Revision: f.revision, Digest: f.digest(), Changed: changed}
	for _, target := range request.Targets {
		result := plotrelations.Result{Target: target}
		if _, ok := depth[target]; ok {
			for cursor := target; ; {
				p := parents[cursor]
				if p == nil {
					result.Path = append(result.Path, plotrelations.Step{Node: cursor})
					break
				}
				result.Path = append(result.Path, plotrelations.Step{Via: p.via, Node: cursor})
				cursor = p.from
			}
			slices.Reverse(result.Path)
		}
		response.Results = append(response.Results, result)
	}
	return response, nil
}

// Sync replaces the scopes in one commit. A complete sync also empties every scope it omits.
func (f *fakeRelations) Sync(_ context.Context, scopes []plotrelations.Scope, complete bool) (*plotrelations.SyncResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if complete {
		for id := range f.scopes {
			if !syncs(scopes, id) {
				scopes = append(scopes, plotrelations.Scope{ID: id})
			}
		}
	}
	changed, err := f.applySync(scopes)
	if err != nil {
		return nil, err
	}
	return &plotrelations.SyncResponse{Revision: f.revision, Digest: f.digest(), Changed: changed}, nil
}

// applySync replaces the given scopes atomically, committing a revision only when content changed.
func (f *fakeRelations) applySync(scopes []plotrelations.Scope) (bool, error) {
	if len(scopes) == 0 {
		return false, nil
	}
	changed := false
	owner := make(map[string]string)
	for id, scope := range f.scopes {
		for _, node := range scope.Nodes {
			owner[node.ID] = id
		}
	}
	next := make(map[string]plotrelations.Scope, len(f.scopes))
	for id, scope := range f.scopes {
		next[id] = scope
	}
	for _, scope := range scopes {
		nodes := make(map[string]bool)
		for _, node := range scope.Nodes {
			if nodes[node.ID] {
				return false, errors.New("duplicate node " + node.ID)
			}
			nodes[node.ID] = true
			if other, ok := owner[node.ID]; ok && other != scope.ID && !syncs(scopes, other) {
				return false, errors.New("node " + node.ID + " owned by " + other)
			}
		}
		for _, edge := range scope.Edges {
			if !nodes[edge.Source] || !nodes[edge.Target] {
				return false, errors.New("edge outside scope")
			}
		}
		if fingerprint(f.scopes[scope.ID]) != fingerprint(scope) {
			changed = true
		}
		// As in Plot, an empty scope is an absent one.
		if len(scope.Nodes) == 0 && len(scope.Edges) == 0 {
			delete(next, scope.ID)
		} else {
			next[scope.ID] = scope
		}
	}
	if changed {
		f.scopes = next
		f.revision++
	}
	return changed, nil
}

func syncs(scopes []plotrelations.Scope, id string) bool {
	return slices.ContainsFunc(scopes, func(s plotrelations.Scope) bool { return s.ID == id })
}

func fingerprint(scope plotrelations.Scope) string {
	parts := make([]string, 0, len(scope.Nodes)+len(scope.Edges))
	for _, node := range scope.Nodes {
		parts = append(parts, "n\x00"+node.ID+"\x00"+node.Label)
	}
	for _, edge := range scope.Edges {
		parts = append(parts, "e\x00"+edge.Source+"\x00"+edge.Type+"\x00"+edge.Target)
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), "\x01")
}

func (f *fakeRelations) digest() string {
	ids := make([]string, 0, len(f.scopes))
	for id := range f.scopes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	h := sha256.New()
	for _, id := range ids {
		h.Write([]byte(id + "\x02" + fingerprint(f.scopes[id]) + "\x03"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
