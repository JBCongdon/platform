package access

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	otdfSDK "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/require"
)

// graphPolicyStore is a mutable in-memory policy store for policy graph tests.
type graphPolicyStore struct {
	EntitlementPolicyStore
	mu              sync.Mutex
	attributes      []*policy.Attribute
	subjectMappings []*policy.SubjectMapping
	reads           int
}

func (s *graphPolicyStore) ListAllAttributes(context.Context) ([]*policy.Attribute, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return s.attributes, nil
}

func (s *graphPolicyStore) ListAllSubjectMappings(context.Context) ([]*policy.SubjectMapping, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subjectMappings, nil
}

func (s *graphPolicyStore) ListAllDynamicValueMappings(context.Context) ([]*policy.DynamicValueMapping, error) {
	return nil, nil
}

func (s *graphPolicyStore) ListAllRegisteredResources(context.Context) ([]*policy.RegisteredResource, error) {
	return []*policy.RegisteredResource{}, nil
}

func (s *graphPolicyStore) ListAllObligations(context.Context) ([]*policy.Obligation, error) {
	return []*policy.Obligation{}, nil
}

func (s *graphPolicyStore) set(attributes []*policy.Attribute, subjectMappings ...*policy.SubjectMapping) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attributes, s.subjectMappings = attributes, subjectMappings
}

func (s *graphPolicyStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

type syncCall struct {
	scopes   []string
	complete bool
}

// recordingGraphEngine records the syncs a policy graph sends and counts reach requests that sync.
type recordingGraphEngine struct {
	PolicyGraphEngine
	mu         sync.Mutex
	syncs      []syncCall
	reachSyncs int
}

func (r *recordingGraphEngine) Sync(ctx context.Context, scopes []plotrelations.Scope, complete bool) (*plotrelations.SyncResponse, error) {
	ids := make([]string, len(scopes))
	for i, scope := range scopes {
		ids[i] = scope.ID
	}
	r.mu.Lock()
	r.syncs = append(r.syncs, syncCall{scopes: ids, complete: complete})
	r.mu.Unlock()
	return r.PolicyGraphEngine.Sync(ctx, scopes, complete)
}

func (r *recordingGraphEngine) Reach(ctx context.Context, request plotrelations.ReachRequest) (*plotrelations.ReachResponse, error) {
	if len(request.Sync) > 0 {
		r.mu.Lock()
		r.reachSyncs++
		r.mu.Unlock()
	}
	return r.PolicyGraphEngine.Reach(ctx, request)
}

func (r *recordingGraphEngine) calls() []syncCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]syncCall(nil), r.syncs...)
}

const (
	graphNS      = "https://example.org"
	graphLevel   = graphNS + "/attr/level"
	graphTop     = graphLevel + "/value/top"
	graphMid     = graphLevel + "/value/mid"
	graphLow     = graphLevel + "/value/low"
	graphProject = graphNS + "/attr/project"
	graphX       = graphProject + "/value/x"
)

func graphDefinitions() []*policy.Attribute {
	ns := &policy.Namespace{Fqn: graphNS, Name: "example.org"}
	return []*policy.Attribute{
		{
			Fqn: graphLevel, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, Namespace: ns,
			Values: []*policy.Value{{Fqn: graphTop, Value: "top"}, {Fqn: graphMid, Value: "mid"}, {Fqn: graphLow, Value: "low"}},
		},
		{
			Fqn: graphProject, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Namespace: ns,
			Values: []*policy.Value{{Fqn: graphX, Value: "x"}},
		},
	}
}

func graphResource(fqn string) []*authz.Resource {
	return []*authz.Resource{{
		EphemeralId: "doc",
		Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{fqn}}},
	}}
}

func decideWithSnapshot(t *testing.T, snapshot *PolicySnapshot, resource string) (*ResourceDecision, error) {
	t.Helper()
	entity := relationTestEntity(t, map[string]any{"clearance": "top", "project": "x"})
	decision, _, err := snapshot.pdp.GetDecision(t.Context(), entity, relationTestAction("read"), graphResource(resource))
	if err != nil {
		return nil, err
	}
	require.Len(t, decision.Results, 1)
	return &decision.Results[0], nil
}

// TestPolicyGraphMaintainsGraph checks that the graph is loaded once, that refreshes commit only
// the definitions that changed, and that decisions read the published revision without syncing.
func TestPolicyGraphMaintainsGraph(t *testing.T) {
	for name, engine := range relationEngines() {
		t.Run(name, func(t *testing.T) {
			graphEngine, ok := engine(t).(PolicyGraphEngine)
			require.True(t, ok)
			testPolicyGraphMaintainsGraph(t, name, graphEngine)
		})
	}
}

func testPolicyGraphMaintainsGraph(t *testing.T, name string, engine PolicyGraphEngine) {
	ctx := t.Context()
	store := &graphPolicyStore{}
	store.set(graphDefinitions(),
		relationTestMapping("sm-top", graphTop, ".clearance", "top", "read"),
		relationTestMapping("sm-x", graphX, ".project", "x", "read"))
	recorder := &recordingGraphEngine{PolicyGraphEngine: engine}
	graph, err := NewPolicyGraph(t.Context(), logger.CreateTestLogger(), store, recorder, PolicyGraphConfig{})
	require.NoError(t, err)
	t.Cleanup(graph.Stop)
	require.Zero(t, store.readCount(), "the graph loads on first use")

	loaded, err := graph.Current(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, loaded.ScopesSent, "the hierarchy and the one project value")
	require.True(t, loaded.Changed)
	require.Equal(t, []syncCall{{scopes: []string{"attribute-value:" + graphX, "definition:" + graphLevel}, complete: true}}, recorder.calls())

	granted, err := decideWithSnapshot(t, loaded, graphLow)
	require.NoError(t, err)
	require.True(t, granted.Entitled)
	require.Equal(t, loaded.Revision, granted.RelationEvidence.Revision)
	require.Equal(t, loaded.Digest, granted.RelationEvidence.Digest)

	// Unchanged policy commits nothing and publishes the same revision.
	same, err := graph.Refresh(ctx)
	require.NoError(t, err)
	require.Zero(t, same.ScopesSent)
	require.False(t, same.Changed)
	require.Equal(t, loaded.Revision, same.Revision)
	require.Len(t, recorder.calls(), 1)

	// Narrowing one mapping resends only its definition and revokes read at a new revision.
	store.set(graphDefinitions(),
		relationTestMapping("sm-top", graphTop, ".clearance", "top", "create"),
		relationTestMapping("sm-x", graphX, ".project", "x", "read"))
	changed, err := graph.Refresh(ctx)
	require.NoError(t, err)
	require.Greater(t, changed.Revision, loaded.Revision)
	require.Equal(t, syncCall{scopes: []string{"definition:" + graphLevel}}, recorder.calls()[1])
	revoked, err := decideWithSnapshot(t, changed, graphLow)
	require.NoError(t, err)
	require.False(t, revoked.Entitled)
	require.Equal(t, changed.Revision, revoked.RelationEvidence.Revision)
	project, err := decideWithSnapshot(t, changed, graphX)
	require.NoError(t, err)
	require.True(t, project.Entitled)

	// Plot keeps history, so a decision begun on the earlier snapshot still answers from it.
	if name == "plot" {
		earlier, err := decideWithSnapshot(t, loaded, graphLow)
		require.NoError(t, err)
		require.True(t, earlier.Entitled)
		require.Equal(t, loaded.Revision, earlier.RelationEvidence.Revision)
	}

	// Removing a definition empties its scope.
	store.set(graphDefinitions()[:1], relationTestMapping("sm-top", graphTop, ".clearance", "top", "create"))
	_, err = graph.Refresh(ctx)
	require.NoError(t, err)
	require.Equal(t, syncCall{scopes: []string{"attribute-value:" + graphX}}, recorder.calls()[2])

	require.Zero(t, recorder.reachSyncs, "decisions never sync")
}

// TestPolicyGraphReconcilesAfterEngineLoss checks that a decision fails closed when the engine no
// longer holds the published content, and that the next refresh restores it with a complete sync.
func TestPolicyGraphReconcilesAfterEngineLoss(t *testing.T) {
	ctx := t.Context()
	store := &graphPolicyStore{}
	store.set(graphDefinitions(), relationTestMapping("sm-top", graphTop, ".clearance", "top", "read"))
	engine := newFakeRelations()
	recorder := &recordingGraphEngine{PolicyGraphEngine: engine}
	graph, err := NewPolicyGraph(t.Context(), logger.CreateTestLogger(), store, recorder, PolicyGraphConfig{})
	require.NoError(t, err)
	t.Cleanup(graph.Stop)
	loaded, err := graph.Current(ctx)
	require.NoError(t, err)

	// A sidecar restarted without its log holds nothing at the same revision number.
	engine.mu.Lock()
	engine.scopes = make(map[string]plotrelations.Scope)
	engine.mu.Unlock()
	_, err = decideWithSnapshot(t, loaded, graphLow)
	require.ErrorIs(t, err, ErrRelationshipEngine)

	restored, err := graph.Refresh(ctx)
	require.NoError(t, err)
	require.True(t, recorder.calls()[len(recorder.calls())-1].complete)
	granted, err := decideWithSnapshot(t, restored, graphLow)
	require.NoError(t, err)
	require.True(t, granted.Entitled)

	// Once reconciled, refreshes go back to sending only changes.
	_, err = graph.Refresh(ctx)
	require.NoError(t, err)
	require.Len(t, recorder.calls(), 2)
}

// TestJITPDPWithPolicySnapshot checks that a request PDP built on a snapshot decides and lists
// entitlements from the graph without reading policy: the SDK has no policy clients at all.
func TestJITPDPWithPolicySnapshot(t *testing.T) {
	ctx := audit.ContextWithActorID(t.Context(), "test-actor")
	store := &graphPolicyStore{}
	store.set(graphDefinitions(),
		relationTestMapping("sm-top", graphTop, ".clearance", "top", "read"),
		relationTestMapping("sm-x", graphX, ".project", "x", "read"))
	graph, err := NewPolicyGraph(t.Context(), logger.CreateTestLogger(), store, newFakeRelations(), PolicyGraphConfig{})
	require.NoError(t, err)
	t.Cleanup(graph.Stop)
	snapshot, err := graph.Current(ctx)
	require.NoError(t, err)
	reads := store.readCount()

	ers := &recordingERSV2Client{resolveResponse: &entityresolutionV2.ResolveEntitiesResponse{
		EntityRepresentations: []*entityresolutionV2.EntityRepresentation{relationTestEntity(t, map[string]any{"clearance": "top"})},
	}}
	pdp, err := NewJustInTimePDP(ctx, logger.CreateTestLogger(), &otdfSDK.SDK{EntityResolutionV2: ers}, nil, false, false, false,
		WithJustInTimePolicySnapshot(snapshot))
	require.NoError(t, err)

	decision, err := pdp.GetDecision(ctx, entityChainIdentifier(), relationTestAction("read"),
		[]*authz.Resource{{Resource: &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: []string{graphLow}}}}}, nil, nil)
	require.NoError(t, err)
	require.True(t, decision.AllPermitted)

	entitlements, err := pdp.GetEntitlements(ctx, entityChainIdentifier(), true)
	require.NoError(t, err)
	require.Len(t, entitlements, 1)
	values := entitlements[0].GetActionsPerAttributeValueFqn()
	require.Contains(t, values, graphTop)
	require.Contains(t, values, graphLow)
	require.NotContains(t, values, graphX, "the entity has no project claim")
	require.Equal(t, reads, store.readCount(), "decisions read no policy")
}

// TestPolicyGraphSurvivesSidecarRestart checks, with the real sidecar and its Keep log, that a
// restarted service reconciles against the saved graph: the complete sync commits nothing and
// decisions read the revision and digest saved before the restart.
func TestPolicyGraphSurvivesSidecarRestart(t *testing.T) {
	bin := os.Getenv("PLOT_RELATIONS_BIN")
	if bin == "" {
		t.Skip("PLOT_RELATIONS_BIN not set")
	}
	ctx := t.Context()
	log := filepath.Join(t.TempDir(), "policy.keep")
	store := &graphPolicyStore{}
	store.set(graphDefinitions(),
		relationTestMapping("sm-top", graphTop, ".clearance", "top", "read"),
		relationTestMapping("sm-x", graphX, ".project", "x", "read"))

	start := func() (*PolicyGraph, *PolicySnapshot, *plotrelations.SyncResponse) {
		client, err := plotrelations.NewClient(plotrelations.Config{Command: bin, Args: []string{"--store", log}, Timeout: 10 * time.Second})
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		probe, err := client.Sync(ctx, nil, false)
		require.NoError(t, err)
		graph, err := NewPolicyGraph(ctx, logger.CreateTestLogger(), store, client, PolicyGraphConfig{})
		require.NoError(t, err)
		t.Cleanup(graph.Stop)
		snapshot, err := graph.Current(ctx)
		require.NoError(t, err)
		return graph, snapshot, probe
	}

	graph, first, probe := start()
	require.Zero(t, probe.Revision, "a new log starts empty")
	store.set(graphDefinitions(), relationTestMapping("sm-top", graphTop, ".clearance", "top", "read"))
	saved, err := graph.Refresh(ctx)
	require.NoError(t, err)
	require.Greater(t, saved.Revision, first.Revision)
	graph.Stop()
	client, ok := saved.pdp.relations.(*plotrelations.Client)
	require.True(t, ok)
	require.NoError(t, client.Close())

	_, reopened, probe := start()
	require.Equal(t, saved.Revision, probe.Revision, "the sidecar reopened the saved graph")
	require.Equal(t, saved.Digest, probe.Digest)
	require.Equal(t, saved.Revision, reopened.Revision, "reconciling unchanged policy commits nothing")
	require.Positive(t, reopened.ScopesSent)
	require.False(t, reopened.Changed)
	require.Equal(t, saved.Digest, reopened.Digest)
	granted, err := decideWithSnapshot(t, reopened, graphLow)
	require.NoError(t, err)
	require.True(t, granted.Entitled)
	require.Equal(t, saved.Revision, granted.RelationEvidence.Revision)
}
