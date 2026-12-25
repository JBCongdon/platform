package access

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// A federated coalition policy, generated from a seed, with an oracle computed from the
// generator's own model rather than from either engine.
//
//   - Ten nations each own a namespace with a classification hierarchy (topsecret > secret >
//     confidential > unclassified). A nation grants its own cleared citizens each level, and
//     grants other nations' citizens a level only under a bilateral agreement for that level.
//     Agreements are drawn per nation and level, deliberately not monotone.
//   - A shared coalition namespace holds rel-to (anyOf): one value per nation, granted by
//     nationality. Each object's owner chooses whom it is released to.
//   - A special access program namespace holds program (allOf) with thousands of program IDs.
//     Each program is granted to the users read into it.
//
// A user may read an object when it is released to the user's nation, some agreement or home
// grant covers a level at or above the object's level for the user's nation and clearance, and
// the user is read into every program on the object.
//
// FEDERATION_PROGRAMS sets the number of program IDs (default 5200).

const (
	fedCoalitionNS = "https://coalition.example"
	fedSAPNS       = "https://sap.example"
	fedRelTo       = fedCoalitionNS + "/attr/rel-to"
	fedProgram     = fedSAPNS + "/attr/program"
)

var (
	fedNations = []string{"usa", "gbr", "can", "aus", "nzl", "fra", "deu", "nld", "nor", "pol"}
	fedLevels  = []string{"unclassified", "confidential", "secret", "topsecret"} // lowest first
)

type fedUser struct {
	id        string
	nation    string
	clearance int
	programs  map[int]bool
}

type fedObject struct {
	owner    string
	level    int
	relTo    []string
	programs []int
}

type federation struct {
	programs int
	// partners[owner][level] lists the other nations whose citizens the owner grants that level.
	partners map[string][][]string
	revoked  map[int]bool
	users    []fedUser
	objects  []fedObject
}

func fedPrograms(tb testing.TB) int {
	tb.Helper()
	if v := os.Getenv("FEDERATION_PROGRAMS"); v != "" {
		n, err := strconv.Atoi(v)
		require.NoError(tb, err)
		return n
	}
	return 5200
}

func fedClassification(nation string) string {
	return "https://" + nation + ".example/attr/classification"
}

func fedLevelFQN(nation string, level int) string {
	return fedClassification(nation) + "/value/" + fedLevels[level]
}

func fedProgramID(p int) string { return fmt.Sprintf("p%04d", p) }

func fedProgramFQN(p int) string { return fedProgram + "/value/" + fedProgramID(p) }

func newFederation(seed uint64, programs, users, objects int) *federation {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	f := &federation{programs: programs, partners: make(map[string][][]string), revoked: make(map[int]bool)}
	for _, owner := range fedNations {
		f.partners[owner] = make([][]string, len(fedLevels))
		for level := range fedLevels {
			// Higher levels are shared with fewer partners, but not as a strict subset.
			share := []float64{0.9, 0.6, 0.35, 0.15}[level]
			for _, other := range fedNations {
				if other != owner && rng.Float64() < share {
					f.partners[owner][level] = append(f.partners[owner][level], other)
				}
			}
		}
	}
	for i := range users {
		u := fedUser{
			id:        fmt.Sprintf("user-%03d", i),
			nation:    fedNations[rng.IntN(len(fedNations))],
			clearance: rng.IntN(len(fedLevels)),
			programs:  make(map[int]bool),
		}
		for range rng.IntN(40) {
			u.programs[rng.IntN(programs)] = true
		}
		f.users = append(f.users, u)
	}
	for range objects {
		o := fedObject{owner: fedNations[rng.IntN(len(fedNations))], level: rng.IntN(len(fedLevels))}
		o.relTo = []string{o.owner}
		for _, other := range fedNations {
			if other != o.owner && rng.Float64() < 0.4 {
				o.relTo = append(o.relTo, other)
			}
		}
		// Half the compartmented objects draw their programs from one user's read-ins, so that
		// allOf is satisfied often enough to matter.
		count := rng.IntN(4)
		source := f.users[rng.IntN(len(f.users))]
		held := slices.Sorted(mapsKeys(source.programs))
		for range count {
			if len(held) > 0 && rng.IntN(2) == 0 {
				o.programs = append(o.programs, held[rng.IntN(len(held))])
			} else {
				o.programs = append(o.programs, rng.IntN(programs))
			}
		}
		slices.Sort(o.programs)
		o.programs = slices.Compact(o.programs)
		f.objects = append(f.objects, o)
	}
	return f
}

func mapsKeys(m map[int]bool) func(func(int) bool) {
	return func(yield func(int) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// mutate changes policy the way a coalition does between two requests: two owners withdraw
// their confidential and secret agreements, another extends its top secret agreement, and some
// programs are closed.
func (f *federation) mutate(seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed))
	for _, owner := range fedNations[:2] {
		f.partners[owner] = slices.Clone(f.partners[owner])
		f.partners[owner][1], f.partners[owner][2] = nil, nil
	}
	other := fedNations[rng.IntN(len(fedNations))]
	for _, n := range fedNations {
		if n != other && !slices.Contains(f.partners[other][3], n) {
			f.partners[other][3] = append(slices.Clone(f.partners[other][3]), n)
			break
		}
	}
	// Close a tenth of the programs objects carry.
	for _, o := range f.objects {
		for _, p := range o.programs {
			if rng.IntN(10) == 0 {
				f.revoked[p] = true
			}
		}
	}
}

func (f *federation) namespace(fqn string) *policy.Namespace {
	return &policy.Namespace{Fqn: fqn, Name: fqn[len("https://"):]}
}

func (f *federation) classificationDefinition(nation string) *policy.Attribute {
	def := &policy.Attribute{
		Fqn:       fedClassification(nation),
		Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Namespace: f.namespace("https://" + nation + ".example"),
	}
	for level := len(fedLevels) - 1; level >= 0; level-- {
		def.Values = append(def.Values, &policy.Value{Fqn: fedLevelFQN(nation, level), Value: fedLevels[level]})
	}
	return def
}

// definitions returns policy definitions. With only set, anyOf and allOf definitions list just
// the given values, as the targeted policy read does; hierarchies are always complete.
func (f *federation) definitions(owners []string, only map[string]bool) []*policy.Attribute {
	defs := make([]*policy.Attribute, 0, len(owners)+2)
	for _, nation := range owners {
		defs = append(defs, f.classificationDefinition(nation))
	}
	relTo := &policy.Attribute{Fqn: fedRelTo, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Namespace: f.namespace(fedCoalitionNS)}
	for _, nation := range fedNations {
		if fqn := fedRelTo + "/value/" + nation; only == nil || only[fqn] {
			relTo.Values = append(relTo.Values, &policy.Value{Fqn: fqn, Value: nation})
		}
	}
	program := &policy.Attribute{Fqn: fedProgram, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, Namespace: f.namespace(fedSAPNS)}
	for _, p := range f.programsIn(only) {
		if fqn := fedProgramFQN(p); only == nil || only[fqn] {
			program.Values = append(program.Values, &policy.Value{Fqn: fqn, Value: fedProgramID(p)})
		}
	}
	return append(defs, relTo, program)
}

// programsIn lists the programs among the given values, or every program when only is nil, so a
// targeted read costs what the request needs rather than what the namespace holds.
func (f *federation) programsIn(only map[string]bool) []int {
	if only == nil {
		all := make([]int, f.programs)
		for p := range all {
			all[p] = p
		}
		return all
	}
	var out []int
	prefix := fedProgram + "/value/p"
	for fqn := range only {
		if id, ok := strings.CutPrefix(fqn, prefix); ok {
			p, err := strconv.Atoi(id)
			if err == nil {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

func fedCondition(selector string, values ...string) *policy.Condition {
	return &policy.Condition{
		SubjectExternalSelectorValue: selector,
		Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
		SubjectExternalValues:        values,
	}
}

func fedMapping(id, valueFQN string, conditions ...*policy.Condition) *policy.SubjectMapping {
	return &policy.SubjectMapping{
		Id:             id,
		AttributeValue: &policy.Value{Fqn: valueFQN},
		Actions:        []*policy.Action{{Name: "read"}},
		SubjectConditionSet: &policy.SubjectConditionSet{SubjectSets: []*policy.SubjectSet{{
			ConditionGroups: []*policy.ConditionGroup{{
				BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
				Conditions:      conditions,
			}},
		}}},
	}
}

// mappings returns the subject mappings on the given values, or on every value when only is nil.
func (f *federation) mappings(only map[string]bool) []*policy.SubjectMapping {
	var out []*policy.SubjectMapping
	keep := func(fqn string) bool { return only == nil || only[fqn] }
	for _, owner := range fedNations {
		for level := range fedLevels {
			fqn := fedLevelFQN(owner, level)
			if !keep(fqn) {
				continue
			}
			nations := append([]string{owner}, f.partners[owner][level]...)
			out = append(out, fedMapping("sm-"+owner+"-"+fedLevels[level], fqn,
				fedCondition(".nationality", nations...),
				fedCondition(".clearance", fedLevels[level:]...)))
		}
	}
	for _, nation := range fedNations {
		if fqn := fedRelTo + "/value/" + nation; keep(fqn) {
			out = append(out, fedMapping("sm-rel-"+nation, fqn, fedCondition(".nationality", nation)))
		}
	}
	for _, p := range f.programsIn(only) {
		if fqn := fedProgramFQN(p); keep(fqn) && !f.revoked[p] {
			out = append(out, fedMapping("sm-"+fedProgramID(p), fqn, fedCondition(".programs[]", fedProgramID(p))))
		}
	}
	return out
}

func (o fedObject) fqns() []string {
	fqns := []string{fedLevelFQN(o.owner, o.level)}
	for _, nation := range o.relTo {
		fqns = append(fqns, fedRelTo+"/value/"+nation)
	}
	for _, p := range o.programs {
		fqns = append(fqns, fedProgramFQN(p))
	}
	return fqns
}

// may is the oracle.
func (f *federation) may(u fedUser, o fedObject) bool {
	if !slices.Contains(o.relTo, u.nation) {
		return false
	}
	cleared := false
	for level := o.level; level < len(fedLevels) && !cleared; level++ {
		cleared = u.clearance >= level && (u.nation == o.owner || slices.Contains(f.partners[o.owner][level], u.nation))
	}
	if !cleared {
		return false
	}
	for _, p := range o.programs {
		if !u.programs[p] || f.revoked[p] {
			return false
		}
	}
	return true
}

func (u fedUser) entity(tb testing.TB) *entityresolutionV2.EntityRepresentation {
	tb.Helper()
	programs := make([]any, 0, len(u.programs))
	for _, p := range slices.Sorted(mapsKeys(u.programs)) {
		programs = append(programs, fedProgramID(p))
	}
	props, err := structpb.NewStruct(map[string]any{
		"nationality": u.nation,
		"clearance":   fedLevels[u.clearance],
		"programs":    programs,
	})
	require.NoError(tb, err)
	return &entityresolutionV2.EntityRepresentation{OriginalId: u.id, AdditionalProps: []*structpb.Struct{props}}
}

func fedResources(objects []int, f *federation) []*authz.Resource {
	out := make([]*authz.Resource, 0, len(objects))
	for _, i := range objects {
		out = append(out, &authz.Resource{
			EphemeralId: strconv.Itoa(i),
			Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: f.objects[i].fqns()}},
		})
	}
	return out
}

// targetedPDP builds a PDP the way the just-in-time PDP's targeted policy read does: only the
// definitions and mappings the request's values need.
func (f *federation) targetedPDP(ctx context.Context, tb testing.TB, objects []int, opts []PDPOption) *PolicyDecisionPoint {
	tb.Helper()
	only := make(map[string]bool)
	var owners []string
	for _, i := range objects {
		o := f.objects[i]
		owners = append(owners, o.owner)
		for _, fqn := range o.fqns() {
			only[fqn] = true
		}
	}
	slices.Sort(owners)
	owners = slices.Compact(owners)
	for _, owner := range owners {
		for level := range fedLevels {
			only[fedLevelFQN(owner, level)] = true
		}
	}
	pdp, err := NewPolicyDecisionPoint(ctx, benchLogger(tb), f.definitions(owners, only), f.mappings(only), nil, false, false, opts...)
	require.NoError(tb, err)
	return pdp
}

func (f *federation) fullPDP(ctx context.Context, tb testing.TB, opts []PDPOption) *PolicyDecisionPoint {
	tb.Helper()
	pdp, err := NewPolicyDecisionPoint(ctx, benchLogger(tb), f.definitions(fedNations, nil), f.mappings(nil), nil, false, false, opts...)
	require.NoError(tb, err)
	return pdp
}

// batches assigns each user a batch of objects to decide on in one multi-resource request. Up to
// half of each batch is objects the oracle lets the user read, so permits are exercised as well
// as denials; which objects are requested does not depend on any engine.
func (f *federation) batches(seed uint64, size int) [][]int {
	rng := rand.New(rand.NewPCG(seed, ^seed))
	out := make([][]int, len(f.users))
	for i, user := range f.users {
		var readable []int
		for j, o := range f.objects {
			if f.may(user, o) {
				readable = append(readable, j)
			}
		}
		for k := range size {
			if k%2 == 0 && len(readable) > 0 {
				out[i] = append(out[i], readable[rng.IntN(len(readable))])
			} else {
				out[i] = append(out[i], rng.IntN(len(f.objects)))
			}
		}
	}
	return out
}

type fedEngine struct {
	name  string
	opts  []PDPOption
	graph bool // decisions read a maintained policy graph; see loadGraph
}

func fedEngines(t *testing.T) []fedEngine {
	t.Helper()
	engines := []fedEngine{{name: "in-process"}}
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for name := range relationEngines() {
			if !yield(name) {
				return
			}
		}
	}) {
		engines = append(engines, fedEngine{name: name, opts: []PDPOption{WithRelationshipEngine(relationEngines()[name](t))}})
	}
	return engines
}

// TestFederatedPolicyDifferential decides every user's batch with each engine, with full and
// targeted policy, before and after a policy change, and checks every decision against the oracle.
func TestFederatedPolicyDifferential(t *testing.T) {
	if testing.Short() {
		t.Skip("federated policy differential is long")
	}
	ctx := t.Context()
	f := newFederation(20261224, fedPrograms(t), 120, 400)
	batches := f.batches(7, 10)
	engines := fedEngines(t)

	before := make(map[[2]int]bool)
	for phase, change := range []func(){func() {}, func() { f.mutate(99) }} {
		change()
		changed := 0
		permits, denies := 0, 0
		for _, engine := range engines {
			full := f.fullPDP(ctx, t, engine.opts)
			for _, mode := range []string{"full", "targeted"} {
				name := fmt.Sprintf("phase%d/%s/%s", phase, engine.name, mode)
				for u, user := range f.users {
					pdp := full
					if mode == "targeted" {
						pdp = f.targetedPDP(ctx, t, batches[u], engine.opts)
					}
					decision, _, err := pdp.GetDecision(ctx, user.entity(t), &policy.Action{Name: "read"}, fedResources(batches[u], f))
					require.NoError(t, err, name)
					require.Len(t, decision.Results, len(batches[u]), name)
					for j, result := range decision.Results {
						object := batches[u][j]
						require.Equal(t, strconv.Itoa(object), result.ResourceID, name)
						want := f.may(user, f.objects[object])
						require.Equal(t, want, result.Entitled, "%s: %s on object %d %+v", name, user.id, object, f.objects[object])
						if engine.name == "in-process" && mode == "full" {
							key := [2]int{u, j}
							if phase > 0 && before[key] != want {
								changed++
							}
							before[key] = want
							if want {
								permits++
							} else {
								denies++
							}
						}
					}
				}
			}
		}
		t.Logf("phase %d: %d permits, %d denies, %d changed by the policy change, per engine and mode", phase, permits, denies, changed)
		if phase > 0 {
			require.GreaterOrEqual(t, changed, 10, "the policy change should flip decisions")
		}
		require.Greater(t, permits, len(f.users), "too few permits to exercise the rules")
		require.Greater(t, denies, len(f.users))
	}
}

// TestFederatedEntitlementsDifferential lists entitlements for sample users with each engine and
// compares them with the in-process listing.
func TestFederatedEntitlementsDifferential(t *testing.T) {
	if testing.Short() {
		t.Skip("federated policy differential is long")
	}
	ctx := t.Context()
	f := newFederation(4242, fedPrograms(t), 30, 1)
	engines := fedEngines(t)
	want := make(map[string]map[string][]string)
	for _, engine := range engines {
		pdp := f.fullPDP(ctx, t, engine.opts)
		for _, comprehensive := range []bool{false, true} {
			for _, user := range f.users {
				got, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{user.entity(t)}, nil, comprehensive)
				require.NoError(t, err)
				require.Len(t, got, 1)
				listing := make(map[string][]string)
				for fqn, actions := range got[0].GetActionsPerAttributeValueFqn() {
					for _, a := range actions.GetActions() {
						listing[fqn] = append(listing[fqn], a.GetName())
					}
					slices.Sort(listing[fqn])
				}
				key := fmt.Sprintf("%s/%v", user.id, comprehensive)
				if engine.name == "in-process" {
					want[key] = listing
					continue
				}
				require.Equal(t, want[key], listing, "%s %s", engine.name, key)
			}
		}
	}
}

// BenchmarkFederatedDecision decides one user's ten-object request against the federated policy,
// with a long-lived PDP holding all policy (the entitlement policy cache) and with a PDP built per
// request from a targeted policy read (the just-in-time path). FEDERATION_PROGRAMS sizes the
// program namespace.
func BenchmarkFederatedDecision(b *testing.B) {
	f := newFederation(20261224, fedPrograms(b), 120, 400)
	batches := f.batches(7, 10)
	for _, e := range benchEngines() {
		b.Run(e.name+"/full", func(b *testing.B) {
			ctx := b.Context()
			pdp := f.fullPDP(ctx, b, e.opts(b))
			i := 0
			for b.Loop() {
				u := i % len(f.users)
				i++
				if _, _, err := pdp.GetDecision(ctx, f.users[u].entity(b), &policy.Action{Name: "read"}, fedResources(batches[u], f)); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(e.name+"/targeted", func(b *testing.B) {
			ctx := b.Context()
			opts := e.opts(b)
			i := 0
			for b.Loop() {
				u := i % len(f.users)
				i++
				pdp := f.targetedPDP(ctx, b, batches[u], opts)
				if _, _, err := pdp.GetDecision(ctx, f.users[u].entity(b), &policy.Action{Name: "read"}, fedResources(batches[u], f)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkFederatedEntitlements lists one user's entitlements across the whole federated policy.
func BenchmarkFederatedEntitlements(b *testing.B) {
	f := newFederation(4242, fedPrograms(b), 30, 1)
	for _, e := range benchEngines() {
		b.Run(e.name, func(b *testing.B) {
			ctx := b.Context()
			pdp := f.fullPDP(ctx, b, e.opts(b))
			i := 0
			for b.Loop() {
				u := i % len(f.users)
				i++
				if _, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{f.users[u].entity(b)}, nil, true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
