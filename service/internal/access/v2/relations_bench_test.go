package access

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/logger"
	"google.golang.org/protobuf/types/known/structpb"
)

// These benchmarks compare entitlement evaluated in process with entitlement
// read from relationship paths: the in-memory reference engine and, when
// PLOT_RELATIONS_BIN is set, the real plot-relations sidecar.
//
//	PLOT_RELATIONS_BIN=.../plot-relations go test -run '^$' -bench BenchmarkPDP -benchmem .
//
// The policy has hierarchy, anyOf and allOf definitions with one subject
// mapping per value. The entity is entitled to roughly half of the values.

const (
	benchNamespace = "https://bench.example.org"
	benchDefs      = 4  // definitions of each rule type
	benchValues    = 10 // values per definition
)

type benchPolicy struct {
	definitions []*policy.Attribute
	mappings    []*policy.SubjectMapping
	entity      *entityresolutionV2.EntityRepresentation
	resources   []*authz.Resource
}

func benchValueFQN(def string, v int) string { return fmt.Sprintf("%s/value/v%d", def, v) }

func benchMapping(id, valueFQN, claim string) *policy.SubjectMapping {
	return &policy.SubjectMapping{
		Id:             id,
		AttributeValue: &policy.Value{Fqn: valueFQN},
		Actions:        []*policy.Action{{Name: "read"}, {Name: "create"}},
		SubjectConditionSet: &policy.SubjectConditionSet{SubjectSets: []*policy.SubjectSet{{
			ConditionGroups: []*policy.ConditionGroup{{
				BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
				Conditions: []*policy.Condition{{
					SubjectExternalSelectorValue: "." + claim,
					Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
					SubjectExternalValues:        []string{"yes"},
				}},
			}},
		}}},
	}
}

func newBenchPolicy(b *testing.B, resources int) benchPolicy {
	b.Helper()
	var p benchPolicy
	claims := map[string]any{}
	rules := []policy.AttributeRuleTypeEnum{
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	var granted []string
	for r, rule := range rules {
		for d := range benchDefs {
			def := fmt.Sprintf("%s/attr/r%dd%d", benchNamespace, r, d)
			attr := &policy.Attribute{
				Fqn:       def,
				Rule:      rule,
				Namespace: &policy.Namespace{Fqn: benchNamespace, Name: "bench.example.org"},
			}
			for v := range benchValues {
				fqn := benchValueFQN(def, v)
				attr.Values = append(attr.Values, &policy.Value{Fqn: fqn, Value: fmt.Sprintf("v%d", v)})
				claim := fmt.Sprintf("r%dd%dv%d", r, d, v)
				p.mappings = append(p.mappings, benchMapping("sm-"+claim, fqn, claim))
				// Hierarchy: entitled at the middle value. Otherwise: odd values.
				entitled := (rule == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY && v == benchValues/2) ||
					(rule != policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY && v%2 == 1)
				if entitled {
					claims[claim] = "yes"
					granted = append(granted, fqn)
				}
			}
			p.definitions = append(p.definitions, attr)
		}
	}
	props, err := structpb.NewStruct(claims)
	if err != nil {
		b.Fatal(err)
	}
	p.entity = &entityresolutionV2.EntityRepresentation{OriginalId: "e1", AdditionalProps: []*structpb.Struct{props}}
	// Each resource names three values from different definitions; about half
	// of the resources are entitled.
	all := make([]string, 0, len(p.definitions)*benchValues)
	for _, attr := range p.definitions {
		for _, v := range attr.GetValues() {
			all = append(all, v.GetFqn())
		}
	}
	for i := range resources {
		fqns := []string{all[(i*7)%len(all)], all[(i*13+3)%len(all)], all[(i*29+5)%len(all)]}
		if i%2 == 0 {
			fqns = []string{granted[i%len(granted)], granted[(i+3)%len(granted)]}
		}
		p.resources = append(p.resources, &authz.Resource{
			EphemeralId: fmt.Sprintf("r%d", i),
			Resource:    &authz.Resource_AttributeValues_{AttributeValues: &authz.Resource_AttributeValues{Fqns: fqns}},
		})
	}
	return p
}

type benchEngine struct {
	name string
	opts func(b *testing.B) []PDPOption
}

func benchEngines() []benchEngine {
	engines := []benchEngine{
		{name: "in-process", opts: func(*testing.B) []PDPOption { return nil }},
		{name: "reference", opts: func(*testing.B) []PDPOption {
			return []PDPOption{WithRelationshipEngine(newFakeRelations())}
		}},
	}
	if bin := os.Getenv("PLOT_RELATIONS_BIN"); bin != "" {
		engines = append(engines, benchEngine{name: "plot", opts: func(b *testing.B) []PDPOption {
			client, err := plotrelations.NewClient(plotrelations.Config{Command: bin, Timeout: 10 * time.Second})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = client.Close() })
			return []PDPOption{WithRelationshipEngine(client)}
		}})
	}
	return engines
}

func (p benchPolicy) newPDP(ctx context.Context, b *testing.B, opts []PDPOption) *PolicyDecisionPoint {
	b.Helper()
	pdp, err := NewPolicyDecisionPoint(ctx, benchLogger(b), p.definitions, p.mappings, nil, false, false, opts...)
	if err != nil {
		b.Fatal(err)
	}
	return pdp
}

// benchLogger logs errors only, so debug output neither skews the timings nor
// interleaves with benchmark lines.
func benchLogger(tb testing.TB) *logger.Logger {
	tb.Helper()
	l, err := logger.NewLogger(logger.Config{Level: "error", Output: "stdout", Type: "json"})
	if err != nil {
		tb.Fatal(err)
	}
	return l
}

// BenchmarkPDPDecision decides on a prebuilt PDP, as a long-lived PDP would.
func BenchmarkPDPDecision(b *testing.B) {
	for _, n := range []int{1, 20} {
		p := newBenchPolicy(b, n)
		for _, e := range benchEngines() {
			b.Run(fmt.Sprintf("%s/resources=%d", e.name, n), func(b *testing.B) {
				ctx := b.Context()
				pdp := p.newPDP(ctx, b, e.opts(b))
				var decision *Decision
				for b.Loop() {
					var err error
					if decision, _, err = pdp.GetDecision(ctx, p.entity, &policy.Action{Name: "read"}, p.resources); err != nil {
						b.Fatal(err)
					}
				}
				entitled := 0
				for _, r := range decision.Results {
					if r.Entitled {
						entitled++
					}
				}
				b.ReportMetric(float64(entitled), "entitled")
			})
		}
	}
}

// BenchmarkPDPDecisionJIT builds a PDP and decides, as the just-in-time PDP
// does for every request.
func BenchmarkPDPDecisionJIT(b *testing.B) {
	p := newBenchPolicy(b, 20)
	for _, e := range benchEngines() {
		b.Run(e.name, func(b *testing.B) {
			ctx := b.Context()
			opts := e.opts(b)
			for b.Loop() {
				pdp := p.newPDP(ctx, b, opts)
				if _, _, err := pdp.GetDecision(ctx, p.entity, &policy.Action{Name: "read"}, p.resources); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPDPEntitlements lists one entity's entitlements on a prebuilt PDP.
func BenchmarkPDPEntitlements(b *testing.B) {
	p := newBenchPolicy(b, 0)
	for _, e := range benchEngines() {
		for _, comprehensive := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/comprehensive=%t", e.name, comprehensive), func(b *testing.B) {
				ctx := b.Context()
				pdp := p.newPDP(ctx, b, e.opts(b))
				for b.Loop() {
					if _, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{p.entity}, nil, comprehensive); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
