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
)

// Relationship projection vocabulary. Plot stores these as opaque strings; the
// meaning of a path is decided here, by the attribute rules.
const (
	relationEngineName = "plot"

	relationEdgeMatched   = "matched"   // entity -> subject mapping (request overlay only)
	relationEdgeDominates = "dominates" // hierarchy value -> next lower value
	relationGrantPrefix   = "grants:"   // subject mapping or entity -> attribute value, per action

	relationScopePrefix   = "definition:"
	relationValuePrefix   = "value:"
	relationMappingPrefix = "subject-mapping:"
	relationEntityPrefix  = "entity:"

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
// paths instead of an in-process entitlements map. Registered-resource entities and subject
// condition evaluation are unchanged.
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

// projectDefinition projects one attribute definition, its values, their subject mappings and
// hierarchy order into a Plot scope. Subject condition sets stay in Go: they are predicates over
// entity claims, not relationships. Values carried by the decision but missing from the
// definition's value list (a subject mapping on an unlisted value) are included as well.
func projectDefinition(
	definition *policy.Attribute,
	decisionable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	entitleable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
) projectedScope {
	projected := projectedScope{
		scope:  plotrelations.Scope{ID: relationScopePrefix + definition.GetFqn()},
		grants: make(map[string]*policy.Action),
		depth:  relationBaseDepth,
	}
	seen := make(map[string]bool)
	addNode := func(id, label string) {
		if !seen[id] {
			seen[id] = true
			projected.scope.Nodes = append(projected.scope.Nodes, plotrelations.Node{ID: id, Label: label})
		}
	}

	ordered := definition.GetValues()
	valueFQNs := make([]string, 0, len(ordered))
	for _, value := range ordered {
		valueFQNs = append(valueFQNs, value.GetFqn())
	}
	if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
		for i := 1; i < len(ordered); i++ {
			projected.scope.Edges = append(projected.scope.Edges, plotrelations.Edge{
				Source: relationValuePrefix + ordered[i-1].GetFqn(),
				Type:   relationEdgeDominates,
				Target: relationValuePrefix + ordered[i].GetFqn(),
			})
		}
		projected.depth = relationBaseDepth + max(len(ordered)-1, 0)
	}
	for fqn, attributeAndValue := range decisionable {
		if attributeAndValue.GetAttribute().GetFqn() == definition.GetFqn() && !slices.Contains(valueFQNs, fqn) {
			valueFQNs = append(valueFQNs, fqn)
		}
	}

	for _, valueFQN := range valueFQNs {
		valueNode := relationValuePrefix + valueFQN
		addNode(valueNode, "attribute-value")
		for index, sm := range entitleable[valueFQN].GetValue().GetSubjectMappings() {
			mappingNode := subjectMappingNode(valueFQN, index, sm)
			addNode(mappingNode, "subject-mapping")
			for _, action := range sm.GetActions() {
				grant := grantEdgeType(action)
				projected.grants[grant] = action
				projected.scope.Edges = append(projected.scope.Edges, plotrelations.Edge{Source: mappingNode, Type: grant, Target: valueNode})
			}
		}
	}
	return projected
}

// matchedSubjectMappingNodes evaluates subject condition sets against the entity, exactly as
// EvaluateSubjectMappingsWithActions does, and returns the projection nodes of those that matched.
func matchedSubjectMappingNodes(
	decisionable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	entityRepresentation *entityresolutionV2.EntityRepresentation,
) ([]string, error) {
	valueFQNs := make([]string, 0, len(decisionable))
	for fqn := range decisionable {
		valueFQNs = append(valueFQNs, fqn)
	}
	slices.Sort(valueFQNs)

	matched := make(map[string]bool)
	nodes := make([]string, 0)
	for _, entity := range entityRepresentation.GetAdditionalProps() {
		flattened, err := flattening.Flatten(entity.AsMap())
		if err != nil {
			return nil, fmt.Errorf("failure to flatten entity for relationship evaluation: %w", err)
		}
		for _, valueFQN := range valueFQNs {
			for index, sm := range decisionable[valueFQN].GetValue().GetSubjectMappings() {
				node := subjectMappingNode(valueFQN, index, sm)
				if matched[node] {
					continue
				}
				ok := true
				for _, subjectSet := range sm.GetSubjectConditionSet().GetSubjectSets() {
					result, err := subjectmappingbuiltin.EvaluateSubjectSet(subjectSet, flattened)
					if err != nil {
						return nil, err
					}
					if !result {
						ok = false
						break
					}
				}
				if ok {
					matched[node] = true
					nodes = append(nodes, node)
				}
			}
		}
	}
	return nodes, nil
}

// reachRelations asks Plot which decisionable attribute values the entity can reach, once per
// required namespace, syncing the definition scopes the answer depends on in the same request.
func (p *PolicyDecisionPoint) reachRelations(
	ctx context.Context,
	l *logger.Logger,
	entityRepresentation *entityresolutionV2.EntityRepresentation,
	action *policy.Action,
	decisionable map[string]*attrs.GetAttributeValuesByFqnsResponse_AttributeAndValue,
	supplemental map[string][]*policy.Action,
) (*relationReach, error) {
	matched, err := matchedSubjectMappingNodes(decisionable, entityRepresentation)
	if err != nil {
		return nil, err
	}

	entityNode := relationEntityPrefix + entityRepresentation.GetOriginalId()
	overlay := make([]plotrelations.Edge, 0, len(matched)+len(supplemental))
	for _, node := range matched {
		overlay = append(overlay, plotrelations.Edge{Source: entityNode, Type: relationEdgeMatched, Target: node})
	}
	grants := make(map[string]*policy.Action)
	for fqn, actions := range supplemental {
		for _, a := range actions {
			grant := grantEdgeType(a)
			grants[grant] = a
			overlay = append(overlay, plotrelations.Edge{Source: entityNode, Type: grant, Target: relationValuePrefix + fqn})
		}
	}

	// Group targets by the namespace each definition requires for action matching.
	targetsByNamespace := make(map[string][]string)
	projected := make(map[string]bool)
	depth := relationBaseDepth
	var sync []plotrelations.Scope
	for fqn, attributeAndValue := range decisionable {
		definition := attributeAndValue.GetAttribute()
		namespaceFQN := definition.GetNamespace().GetFqn()
		targetsByNamespace[namespaceFQN] = append(targetsByNamespace[namespaceFQN], fqn)
		if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			for _, value := range definition.GetValues() {
				targetsByNamespace[namespaceFQN] = append(targetsByNamespace[namespaceFQN], value.GetFqn())
			}
		}
		if !projected[definition.GetFqn()] {
			projected[definition.GetFqn()] = true
			scope := projectDefinition(definition, decisionable, p.allEntitleableAttributesByValueFQN)
			sync = append(sync, scope.scope)
			maps.Copy(grants, scope.grants)
			depth = max(depth, scope.depth)
		}
	}
	slices.SortFunc(sync, func(a, b plotrelations.Scope) int { return strings.Compare(a.ID, b.ID) })

	reach := &relationReach{paths: make(map[string]map[string][]plotrelations.Step)}
	namespaces := make([]string, 0, len(targetsByNamespace))
	for ns := range targetsByNamespace {
		namespaces = append(namespaces, ns)
	}
	slices.Sort(namespaces)
	for i, namespaceFQN := range namespaces {
		edgeTypes := []string{relationEdgeMatched, relationEdgeDominates}
		for grant, candidate := range grants {
			if isRequestedActionMatch(ctx, l, action, namespaceFQN, candidate, p.namespacedPolicy) {
				edgeTypes = append(edgeTypes, grant)
			}
		}
		slices.Sort(edgeTypes)

		targets := slices.Compact(slices.Sorted(slices.Values(targetsByNamespace[namespaceFQN])))
		nodes := make([]string, len(targets))
		for j, fqn := range targets {
			nodes[j] = relationValuePrefix + fqn
		}
		request := plotrelations.ReachRequest{
			Sources:   []string{entityNode},
			Overlay:   overlay,
			EdgeTypes: edgeTypes,
			Targets:   nodes,
			MaxDepth:  min(depth, relationMaxDepth),
		}
		if i == 0 {
			request.Sync = sync
		} else {
			// Later namespaces read the revision the first query synced.
			revision := reach.revision
			request.At = &revision
		}
		response, err := p.relations.Reach(ctx, request)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRelationshipEngine, err)
		}
		if len(response.Results) != len(targets) {
			return nil, fmt.Errorf("%w: %d results for %d targets", ErrRelationshipEngine, len(response.Results), len(targets))
		}
		reach.revision, reach.digest = response.Revision, response.Digest
		byValue := make(map[string][]plotrelations.Step, len(targets))
		for j, result := range response.Results {
			if result.Target != nodes[j] {
				return nil, fmt.Errorf("%w: result %q for target %q", ErrRelationshipEngine, result.Target, nodes[j])
			}
			if result.Path != nil {
				byValue[targets[j]] = result.Path
			}
		}
		reach.paths[namespaceFQN] = byValue
	}
	l.DebugContext(ctx, "relationship engine answered",
		slog.String("engine", relationEngineName),
		slog.Uint64("revision", reach.revision),
		slog.String("digest", reach.digest),
		slog.Int("matched_subject_mappings", len(matched)),
	)
	return reach, nil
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
