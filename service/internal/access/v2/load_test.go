package access

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/require"
)

// Load tests against the federated coalition policy (see federation_test.go). They run only when
// FEDERATION_LOAD is set, because each takes a minute or more:
//
//	FEDERATION_LOAD=1 PLOT_RELATIONS_BIN=... go test -run 'TestFederatedLoad' -v ./internal/access/v2/
//
// FEDERATION_LOAD_SECONDS sets how long each measurement runs (default 2).
//
// Each engine is one shared engine for all workers, as in the service: one PDP process holds one
// Plot client, and every request goes through it.

var errOracle = errors.New("decision disagrees with the oracle")

func loadEnabled(t *testing.T) {
	t.Helper()
	if os.Getenv("FEDERATION_LOAD") == "" {
		t.Skip("FEDERATION_LOAD not set")
	}
}

func loadDuration(t *testing.T) time.Duration {
	t.Helper()
	if v := os.Getenv("FEDERATION_LOAD_SECONDS"); v != "" {
		n, err := strconv.ParseFloat(v, 64)
		require.NoError(t, err)
		return time.Duration(n * float64(time.Second))
	}
	return 2 * time.Second
}

// loadEngines is the in-process engine and, when PLOT_RELATIONS_BIN is set, Plot. The reference
// engine is a test double, so its throughput says nothing about production.
func loadEngines(t *testing.T) []fedEngine {
	t.Helper()
	engines := []fedEngine{{name: "in-process"}}
	if newEngine, ok := relationEngines()["plot"]; ok {
		engines = append(engines, fedEngine{name: "plot", opts: []PDPOption{WithRelationshipEngine(newEngine(t))}})
	} else {
		t.Log("PLOT_RELATIONS_BIN not set: measuring the in-process engine only")
	}
	return engines
}

// clone copies the policy state that mutate changes, so an oracle can keep answering for the
// policy as it was.
func (f *federation) clone() *federation {
	c := *f
	c.partners = make(map[string][][]string, len(f.partners))
	for owner, levels := range f.partners {
		c.partners[owner] = make([][]string, len(levels))
		for level, nations := range levels {
			c.partners[owner][level] = slices.Clone(nations)
		}
	}
	c.revoked = make(map[int]bool, len(f.revoked))
	for p := range f.revoked {
		c.revoked[p] = true
	}
	return &c
}

// buildTargetedPDP is targetedPDP without testing.TB, for use from worker goroutines.
func (f *federation) buildTargetedPDP(ctx context.Context, l *logger.Logger, objects []int, opts []PDPOption) (*PolicyDecisionPoint, error) {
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
	return NewPolicyDecisionPoint(ctx, l, f.definitions(owners, only), f.mappings(only), nil, false, false, opts...)
}

// checkDecision decides objects for one user and compares every result with the oracle. It
// returns the Plot revisions the results cite.
func checkDecision(
	ctx context.Context,
	pdp *PolicyDecisionPoint,
	oracle *federation,
	user fedUser,
	entity *entityresolutionV2.EntityRepresentation,
	objects []int,
) ([]uint64, error) {
	decision, _, err := pdp.GetDecision(ctx, entity, &policy.Action{Name: "read"}, fedResources(objects, oracle))
	if err != nil {
		return nil, err
	}
	if len(decision.Results) != len(objects) {
		return nil, fmt.Errorf("%d results for %d objects", len(decision.Results), len(objects))
	}
	var revisions []uint64
	for j, result := range decision.Results {
		object := objects[j]
		if result.ResourceID != strconv.Itoa(object) {
			return nil, fmt.Errorf("result for %s, want object %d", result.ResourceID, object)
		}
		if want := oracle.may(user, oracle.objects[object]); result.Entitled != want {
			return nil, fmt.Errorf("%w: %s on object %d: got %v, want %v", errOracle, user.id, object, result.Entitled, want)
		}
		if result.RelationEvidence != nil {
			revisions = append(revisions, result.RelationEvidence.Revision)
		}
	}
	return revisions, nil
}

type loadResult struct {
	ops, decisions int
	elapsed        time.Duration
	latencies      []time.Duration
}

func (r loadResult) String() string {
	seconds := r.elapsed.Seconds()
	return fmt.Sprintf("%9.0f req/s %10.0f decisions/s   p50 %8s   p99 %8s",
		float64(r.ops)/seconds, float64(r.decisions)/seconds,
		r.percentile(0.50).Round(10*time.Microsecond), r.percentile(0.99).Round(10*time.Microsecond))
}

func (r loadResult) percentile(p float64) time.Duration {
	if len(r.latencies) == 0 {
		return 0
	}
	return r.latencies[min(len(r.latencies)-1, int(p*float64(len(r.latencies))))]
}

// runLoad calls op from the given number of workers for the duration. op returns how many
// decisions the request carried. The first error stops the run.
func runLoad(workers int, duration time.Duration, op func(worker, i int) (int, error)) (loadResult, error) {
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		result    loadResult
		firstErr  error
		failed    atomic.Bool
		deadline  = time.Now().Add(duration)
		startedAt = time.Now()
	)
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var local []time.Duration
			ops, decisions := 0, 0
			for i := 0; time.Now().Before(deadline) && !failed.Load(); i++ {
				start := time.Now()
				n, err := op(w, i)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					failed.Store(true)
					return
				}
				local = append(local, time.Since(start))
				ops++
				decisions += n
			}
			mu.Lock()
			result.ops += ops
			result.decisions += decisions
			result.latencies = append(result.latencies, local...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	result.elapsed = time.Since(startedAt)
	slices.Sort(result.latencies)
	return result, firstErr
}

// TestFederatedLoad measures throughput and latency of the workloads an OpenTDF platform serves,
// at increasing concurrency, with every decision checked against the oracle. Each engine is
// measured once cold, then warm:
//
//   - interactive/cached: one user opens one file; the PDP holds all policy (entitlement cache).
//   - interactive/jit: the same, with a PDP built per request from a targeted policy read.
//   - analyst-sweep: an analyst asks which of 200 files they may read (bulk triage, inventory).
//   - entitlements: an analyst lists everything they are entitled to across the policy.
func TestFederatedLoad(t *testing.T) {
	loadEnabled(t)
	ctx := t.Context()
	duration := loadDuration(t)
	l := benchLogger(t)
	f := newFederation(20261224, fedPrograms(t), 120, 2000)
	entities := make([]*entityresolutionV2.EntityRepresentation, len(f.users))
	for u, user := range f.users {
		entities[u] = user.entity(t)
	}
	singles := f.batches(11, 64)
	sweeps := f.batches(13, 200)

	type workload struct {
		name string
		op   func(pdp *PolicyDecisionPoint, opts []PDPOption) func(worker, i int) (int, error)
	}
	pick := func(worker, i int) int { return (worker*7919 + i) % len(f.users) }
	workloads := []workload{
		{"interactive/cached", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				objects := []int{singles[u][i%len(singles[u])]}
				_, err := checkDecision(ctx, pdp, f, f.users[u], entities[u], objects)
				return 1, err
			}
		}},
		{"interactive/jit", func(_ *PolicyDecisionPoint, opts []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				objects := []int{singles[u][i%len(singles[u])]}
				pdp, err := f.buildTargetedPDP(ctx, l, objects, opts)
				if err != nil {
					return 0, err
				}
				_, err = checkDecision(ctx, pdp, f, f.users[u], entities[u], objects)
				return 1, err
			}
		}},
		{"analyst-sweep", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				_, err := checkDecision(ctx, pdp, f, f.users[u], entities[u], sweeps[u])
				return len(sweeps[u]), err
			}
		}},
		{"entitlements", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				got, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{entities[u]}, nil, true)
				if err != nil {
					return 0, err
				}
				if len(got) != 1 {
					return 0, fmt.Errorf("%d entitlement sets for one entity", len(got))
				}
				return 1, nil
			}
		}},
	}

	var report strings.Builder
	fmt.Fprintf(&report, "programs=%d users=%d objects=%d, %s per cell\n", f.programs, len(f.users), len(f.objects), duration)
	for _, engine := range loadEngines(t) {
		pdp := f.fullPDP(ctx, t, engine.opts)
		// Cold start: the engine has seen none of the policy, as after a restart. Each value's
		// first sync commits a revision while other requests are deciding.
		cold, err := runLoad(32, duration, workloads[0].op(pdp, engine.opts))
		require.NoError(t, err, "%s cold start", engine.name)
		line := fmt.Sprintf("%-10s %-19s x%-3d %s", engine.name, "cold-start/cached", 32, cold)
		t.Log(line)
		report.WriteString(line + "\n")
		// Warm: every object decided once, so later cells measure steady state.
		for start := 0; start < len(f.objects); start += 100 {
			objects := make([]int, 0, 100)
			for o := start; o < min(start+100, len(f.objects)); o++ {
				objects = append(objects, o)
			}
			_, err := checkDecision(ctx, pdp, f, f.users[0], entities[0], objects)
			require.NoError(t, err)
		}
		for _, w := range workloads {
			for _, workers := range []int{1, 8, 32} {
				result, err := runLoad(workers, duration, w.op(pdp, engine.opts))
				require.NoError(t, err, "%s %s x%d", engine.name, w.name, workers)
				line = fmt.Sprintf("%-10s %-19s x%-3d %s", engine.name, w.name, workers, result)
				t.Log(line)
				report.WriteString(line + "\n")
			}
		}
	}
	t.Log("\n" + report.String())
}

// TestFederatedLoadUnderPolicyChange decides continuously from many workers while the policy
// changes, and checks every decision against the oracle for the policy the deciding PDP was built
// from. A quarter of the workers keep using the old policy for a while after the change, as
// in-flight requests and replicas whose cache has not refreshed do, so old and new policy are
// synced into the same Plot sidecar concurrently.
func TestFederatedLoadUnderPolicyChange(t *testing.T) {
	loadEnabled(t)
	ctx := t.Context()
	duration := loadDuration(t)
	l := benchLogger(t)
	f := newFederation(20261224, fedPrograms(t), 120, 2000)
	entities := make([]*entityresolutionV2.EntityRepresentation, len(f.users))
	for u, user := range f.users {
		entities[u] = user.entity(t)
	}
	batches := f.batches(7, 10)
	before := f.clone()
	after := f.clone()
	after.mutate(99)

	changed := 0
	for u, user := range f.users {
		for _, o := range batches[u] {
			if before.may(user, f.objects[o]) != after.may(user, f.objects[o]) {
				changed++
			}
		}
	}
	require.Positive(t, changed, "the policy change should flip decisions")

	// The reference engine is left out: it reads only the current revision, so concurrent syncs
	// from old and new policy break its pinned reads, which Plot answers from history.
	const workers = 16
	for _, engine := range loadEngines(t) {
		t.Run(engine.name, func(t *testing.T) {
			var current atomic.Pointer[federation]
			current.Store(before)
			var lagUntil atomic.Int64 // unix nanos until which lagging workers keep the old policy
			var mu sync.Mutex
			revisions := make(map[uint64]int)
			decided := map[string]int{}
			op := func(w, i int) (int, error) {
				oracle := current.Load()
				if w%4 == 0 && time.Now().UnixNano() < lagUntil.Load() {
					oracle = before
				}
				u := (w*7919 + i) % len(f.users)
				pdp, err := oracle.buildTargetedPDP(ctx, l, batches[u], engine.opts)
				if err != nil {
					return 0, err
				}
				seen, err := checkDecision(ctx, pdp, oracle, oracle.users[u], entities[u], batches[u])
				if err != nil {
					return 0, err
				}
				mu.Lock()
				for _, r := range seen {
					revisions[r]++
				}
				if oracle == before {
					decided["old policy"] += len(batches[u])
				} else {
					decided["new policy"] += len(batches[u])
				}
				mu.Unlock()
				return len(batches[u]), nil
			}
			go func() {
				time.Sleep(duration / 2)
				lagUntil.Store(time.Now().Add(duration / 4).UnixNano())
				current.Store(after)
			}()
			result, err := runLoad(workers, duration, op)
			require.NoError(t, err)
			require.Positive(t, decided["old policy"])
			require.Positive(t, decided["new policy"])
			t.Logf("%-10s x%d %s", engine.name, workers, result)
			t.Logf("%-10s decisions checked: %d old policy, %d new policy (%d flip between them); %d distinct Plot revisions cited",
				engine.name, decided["old policy"], decided["new policy"], changed, len(revisions))
		})
	}
}
