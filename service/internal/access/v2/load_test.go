package access

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/plotrelations"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/require"
)

// Load tests against the federated coalition policy (see federation_test.go), at production
// scale. They run only when FEDERATION_LOAD is set:
//
//	FEDERATION_LOAD=1 PLOT_RELATIONS_BIN=... go test -timeout 0 -run 'TestFederated(Load|Soak)' -v ./internal/access/v2/
//
// Scale, all overridable:
//
//	FEDERATION_LOAD_PROGRAMS   program IDs in the policy          (default 50,000)
//	FEDERATION_LOAD_USERS      users, each with their own claims  (default 10,000)
//	FEDERATION_LOAD_OBJECTS    objects requests are drawn from    (default 1,000,000)
//	FEDERATION_LOAD_SECONDS    length of each load cell           (default 30)
//	FEDERATION_SOAK_SECONDS    length of the soak per engine      (default 300)
//	FEDERATION_SOAK_CHANGE     seconds between policy changes     (default 60)
//
// Each engine is one shared engine for all workers, as in the service: one PDP process holds one
// Plot client, and every request goes through it. Every decision is checked against the oracle
// for the policy the deciding PDP was built from; one wrong answer fails the run.

var errOracle = errors.New("decision disagrees with the oracle")

func loadEnabled(t *testing.T) {
	t.Helper()
	if os.Getenv("FEDERATION_LOAD") == "" {
		t.Skip("FEDERATION_LOAD not set")
	}
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	if v := os.Getenv(name); v != "" {
		n, err := strconv.Atoi(v)
		require.NoError(t, err, name)
		return n
	}
	return def
}

func envSeconds(t *testing.T, name string, def float64) time.Duration {
	t.Helper()
	if v := os.Getenv(name); v != "" {
		n, err := strconv.ParseFloat(v, 64)
		require.NoError(t, err, name)
		def = n
	}
	return time.Duration(def * float64(time.Second))
}

// loadEngine is an engine to measure. start launches its sidecar for one test, so engines never
// share a process tree and the sidecar's memory is its own.
type loadEngine struct {
	name  string
	plot  bool // per-request projection into Plot (ADR-0002)
	graph bool // the maintained policy graph (ADR-0006)
}

// loadEngines is the in-process engine and, when PLOT_RELATIONS_BIN is set, Plot projected per
// request and Plot as a maintained policy graph. The reference engine is a test double, so its
// throughput says nothing about production.
func loadEngines(t *testing.T) []loadEngine {
	t.Helper()
	engines := []loadEngine{{name: "in-process"}}
	if os.Getenv("PLOT_RELATIONS_BIN") != "" {
		engines = append(engines, loadEngine{name: "plot", plot: true}, loadEngine{name: "plot-graph", graph: true})
	} else {
		t.Log("PLOT_RELATIONS_BIN not set: measuring the in-process engine only")
	}
	return engines
}

func (e loadEngine) start(t *testing.T) fedEngine {
	t.Helper()
	out := fedEngine{name: e.name, graph: e.graph}
	if e.plot {
		out.opts = []PDPOption{WithRelationshipEngine(relationEngines()["plot"](t))}
	}
	return out
}

// loadGraph is a policy graph over a federation's policy, held in a sidecar that keeps the last
// 16 revisions. refresh reads the federation's policy into the graph, as the service does every
// refresh_interval, and returns the new snapshot.
type loadGraph struct {
	store *graphPolicyStore
	graph *PolicyGraph
}

func newLoadGraph(ctx context.Context, t *testing.T) *loadGraph {
	t.Helper()
	client, err := plotrelations.NewClient(plotrelations.Config{
		Command: os.Getenv("PLOT_RELATIONS_BIN"),
		Args:    []string{"--retain", "16"},
		Timeout: 10 * time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	store := &graphPolicyStore{}
	graph, err := NewPolicyGraph(ctx, benchLogger(t), store, client, PolicyGraphConfig{})
	require.NoError(t, err)
	t.Cleanup(graph.Stop)
	return &loadGraph{store: store, graph: graph}
}

func (g *loadGraph) refresh(ctx context.Context, f *federation) (*PolicySnapshot, time.Duration, error) {
	g.store.set(f.definitions(fedNations, nil), f.mappings(nil)...)
	start := time.Now()
	snapshot, err := g.graph.Refresh(ctx)
	return snapshot, time.Since(start), err
}

// loadFixture is a production-scale federation and the requests drawn from it.
type loadFixture struct {
	f        *federation
	entities []*entityresolutionV2.EntityRepresentation
	singles  [][]int // per user, objects for one-object requests
	sweeps   [][]int // per user, one 200-object request
	batches  [][]int // per user, one 10-object request
	warm     []int   // objects that between them carry every program
}

func newLoadFixture(t *testing.T) *loadFixture {
	t.Helper()
	start := time.Now()
	programs := envInt(t, "FEDERATION_LOAD_PROGRAMS", 50_000)
	users := envInt(t, "FEDERATION_LOAD_USERS", 10_000)
	objects := envInt(t, "FEDERATION_LOAD_OBJECTS", 1_000_000)
	fx := &loadFixture{f: newFederation(20261224, programs, users, objects)}
	fx.entities = make([]*entityresolutionV2.EntityRepresentation, users)
	for u, user := range fx.f.users {
		fx.entities[u] = user.entity(t)
	}
	fx.singles = fx.f.sampleBatches(11, 64)
	fx.sweeps = fx.f.sampleBatches(13, 200)
	fx.batches = fx.f.sampleBatches(7, 10)
	seen := make(map[int]bool, programs)
	for i, o := range fx.f.objects {
		fresh := false
		for _, p := range o.programs {
			if !seen[p] {
				seen[p], fresh = true, true
			}
		}
		if fresh || i < len(fedNations)*len(fedLevels) {
			fx.warm = append(fx.warm, i)
		}
	}
	permits, total := 0, 0
	for u, batch := range fx.singles {
		for _, o := range batch {
			total++
			if fx.f.may(fx.f.users[u], fx.f.objects[o]) {
				permits++
			}
		}
	}
	t.Logf("fixture: programs=%d users=%d objects=%d (programs carried by objects: %d); %.0f%% of sampled single requests are permits; built in %s",
		programs, users, objects, len(seen), 100*float64(permits)/float64(total), time.Since(start).Round(time.Millisecond))
	return fx
}

// sampleBatches is batches for corpora too large to check every user against every object: each
// user's readable objects are found by sampling rather than by a full scan.
func (f *federation) sampleBatches(seed uint64, size int) [][]int {
	out := make([][]int, len(f.users))
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range next {
				rng := rand.New(rand.NewPCG(seed, uint64(u)))
				var readable []int
				for range 4000 {
					o := rng.IntN(len(f.objects))
					if f.may(f.users[u], f.objects[o]) {
						readable = append(readable, o)
						if len(readable) == 64 {
							break
						}
					}
				}
				batch := make([]int, 0, size)
				for k := range size {
					if k%2 == 0 && len(readable) > 0 {
						batch = append(batch, readable[rng.IntN(len(readable))])
					} else {
						batch = append(batch, rng.IntN(len(f.objects)))
					}
				}
				out[u] = batch
			}
		}()
	}
	for u := range f.users {
		next <- u
	}
	close(next)
	wg.Wait()
	return out
}

// clone copies the policy state that changes, so an oracle can keep answering for the policy as
// it was.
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

// change is one routine coalition policy change at scale: an owner withdraws one level's
// agreement with a partner, another owner adds one, a percent of programs close and half of the
// closed ones reopen. Unlike mutate it does not touch every program objects carry, so permits
// survive many changes.
func (f *federation) change(seed uint64) *federation {
	c := f.clone()
	rng := rand.New(rand.NewPCG(seed, ^seed))
	owner := fedNations[rng.IntN(len(fedNations))]
	level := rng.IntN(len(fedLevels))
	if partners := c.partners[owner][level]; len(partners) > 0 {
		drop := rng.IntN(len(partners))
		c.partners[owner][level] = slices.Delete(partners, drop, drop+1)
	}
	owner = fedNations[rng.IntN(len(fedNations))]
	level = rng.IntN(len(fedLevels))
	for _, n := range fedNations {
		if n != owner && !slices.Contains(c.partners[owner][level], n) {
			c.partners[owner][level] = append(c.partners[owner][level], n)
			break
		}
	}
	for p := range c.revoked {
		if rng.IntN(2) == 0 {
			delete(c.revoked, p)
		}
	}
	for range c.programs / 100 {
		c.revoked[rng.IntN(c.programs)] = true
	}
	return c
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

func (f *federation) buildFullPDP(ctx context.Context, l *logger.Logger, opts []PDPOption) (*PolicyDecisionPoint, error) {
	return NewPolicyDecisionPoint(ctx, l, f.definitions(fedNations, nil), f.mappings(nil), nil, false, false, opts...)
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

// histogram records latencies in buckets 5% wide, so long runs need constant memory.
type histogram struct {
	counts [512]uint64
	n      uint64
}

var histogramBase = math.Log(1.05)

func (h *histogram) add(d time.Duration) {
	b := 0
	if d > time.Microsecond {
		b = min(len(h.counts)-1, int(math.Log(float64(d/time.Microsecond))/histogramBase))
	}
	h.counts[b]++
	h.n++
}

func (h *histogram) merge(o *histogram) {
	for i, c := range o.counts {
		h.counts[i] += c
	}
	h.n += o.n
}

func (h *histogram) quantile(q float64) time.Duration {
	if h.n == 0 {
		return 0
	}
	want := uint64(math.Ceil(q * float64(h.n)))
	var seen uint64
	for i, c := range h.counts {
		seen += c
		if seen >= want {
			return time.Duration(math.Exp(float64(i+1)*histogramBase)) * time.Microsecond
		}
	}
	return 0
}

type loadResult struct {
	ops, decisions int
	elapsed        time.Duration
	latency        histogram
}

func (r loadResult) String() string {
	seconds := r.elapsed.Seconds()
	return fmt.Sprintf("%9.0f req/s %10.0f decisions/s   p50 %8s   p99 %8s   p99.9 %8s",
		float64(r.ops)/seconds, float64(r.decisions)/seconds,
		roundLatency(r.latency.quantile(0.50)), roundLatency(r.latency.quantile(0.99)), roundLatency(r.latency.quantile(0.999)))
}

func roundLatency(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d.Round(10 * time.Microsecond)
	}
	return d.Round(100 * time.Microsecond)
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
			var local histogram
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
				local.add(time.Since(start))
				ops++
				decisions += n
			}
			mu.Lock()
			result.ops += ops
			result.decisions += decisions
			result.latency.merge(&local)
			mu.Unlock()
		}()
	}
	wg.Wait()
	result.elapsed = time.Since(startedAt)
	return result, firstErr
}

// sidecarRSS returns the resident memory of this process's child processes (the Plot sidecar),
// or 0 when there are none.
func sidecarRSS() int64 {
	out, err := exec.Command("ps", "-axo", "ppid=,rss=").Output()
	if err != nil {
		return 0
	}
	var total int64
	me := strconv.Itoa(os.Getpid())
	for _, line := range bytes.Split(out, []byte("\n")) {
		fields := strings.Fields(string(line))
		if len(fields) == 2 && fields[0] == me {
			kb, _ := strconv.ParseInt(fields[1], 10, 64)
			total += kb << 10
		}
	}
	return total
}

// TestFederatedLoad measures throughput and latency of the workloads an OpenTDF platform serves,
// at increasing concurrency, with every decision checked against the oracle. Each engine is
// measured once cold, then warm:
//
//   - interactive/cached: one user opens one file; the PDP holds all policy (entitlement cache).
//   - interactive/jit: the same, with a PDP built per request from a targeted policy read, as the
//     authorization service does.
//   - analyst-sweep: an analyst asks which of 200 files they may read (bulk triage, inventory).
//   - entitlements: an analyst lists everything they are entitled to across the policy.
func TestFederatedLoad(t *testing.T) {
	loadEnabled(t)
	ctx := t.Context()
	duration := envSeconds(t, "FEDERATION_LOAD_SECONDS", 30)
	l := benchLogger(t)
	fx := newLoadFixture(t)
	f := fx.f

	type workload struct {
		name string
		op   func(pdp *PolicyDecisionPoint, opts []PDPOption) func(worker, i int) (int, error)
	}
	pick := func(worker, i int) int { return (worker*7919 + i*104729) % len(f.users) }
	workloads := []workload{
		{"interactive/cached", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				_, err := checkDecision(ctx, pdp, f, f.users[u], fx.entities[u], []int{fx.singles[u][i%len(fx.singles[u])]})
				return 1, err
			}
		}},
		{"interactive/jit", func(_ *PolicyDecisionPoint, opts []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				objects := []int{fx.singles[u][i%len(fx.singles[u])]}
				pdp, err := f.buildTargetedPDP(ctx, l, objects, opts)
				if err != nil {
					return 0, err
				}
				_, err = checkDecision(ctx, pdp, f, f.users[u], fx.entities[u], objects)
				return 1, err
			}
		}},
		{"analyst-sweep", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				_, err := checkDecision(ctx, pdp, f, f.users[u], fx.entities[u], fx.sweeps[u])
				return len(fx.sweeps[u]), err
			}
		}},
		{"entitlements", func(pdp *PolicyDecisionPoint, _ []PDPOption) func(int, int) (int, error) {
			return func(w, i int) (int, error) {
				u := pick(w, i)
				got, err := pdp.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{fx.entities[u]}, nil, true)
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
	logLine := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		t.Log(line)
		report.WriteString(line + "\n")
	}
	for _, le := range loadEngines(t) {
		t.Run(le.name, func(t *testing.T) {
			engine := le.start(t)
			start := time.Now()
			var pdp *PolicyDecisionPoint
			if engine.graph {
				snapshot, took, err := newLoadGraph(ctx, t).refresh(ctx, f)
				require.NoError(t, err)
				pdp = snapshot.pdp
				logLine("%-10s policy graph loaded in %s (%d scopes, revision %d)", engine.name, took.Round(time.Millisecond), snapshot.ScopesSent, snapshot.Revision)
			} else {
				pdp = f.fullPDP(ctx, t, engine.opts)
				logLine("%-10s full PDP built in %s", engine.name, time.Since(start).Round(time.Millisecond))
				// Cold start: the engine has seen none of the policy, as after a restart.
				cold, err := runLoad(32, duration, workloads[1].op(pdp, engine.opts))
				require.NoError(t, err, "%s cold start", engine.name)
				logLine("%-10s %-19s x%-3d %s", engine.name, "cold-start/jit", 32, cold)
				// Warm: decide objects carrying every program, so later cells measure steady state.
				start = time.Now()
				for i := 0; i < len(fx.warm); i += 200 {
					_, err := checkDecision(ctx, pdp, f, f.users[0], fx.entities[0], fx.warm[i:min(i+200, len(fx.warm))])
					require.NoError(t, err)
				}
				logLine("%-10s warmed %d objects in %s", engine.name, len(fx.warm), time.Since(start).Round(time.Millisecond))
			}
			for _, w := range workloads {
				if engine.graph && w.name == "interactive/jit" {
					continue // the graph's PDP is already built: same as interactive/cached
				}
				for _, workers := range []int{1, 16, 64} {
					result, err := runLoad(workers, duration, w.op(pdp, engine.opts))
					require.NoError(t, err, "%s %s x%d", engine.name, w.name, workers)
					logLine("%-10s %-19s x%-3d %s", engine.name, w.name, workers, result)
				}
			}
			if engine.graph {
				logLine("%-10s sidecar resident memory %d MiB", engine.name, sidecarRSS()>>20)
			}
		})
	}
	t.Log("\n" + report.String())
}

// TestFederatedSoak runs the service's mixed traffic for minutes per engine while policy keeps
// changing, and reports every window so drift in throughput, latency or memory shows:
//
//   - 80% interactive: one object, PDP built per request from a targeted policy read (the
//     plot-graph engine decides on the maintained graph's snapshot instead, with no build).
//   - 15% analyst sweeps: 200 objects, the same.
//   - 5% entitlement listings from a full PDP rebuilt at each policy change (the entitlement
//     cache).
//
// Policy changes every FEDERATION_SOAK_CHANGE seconds. After each change a quarter of the workers
// keep using the previous policy for a quarter of the interval, as in-flight requests and replicas
// whose cache has not refreshed do, so two policies are synced into one Plot sidecar at once.
func TestFederatedSoak(t *testing.T) {
	loadEnabled(t)
	ctx := t.Context()
	duration := envSeconds(t, "FEDERATION_SOAK_SECONDS", 300)
	interval := envSeconds(t, "FEDERATION_SOAK_CHANGE", 60)
	const (
		workers = 32
		window  = 10 * time.Second
	)
	l := benchLogger(t)
	fx := newLoadFixture(t)

	for _, le := range loadEngines(t) {
		t.Run(le.name, func(t *testing.T) {
			engine := le.start(t)
			type generation struct {
				oracle *federation
				full   *PolicyDecisionPoint
			}
			var maintained *loadGraph
			if engine.graph {
				maintained = newLoadGraph(ctx, t)
			}
			var refreshes []string
			newGeneration := func(oracle *federation) *generation {
				if maintained != nil {
					snapshot, took, err := maintained.refresh(ctx, oracle)
					require.NoError(t, err)
					refreshes = append(refreshes, fmt.Sprintf("refresh %d: %s, %d scopes sent, revision %d (changed=%v)",
						len(refreshes), took.Round(time.Millisecond), snapshot.ScopesSent, snapshot.Revision, snapshot.Changed))
					return &generation{oracle: oracle, full: snapshot.pdp}
				}
				full, err := oracle.buildFullPDP(ctx, l, engine.opts)
				require.NoError(t, err)
				return &generation{oracle: oracle, full: full}
			}
			var current, previous atomic.Pointer[generation]
			first := newGeneration(fx.f.clone())
			current.Store(first)
			previous.Store(first)
			var lagUntil atomic.Int64

			windows := int(duration/window) + 1
			type windowStats struct {
				ops, decisions, oldPolicy int
				latency                   histogram
				revisions                 map[uint64]bool
			}
			stats := make([]windowStats, windows)
			for i := range stats {
				stats[i].revisions = make(map[uint64]bool)
			}
			heap := make([]uint64, windows)
			sidecar := make([]int64, windows)
			var mu sync.Mutex
			started := time.Now()

			stop := make(chan struct{})
			var background sync.WaitGroup
			var changes atomic.Int32
			background.Add(2)
			go func() {
				defer background.Done()
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for seed := uint64(1); ; seed++ {
					select {
					case <-stop:
						return
					case <-ticker.C:
					}
					next := newGeneration(current.Load().oracle.change(seed))
					previous.Store(current.Load())
					lagUntil.Store(time.Now().Add(interval / 4).UnixNano())
					current.Store(next)
					changes.Add(1)
				}
			}()
			go func() {
				defer background.Done()
				ticker := time.NewTicker(window)
				defer ticker.Stop()
				for {
					select {
					case <-stop:
						return
					case <-ticker.C:
					}
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					i := max(0, min(windows-1, int(time.Since(started)/window)-1))
					heap[i], sidecar[i] = m.HeapAlloc, sidecarRSS()
				}
			}()

			op := func(w, i int) (int, error) {
				gen := current.Load()
				old := w%4 == 0 && time.Now().UnixNano() < lagUntil.Load()
				if old {
					gen = previous.Load()
				}
				u := (w*7919 + i*104729) % len(fx.f.users)
				user, entity := gen.oracle.users[u], fx.entities[u]
				start := time.Now()
				var (
					n    int
					seen []uint64
					err  error
				)
				switch r := i % 20; {
				case r == 0:
					got, gerr := gen.full.GetEntitlements(ctx, []*entityresolutionV2.EntityRepresentation{entity}, nil, true)
					if gerr == nil && len(got) != 1 {
						gerr = fmt.Errorf("%d entitlement sets for one entity", len(got))
					}
					n, err = 1, gerr
				case r <= 3:
					pdp := gen.full
					if !engine.graph {
						pdp, err = gen.oracle.buildTargetedPDP(ctx, l, fx.sweeps[u], engine.opts)
					}
					if err == nil {
						seen, err = checkDecision(ctx, pdp, gen.oracle, user, entity, fx.sweeps[u])
					}
					n = len(fx.sweeps[u])
				default:
					objects := []int{fx.singles[u][i%len(fx.singles[u])]}
					pdp := gen.full
					if !engine.graph {
						pdp, err = gen.oracle.buildTargetedPDP(ctx, l, objects, engine.opts)
					}
					if err == nil {
						seen, err = checkDecision(ctx, pdp, gen.oracle, user, entity, objects)
					}
					n = 1
				}
				if err != nil {
					return 0, err
				}
				elapsed := time.Since(start)
				win := min(windows-1, int(time.Since(started)/window))
				mu.Lock()
				s := &stats[win]
				s.ops++
				s.decisions += n
				s.latency.add(elapsed)
				if old {
					s.oldPolicy += n
				}
				for _, r := range seen {
					s.revisions[r] = true
				}
				mu.Unlock()
				return n, nil
			}
			result, err := runLoad(workers, duration, op)
			close(stop)
			background.Wait()
			require.NoError(t, err)

			var report strings.Builder
			fmt.Fprintf(&report, "%s soak: x%d, %s, policy change every %s (%d changes); every decision matched the oracle\n",
				engine.name, workers, duration, interval, changes.Load())
			fmt.Fprintf(&report, "  total %s\n", result)
			for _, line := range refreshes {
				fmt.Fprintf(&report, "  %s\n", line)
			}
			for i, s := range stats {
				if s.ops == 0 {
					continue
				}
				secs := window.Seconds()
				if end := time.Duration(i+1) * window; end > result.elapsed {
					secs = (result.elapsed - time.Duration(i)*window).Seconds()
				}
				if secs < 1 {
					continue // the tail after the deadline: too short to report
				}
				memory := "heap      -  sidecar     -"
				if heap[i] > 0 {
					memory = fmt.Sprintf("heap %5d MiB  sidecar %5d MiB", heap[i]>>20, sidecar[i]>>20)
				}
				fmt.Fprintf(&report, "  %4ds  %7.0f req/s %9.0f decisions/s  p50 %8s  p99 %8s  old-policy %7d  revisions %4d  %s\n",
					i*int(window.Seconds()), float64(s.ops)/secs, float64(s.decisions)/secs,
					roundLatency(s.latency.quantile(0.5)), roundLatency(s.latency.quantile(0.99)),
					s.oldPolicy, len(s.revisions), memory)
			}
			t.Log("\n" + report.String())
		})
	}
}
