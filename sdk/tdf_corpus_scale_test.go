package sdk

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Test_CorpusAtScale runs the analytic use cases of Test_CorpusInspection over a corpus on disk
// of a production size: by default a million TDFs per container. It runs only when
// TDF_CORPUS_DIR names a directory for the corpus; the corpus is kept there, so later runs skip
// generation. Delete the directory when done.
//
//	TDF_CORPUS_DIR=/tmp/tdf-corpus go test -timeout 0 -run '^Test_CorpusAtScale$' -v .
//
// TDF_CORPUS_SCALE sets the objects per container (default 1,000,000). Payloads are 4 to 60
// KiB. Every tenth object has one payload byte flipped on disk. What each object holds is
// regenerated from its index, so every answer is checked without storing an index.
//
// The corpus is read through the file system. Right after generation much of it is in the page
// cache; the numbers are for local files, not object storage, where each read run is a request.
func Test_CorpusAtScale(t *testing.T) {
	dir := os.Getenv("TDF_CORPUS_DIR")
	if dir == "" {
		t.Skip("TDF_CORPUS_DIR not set")
	}
	n := 1_000_000
	if v := os.Getenv("TDF_CORPUS_SCALE"); v != "" {
		var err error
		n, err = strconv.Atoi(v)
		require.NoError(t, err)
	}
	kas := newChunkedFakeKAS(t)
	t.Cleanup(kas.server.Close)
	s := newChunkedTestSDK(t)

	truth := make([]corpusObject, n)
	for i := range truth {
		truth[i] = scaleObject(i)
	}

	for _, c := range benchContainers {
		root := filepath.Join(dir, c.name)
		stored := generateScaleCorpus(t, s, kas, c.tdf, root, n)
		t.Logf("%-4s corpus: %d objects, %.1f GiB on disk", c.name, n, float64(stored)/(1<<30))

		var inventory []inventoryEntry
		for _, workers := range []int{1, 8, 32} {
			var stats inspectStats
			inventory, stats = inspectScaleCorpus(t, root, n, workers)
			t.Logf("%-4s inventory x%-2d: %.0f objects/s (%s); read %.2f%% of stored bytes, %.1f read runs per object",
				c.name, workers, float64(n)/stats.elapsed.Seconds(), stats.elapsed.Round(time.Millisecond),
				100*float64(stats.bytes)/float64(stored), float64(stats.runs)/float64(n))
		}
		checkTriage(t, c.name, truth, inventory)

		start := time.Now()
		v := validateScaleCorpus(t, root, n, runtime.GOMAXPROCS(0))
		detected, missed, falseAlarms, corrupted := v.detected, v.missed, v.falseAlarms, v.corrupted
		elapsed := time.Since(start)
		t.Logf("%-4s keyless validation x%d: %d of %d corrupted objects detected, %d missed, %d false alarms; %.0f objects/s, %.0f MiB/s",
			c.name, runtime.GOMAXPROCS(0), detected, corrupted, missed, falseAlarms,
			float64(n)/elapsed.Seconds(), float64(stored)/(1<<20)/elapsed.Seconds())
		require.Zero(t, falseAlarms, c.name)
		if c.name == containerKeepName {
			require.Equal(t, corrupted, detected, "keep must detect every corrupted object without a key")
		} else {
			require.Zero(t, detected, "zip has no keyless payload check; update the brief if this changes")
		}
	}
}

// scaleObject is what object i of the scale corpus holds: a key from one of two KAS keys, a
// classification under one of ten nations, a release list, and up to three of 5,000 programs.
func scaleObject(i int) corpusObject {
	rng := rand.New(rand.NewPCG(20261225, uint64(i)))
	kids := []string{"kas-a-2025", "kas-b-2026"}
	levels := []string{"unclassified", "confidential", "secret", "topsecret"}
	o := corpusObject{kid: kids[rng.IntN(len(kids))], corrupt: i%10 == 0}
	owner := corpusNations[rng.IntN(len(corpusNations))]
	o.fqns = append(o.fqns, "https://"+owner+".example/attr/classification/value/"+levels[rng.IntN(len(levels))])
	for _, nation := range corpusNations {
		if nation == owner || rng.Float64() < 0.3 {
			o.fqns = append(o.fqns, "https://coalition.example/attr/rel-to/value/"+nation)
		}
	}
	for range rng.IntN(4) {
		o.fqns = append(o.fqns, fmt.Sprintf("https://sap.example/attr/program/value/p%04d", rng.IntN(5000)))
	}
	slices.Sort(o.fqns)
	o.fqns = slices.Compact(o.fqns)
	o.size = 4<<10 + rng.IntN(56<<10)
	return o
}

func scalePath(root string, i int) string {
	return filepath.Join(root, fmt.Sprintf("%04d", i/1000), strconv.Itoa(i)+".tdf")
}

// forEachObject calls fn for objects 0..n-1 from the given number of workers and returns the
// first error.
func forEachObject(n, workers int, fn func(i int) error) error {
	var (
		wg       sync.WaitGroup
		next     atomic.Int64
		mu       sync.Mutex
		firstErr error
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				if err := fn(i); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("object %d: %w", i, err)
					}
					mu.Unlock()
					next.Store(int64(n))
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// generateScaleCorpus writes the corpus under root unless a complete one is there, and returns
// its size on disk.
func generateScaleCorpus(t *testing.T, s SDK, kas *chunkedFakeKAS, container []TDFOption, root string, n int) int64 {
	t.Helper()
	marker := filepath.Join(root, "complete")
	if got, err := os.ReadFile(marker); err == nil && string(got) == strconv.Itoa(n) {
		return corpusSize(t, root)
	}
	require.NoError(t, os.RemoveAll(root))
	for d := 0; d <= (n-1)/1000; d++ {
		require.NoError(t, os.MkdirAll(filepath.Join(root, fmt.Sprintf("%04d", d)), 0o755))
	}
	payloads := make(map[int][]byte)
	var payloadMu sync.Mutex
	payloadFor := func(size int) []byte {
		payloadMu.Lock()
		defer payloadMu.Unlock()
		p, ok := payloads[size]
		if !ok {
			p = benchPayload(size)
			payloads[size] = p
		}
		return p
	}
	start := time.Now()
	err := forEachObject(n, runtime.GOMAXPROCS(0), func(i int) error {
		o := scaleObject(i)
		var out bytes.Buffer
		opts := append([]TDFOption{
			WithKasInformation(KASInfo{URL: kas.url, PublicKey: kas.publicPEM, KID: o.kid, Algorithm: "rsa:2048"}),
			WithAutoconfigure(false),
			WithDataAttributes(o.fqns...),
		}, container...)
		if _, err := s.CreateTDF(&out, bytes.NewReader(payloadFor(o.size)), opts...); err != nil {
			return err
		}
		data := out.Bytes()
		if o.corrupt {
			r, err := openTDFContainer(bytes.NewReader(data), 0)
			if err != nil {
				return err
			}
			size, err := r.PayloadSize()
			if err != nil {
				return err
			}
			probe, err := r.ReadPayload(size/2, 32)
			if err != nil {
				return err
			}
			at := bytes.Index(data, probe)
			if at < 0 {
				return errors.New("payload probe not found")
			}
			data[at+16] ^= 0x01
		}
		return os.WriteFile(scalePath(root, i), data, 0o644)
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(marker, []byte(strconv.Itoa(n)), 0o644))
	size := corpusSize(t, root)
	t.Logf("generated %d objects (%.1f GiB) under %s in %s", n, float64(size)/(1<<30), root, time.Since(start).Round(time.Second))
	return size
}

func corpusSize(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	require.NoError(t, filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(d.Name()) != ".tdf" {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	}))
	return total
}

func inspectScaleCorpus(t *testing.T, root string, n, workers int) ([]inventoryEntry, inspectStats) {
	t.Helper()
	inventory := make([]inventoryEntry, n)
	var bytesRead, runs atomic.Int64
	start := time.Now()
	err := forEachObject(n, workers, func(i int) error {
		f, err := os.Open(scalePath(root, i))
		if err != nil {
			return err
		}
		defer f.Close()
		src := &rangeCountingReadSeeker{ReadSeeker: f}
		entry, err := inspectOne(src)
		inventory[i] = entry
		bytesRead.Add(src.bytes)
		runs.Add(int64(src.runs))
		return err
	})
	require.NoError(t, err)
	return inventory, inspectStats{elapsed: time.Since(start), bytes: bytesRead.Load(), runs: runs.Load()}
}

type validation struct{ detected, missed, falseAlarms, corrupted int }

func validateScaleCorpus(t *testing.T, root string, n, workers int) validation {
	t.Helper()
	var d, m, f, c atomic.Int64
	err := forEachObject(n, workers, func(i int) error {
		data, err := os.ReadFile(scalePath(root, i))
		if err != nil {
			return err
		}
		corrupt := i%10 == 0
		if corrupt {
			c.Add(1)
		}
		bad := validateKeyless(data) != nil
		switch {
		case bad && corrupt:
			d.Add(1)
		case bad:
			f.Add(1)
		case corrupt:
			m.Add(1)
		}
		return nil
	})
	require.NoError(t, err)
	return validation{detected: int(d.Load()), missed: int(m.Load()), falseAlarms: int(f.Load()), corrupted: int(c.Load())}
}
