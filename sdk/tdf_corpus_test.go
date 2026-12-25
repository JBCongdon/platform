package sdk

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Test_CorpusInspection runs the outcome brief's analytic use cases over a generated corpus, as an
// inspector holding no payload key: inventory every object, answer security operations triage
// queries from the inventory, and validate every byte of every object. Each answer is checked
// against the generator's own record of the corpus.
//
//	go test -run '^Test_CorpusInspection$' -v .
//
// TDF_CORPUS sets the number of objects per container (default 300).
//
// Keep's keyless validation uses unkeyed BLAKE3 hashes: it detects corruption, not deliberate
// tampering, which the keyed segment hashes and policy bindings still catch at decrypt.
func Test_CorpusInspection(t *testing.T) {
	n := 300
	if v := os.Getenv("TDF_CORPUS"); v != "" {
		var err error
		n, err = strconv.Atoi(v)
		require.NoError(t, err)
	}
	kas := newChunkedFakeKAS(t)
	t.Cleanup(kas.server.Close)
	s := newChunkedTestSDK(t)

	for _, c := range benchContainers {
		corpus := buildCorpus(t, s, kas, c.tdf, n)
		var stored int64
		for _, o := range corpus {
			stored += int64(len(o.data))
		}

		for _, workers := range []int{1, 8} {
			inventory, stats := inspectCorpus(t, corpus, workers)
			t.Logf("%-4s inventory x%d: %d objects (%.1f MiB) in %s, %.0f objects/s; read %.2f%% of stored bytes, %.1f read runs per object",
				c.name, workers, len(corpus), float64(stored)/(1<<20), stats.elapsed.Round(time.Millisecond),
				float64(len(corpus))/stats.elapsed.Seconds(), 100*float64(stats.bytes)/float64(stored),
				float64(stats.runs)/float64(len(corpus)))
			if workers > 1 {
				continue
			}
			checkTriage(t, c.name, corpus, inventory)
		}

		// Validation: corrupt one payload byte in every tenth object, then read every payload
		// byte of every object without a key.
		corrupted := 0
		for i := range corpus {
			if i%10 == 0 {
				corpus[i].data[corpus[i].payloadAt] ^= 0x01
				corpus[i].corrupt = true
				corrupted++
			}
		}
		start := time.Now()
		detected, missed, falseAlarms := 0, 0, 0
		for _, o := range corpus {
			err := validateKeyless(o.data)
			switch {
			case err != nil && o.corrupt:
				detected++
			case err != nil:
				falseAlarms++
			case o.corrupt:
				missed++
			}
		}
		elapsed := time.Since(start)
		t.Logf("%-4s keyless validation: %d of %d corrupted objects detected, %d missed, %d false alarms; %.0f MiB/s",
			c.name, detected, corrupted, missed, falseAlarms, float64(stored)/(1<<20)/elapsed.Seconds())
		require.Zero(t, falseAlarms, c.name)
		if c.name == containerKeepName {
			require.Equal(t, corrupted, detected, "keep must detect every corrupted object without a key")
		} else {
			// ZIP TDF integrity is keyed (segment hashes and the root signature use the payload
			// key); the ZIP reader checks nothing without it.
			require.Zero(t, detected, "zip has no keyless payload check; update the brief if this changes")
		}
	}
}

// corpusObject is one TDF and what the generator put in it.
type corpusObject struct {
	data      []byte
	payloadAt int // offset of a payload byte, for corruption
	size      int // payload size, for corpora generated from an index
	kid       string
	fqns      []string
	corrupt   bool
}

var corpusNations = []string{"usa", "gbr", "can", "aus", "nzl", "fra", "deu", "nld", "nor", "pol"}

func buildCorpus(t *testing.T, s SDK, kas *chunkedFakeKAS, container []TDFOption, n int) []corpusObject {
	t.Helper()
	rng := rand.New(rand.NewPCG(20261225, 7))
	kids := []string{"kas-a-2025", "kas-b-2026"}
	levels := []string{"unclassified", "confidential", "secret", "topsecret"}
	corpus := make([]corpusObject, 0, n)
	for range n {
		o := corpusObject{kid: kids[rng.IntN(len(kids))]}
		owner := corpusNations[rng.IntN(len(corpusNations))]
		o.fqns = append(o.fqns, "https://"+owner+".example/attr/classification/value/"+levels[rng.IntN(len(levels))])
		for _, nation := range corpusNations {
			if nation == owner || rng.Float64() < 0.3 {
				o.fqns = append(o.fqns, "https://coalition.example/attr/rel-to/value/"+nation)
			}
		}
		for range rng.IntN(4) {
			o.fqns = append(o.fqns, fmt.Sprintf("https://sap.example/attr/program/value/p%04d", rng.IntN(50)))
		}
		slices.Sort(o.fqns)
		o.fqns = slices.Compact(o.fqns)

		size := 16<<10 + rng.IntN(240<<10)
		payload := benchPayload(size)
		var out bytes.Buffer
		opts := append([]TDFOption{
			WithKasInformation(KASInfo{URL: kas.url, PublicKey: kas.publicPEM, KID: o.kid, Algorithm: "rsa:2048"}),
			WithAutoconfigure(false),
			WithDataAttributes(o.fqns...),
		}, container...)
		_, err := s.CreateTDF(&out, bytes.NewReader(payload), opts...)
		require.NoError(t, err)
		o.data = out.Bytes()
		o.payloadAt = locatePayloadByte(t, o.data)
		corpus = append(corpus, o)
	}
	return corpus
}

// locatePayloadByte finds an offset inside the encrypted payload, away from the container's
// framing and the manifest, by reading the payload's middle through the container reader.
func locatePayloadByte(t *testing.T, data []byte) int {
	t.Helper()
	r, err := openTDFContainer(bytes.NewReader(data), 0)
	require.NoError(t, err)
	size, err := r.PayloadSize()
	require.NoError(t, err)
	probe, err := r.ReadPayload(size/2, 32)
	require.NoError(t, err)
	at := bytes.Index(data, probe)
	require.GreaterOrEqual(t, at, 0, "payload bytes not found in the container")
	require.Equal(t, -1, bytes.Index(data[at+1:], probe), "payload probe is not unique")
	return at + 16
}

// inventoryEntry is what an inspector extracts from one manifest.
type inventoryEntry struct {
	kasURLs, kids []string
	fqns          []string
	method        string
	segments      int
	container     string
}

type inspectStats struct {
	elapsed     time.Duration
	bytes, runs int64
}

func inspectCorpus(t *testing.T, corpus []corpusObject, workers int) ([]inventoryEntry, inspectStats) {
	t.Helper()
	inventory := make([]inventoryEntry, len(corpus))
	var (
		mu    sync.Mutex
		stats inspectStats
		errs  []error
		wg    sync.WaitGroup
		next  = make(chan int)
	)
	start := time.Now()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				src := &rangeCountingReadSeeker{ReadSeeker: bytes.NewReader(corpus[i].data)}
				entry, err := inspectOne(src)
				mu.Lock()
				if err != nil {
					errs = append(errs, fmt.Errorf("object %d: %w", i, err))
				}
				inventory[i] = entry
				stats.bytes += src.bytes
				stats.runs += int64(src.runs)
				mu.Unlock()
			}
		}()
	}
	for i := range corpus {
		next <- i
	}
	close(next)
	wg.Wait()
	stats.elapsed = time.Since(start)
	require.Empty(t, errs)
	return inventory, stats
}

func inspectOne(src *rangeCountingReadSeeker) (inventoryEntry, error) {
	var entry inventoryEntry
	r, err := openTDFContainer(src, 0)
	if err != nil {
		return entry, err
	}
	raw, err := r.Manifest()
	if err != nil {
		return entry, err
	}
	var manifest Manifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		return entry, err
	}
	policyJSON, err := base64.StdEncoding.DecodeString(manifest.Policy)
	if err != nil {
		return entry, err
	}
	var policy PolicyObject
	if err := json.Unmarshal(policyJSON, &policy); err != nil {
		return entry, err
	}
	for _, kao := range manifest.KeyAccessObjs {
		entry.kasURLs = append(entry.kasURLs, kao.KasURL)
		entry.kids = append(entry.kids, kao.KID)
	}
	for _, a := range policy.Body.DataAttributes {
		entry.fqns = append(entry.fqns, a.Attribute)
	}
	slices.Sort(entry.fqns)
	entry.method = manifest.Method.Algorithm
	entry.segments = len(manifest.Segments)
	entry.container = manifest.Protocol
	return entry, nil
}

// checkTriage answers the brief's triage questions from the inventory and checks each answer
// against the generator.
func checkTriage(t *testing.T, name string, corpus []corpusObject, inventory []inventoryEntry) {
	t.Helper()
	queries := []struct {
		question string
		match    func(fqns []string, kid string) bool
	}{
		{"wrapped with compromised key kas-a-2025", func(_ []string, kid string) bool { return kid == "kas-a-2025" }},
		{"carrying program p0042", func(fqns []string, _ string) bool {
			return slices.Contains(fqns, "https://sap.example/attr/program/value/p0042")
		}},
		{"top secret and released to deu", func(fqns []string, _ string) bool {
			top := false
			for _, f := range fqns {
				if bytes.HasSuffix([]byte(f), []byte("/attr/classification/value/topsecret")) {
					top = true
				}
			}
			return top && slices.Contains(fqns, "https://coalition.example/attr/rel-to/value/deu")
		}},
	}
	for _, q := range queries {
		start := time.Now()
		var found []int
		for i, e := range inventory {
			kid := ""
			if len(e.kids) > 0 {
				kid = e.kids[0]
			}
			if q.match(e.fqns, kid) {
				found = append(found, i)
			}
		}
		elapsed := time.Since(start)
		var want []int
		for i, o := range corpus {
			if q.match(o.fqns, o.kid) {
				want = append(want, i)
			}
		}
		require.Equal(t, want, found, "%s: %s", name, q.question)
		t.Logf("%-4s triage: %3d objects %s (answered from the inventory in %s)", name, len(found), q.question, elapsed.Round(time.Microsecond))
	}
	algorithms := map[string]int{}
	for _, e := range inventory {
		algorithms[e.method+" via "+e.container]++
	}
	t.Logf("%-4s crypto inventory: %v", name, algorithms)
}

const containerKeepName = "keep"

// validateKeyless opens a TDF and checks every byte it can without a key: the manifest, then the
// whole payload when the container records a payload hash (Keep). ZIP records none it checks.
func validateKeyless(data []byte) error {
	r, err := openTDFContainer(bytes.NewReader(data), 0)
	if err != nil {
		return err
	}
	if _, err := r.Manifest(); err != nil {
		return err
	}
	if v, ok := r.(interface{ VerifyPayload() error }); ok {
		return v.VerifyPayload()
	}
	size, err := r.PayloadSize()
	if err != nil {
		return err
	}
	const chunk = 1 << 20
	for off := int64(0); off < size; off += chunk {
		if _, err := r.ReadPayload(off, min(chunk, size-off)); err != nil {
			return err
		}
	}
	return nil
}
