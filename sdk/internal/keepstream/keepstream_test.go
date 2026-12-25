package keepstream

import (
	"bytes"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lukechampine.com/blake3"

	"github.com/opentdf/platform/sdk/internal/zipstream"
)

func epoch() time.Time { return time.Unix(0, 0) }

func loadHex(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildArchive writes payload as segments of segSize, in shuffled order and
// concurrently, and returns the assembled archive.
func buildArchive(t *testing.T, payload, manifest []byte, segSize int) []byte {
	t.Helper()
	w, err := NewSegmentWriter(uint64(segSize), WithClock(epoch))
	if err != nil {
		t.Fatal(err)
	}
	n := (len(payload) + segSize - 1) / segSize
	prefixes := make([][]byte, n)
	order := rand.New(rand.NewPCG(3, 4)).Perm(n)
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for _, i := range order {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			seg := payload[i*segSize : min(len(payload), (i+1)*segSize)]
			half := len(seg) / 2
			p, err := w.WriteSegmentContent(t.Context(), i, crc32.ChecksumIEEE(seg), seg[:half], seg[half:])
			if err != nil {
				errs <- err
				return
			}
			prefixes[i] = p
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	tail, err := w.Finalize(t.Context(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for i := range n {
		out.Write(prefixes[i])
		out.Write(payload[i*segSize : min(len(payload), (i+1)*segSize)])
	}
	out.Write(tail)
	return out.Bytes()
}

func TestWriterMatchesRustReferenceFixture(t *testing.T) {
	got := buildArchive(t, []byte("payload"), []byte("{}"), 1024)
	want := loadHex(t, "streaming-deferred-header.keep.hex")
	if !bytes.Equal(got, want) {
		t.Fatalf("Go archive differs from Rust reference\n got %x\nwant %x", got, want)
	}
}

func TestRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	manifest := bytes.Repeat([]byte(`{"k":"v"}`), 20000) // spans manifest frames
	for _, tc := range []struct{ size, seg int }{
		{1, 1024}, {1024, 1024}, {1025, 1024}, {300000, 16 << 10}, {1<<20 + 17, 64 << 10}, {3 << 20, 1 << 20},
	} {
		payload := make([]byte, tc.size)
		for i := range payload {
			payload[i] = byte(rng.Uint32())
		}
		archive := buildArchive(t, payload, manifest, tc.seg)
		r, err := NewTDFReader(bytes.NewReader(archive))
		if err != nil {
			t.Fatalf("size %d: %v", tc.size, err)
		}
		if got, err := r.Manifest(); err != nil || got != string(manifest) {
			t.Fatalf("manifest: %v", err)
		}
		if n, _ := r.PayloadSize(); n != int64(tc.size) {
			t.Fatalf("payload size %d, want %d", n, tc.size)
		}
		if r.payload.entry.hash != blake3.Sum256(payload) {
			t.Fatalf("size %d: payload content hash is not BLAKE3 of payload", tc.size)
		}
		// Reads that straddle segment boundaries, in arbitrary order.
		for range 20 {
			off := rng.IntN(tc.size)
			n := rng.IntN(tc.size - off + 1)
			got, err := r.ReadPayload(int64(off), int64(n))
			if err != nil || !bytes.Equal(got, payload[off:off+n]) {
				t.Fatalf("size %d read [%d,+%d): %v", tc.size, off, n, err)
			}
		}
		if _, err := r.ReadPayload(int64(tc.size), 1); err == nil {
			t.Fatal("read past payload succeeded")
		}
	}
}

func TestReaderRustFixtures(t *testing.T) {
	r, err := NewTDFReader(bytes.NewReader(loadHex(t, "streaming-deferred-header.keep.hex")))
	if err != nil {
		t.Fatal(err)
	}
	if m, err := r.Manifest(); err != nil || m != "{}" {
		t.Fatalf("manifest %q, %v", m, err)
	}
	if p, err := r.ReadPayload(0, 7); err != nil || string(p) != "payload" {
		t.Fatalf("payload %q, %v", p, err)
	}

	// Non-streaming archive with extra fields and no TDF entries.
	r, err = NewTDFReader(bytes.NewReader(loadHex(t, "stored-two-entry.keep.hex")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PayloadSize(); !errors.Is(err, ErrEntryNotFound) {
		t.Fatalf("want ErrEntryNotFound, got %v", err)
	}

	_, err = NewTDFReader(bytes.NewReader(loadHex(t, "bad-streaming-header-layout.keep.hex")))
	if !errors.Is(err, ErrFormat) {
		t.Fatalf("want ErrFormat, got %v", err)
	}
}

func TestReaderRejectsCorruption(t *testing.T) {
	archive := buildArchive(t, bytes.Repeat([]byte{7}, 5000), []byte(`{"m":1}`), 1024)
	for name, mutate := range map[string]func([]byte){
		"header":   func(b []byte) { b[9] ^= 1 },
		"footer":   func(b []byte) { b[len(b)-10] ^= 1 },
		"catalog":  func(b []byte) { b[len(b)-footerLen-5] ^= 1 },
		"truncate": nil,
	} {
		b := bytes.Clone(archive)
		if mutate == nil {
			b = b[:len(b)-1]
		} else {
			mutate(b)
		}
		if _, err := NewTDFReader(bytes.NewReader(b)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: want ErrFormat, got %v", name, err)
		}
	}

	// A corrupted frame header surfaces when the frame is reached.
	b := bytes.Clone(archive)
	b[HeaderLen+SegmentPrefixLen+1024+1] ^= 1 // magic of segment 1
	r, err := NewTDFReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadPayload(0, 2000); !errors.Is(err, ErrFormat) {
		t.Fatalf("want ErrFormat, got %v", err)
	}

	// A tampered manifest fails its content hash.
	b = bytes.Clone(archive)
	idx := bytes.Index(b, []byte(`{"m":1}`))
	b[idx+5] = '2'
	r, err = NewTDFReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Manifest(); !errors.Is(err, ErrFormat) {
		t.Fatalf("want ErrFormat, got %v", err)
	}

	// A corrupted payload byte passes ReadPayload, which leaves integrity to the keyed TDF segment
	// hashes, and fails VerifyPayload, which needs no key.
	r, err = NewTDFReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.VerifyPayload(); err != nil {
		t.Fatalf("intact payload: %v", err)
	}
	b = bytes.Clone(archive)
	b[HeaderLen+SegmentPrefixLen+1024+SegmentPrefixLen+100] ^= 1 // inside segment 1's content
	r, err = NewTDFReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadPayload(0, 5000); err != nil {
		t.Fatalf("ReadPayload: %v", err)
	}
	if err := r.VerifyPayload(); !errors.Is(err, ErrFormat) {
		t.Fatalf("want ErrFormat, got %v", err)
	}

	r, _ = NewTDFReader(bytes.NewReader(archive), WithManifestMaxSize(3))
	if _, err := r.Manifest(); err == nil {
		t.Fatal("oversized manifest accepted")
	}
}

func TestWriterContract(t *testing.T) {
	ctx := t.Context()
	seg := bytes.Repeat([]byte{1}, 1024)
	crc := crc32.ChecksumIEEE(seg)
	unmutated := func(t *testing.T, err error, target error) {
		t.Helper()
		var zerr *zipstream.Error
		if !errors.Is(err, target) || !errors.As(err, &zerr) || zerr.Mutated {
			t.Fatalf("want unmutated %v, got %v", target, err)
		}
	}

	if _, err := NewSegmentWriter(3000); !errors.Is(err, ErrSegmentSize) {
		t.Fatalf("non power of two accepted: %v", err)
	}
	if _, err := NewSegmentWriter(2 << 20); !errors.Is(err, ErrSegmentSize) {
		t.Fatalf("oversized segment accepted: %v", err)
	}

	w, _ := NewSegmentWriter(1024, WithMaxSegments(4))
	_, err := w.WriteSegment(ctx, 0, 1024, crc)
	unmutated(t, err, ErrSegmentContentRequired)
	_, err = w.WriteSegmentContent(ctx, 0, crc, seg, []byte{1})
	unmutated(t, err, zipstream.ErrInvalidSize)
	_, err = w.WriteSegmentContent(ctx, 4, crc, seg)
	unmutated(t, err, zipstream.ErrInvalidSegment)
	_, err = w.Finalize(ctx, []byte("{}"))
	unmutated(t, err, zipstream.ErrSegmentMissing)

	if _, err := w.WriteSegmentContent(ctx, 1, crc, seg); err != nil {
		t.Fatal(err)
	}
	_, err = w.WriteSegmentContent(ctx, 1, crc, seg)
	unmutated(t, err, zipstream.ErrDuplicateSegment)
	_, err = w.Finalize(ctx, []byte("{}"))
	unmutated(t, err, zipstream.ErrNoSegmentZero)

	if _, err := w.WriteSegmentContent(ctx, 0, crc, seg[:100]); err != nil {
		t.Fatal(err)
	}
	_, err = w.Finalize(ctx, []byte("{}"))
	unmutated(t, err, ErrSegmentGeometry) // short segment before the last

	_ = w.CleanupSegment(0)
	if _, err := w.WriteSegmentContent(ctx, 0, crc, seg); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteSegmentContent(ctx, 3, crc, seg); err != nil {
		t.Fatal(err)
	}
	_, err = w.Finalize(ctx, []byte("{}"))
	unmutated(t, err, ErrSegmentGeometry) // gap at 2

	_ = w.CleanupSegment(3)
	if _, err := w.Finalize(ctx, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	_, err = w.Finalize(ctx, []byte("{}"))
	unmutated(t, err, zipstream.ErrWriterClosed)
}

func TestFitSegmentSize(t *testing.T) {
	for in, want := range map[uint64]uint64{
		1: 1024, 1024: 1024, 2<<20 + 28: 1 << 20, 16<<10 + 28: 16 << 10, 64 << 10: 64 << 10,
	} {
		if got := FitSegmentSize(in); got != want || !ValidSegmentSize(got) {
			t.Errorf("FitSegmentSize(%d) = %d, want %d", in, got, want)
		}
	}
}
