package sdk

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/opentdf/platform/sdk/internal/keepstream"
	"github.com/opentdf/platform/sdk/internal/zipstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepFittedSegment is what a 16 KiB request becomes under Keep: the
// encrypted size rounds to a power of two at least minSegmentSize of
// plaintext, so 32 KiB encrypted.
const keepFittedSegment = 32*1024 - gcmOverhead

func TestKeepSegmentSize(t *testing.T) {
	for _, tc := range []struct{ requested, want int64 }{
		{minSegmentSize, keepFittedSegment},
		{32*1024 - gcmOverhead, 32*1024 - gcmOverhead},
		{32 * 1024, 32*1024 - gcmOverhead},
		{100 * 1024, 64*1024 - gcmOverhead},
		{defaultSegmentSize, 1024*1024 - gcmOverhead},
		{maxSegmentSize, 1024*1024 - gcmOverhead},
	} {
		got := keepSegmentSize(tc.requested)
		assert.Equal(t, tc.want, got, "requested %d", tc.requested)
		assert.True(t, validKeepSegmentSize(got))
		assert.GreaterOrEqual(t, got, int64(minSegmentSize))
	}
}

func (s *TDFSuite) keepOpts(extra ...TDFOption) []TDFOption {
	return append([]TDFOption{
		WithContainer(TDFContainerKeep),
		WithKasInformation(KASInfo{URL: s.kasTestURLLookup["https://a.kas/"]}),
	}, extra...)
}

func (s *TDFSuite) keepLoad(tdf []byte) (*Reader, error) {
	return s.sdk.LoadTDF(bytes.NewReader(tdf),
		WithKasAllowlist([]string{s.kasTestURLLookup["https://a.kas/"]}))
}

func (s *TDFSuite) Test_KeepContainer_RoundTrip() {
	seg := keepFittedSegment
	for _, test := range []struct {
		name        string
		size        int
		seekable    bool
		declareSize bool
		segments    int
	}{
		{name: "seekable-empty", seekable: true, segments: 1},
		{name: "seekable-small", size: 6, seekable: true, segments: 1},
		{name: "seekable-exact", size: seg, seekable: true, segments: 1},
		{name: "seekable-partial-final", size: seg + 1, seekable: true, segments: 2},
		{name: "seekable-multi", size: 3*seg + 7, seekable: true, segments: 4},
		{name: "unmeasurable-empty", segments: 1},
		{name: "unmeasurable-multiple", size: 2 * seg, segments: 2},
		{name: "unmeasurable-partial-final", size: 2*seg + 1, segments: 3},
		{name: "declared-size", size: seg + 9, declareSize: true, segments: 2},
	} {
		s.Run(test.name, func() {
			plain := make([]byte, test.size)
			for i := range plain {
				plain[i] = byte(i*7 + i>>8)
			}
			opts := s.keepOpts(WithSegmentSize(minSegmentSize), WithSystemMetadataAssertion())
			if test.declareSize {
				opts = append(opts, WithInputSize(int64(test.size)))
			}
			var in io.Reader = bytes.NewReader(plain)
			if !test.seekable {
				in = nonSeekableReader{in}
			}

			var tdf bytes.Buffer
			obj, err := s.sdk.CreateTDF(&tdf, in, opts...)
			s.Require().NoError(err)
			s.Equal(int64(tdf.Len()), obj.size)
			s.True(keepstream.IsKeep(tdf.Bytes()), "Keep magic")
			s.Equal(tdfAsKeep, obj.manifest.Protocol)
			s.Equal(zipstream.TDFPayloadFileName, obj.manifest.URL)

			valid, err := IsValidTdf(bytes.NewReader(tdf.Bytes()))
			s.Require().NoError(err)
			s.True(valid)

			r, err := s.keepLoad(tdf.Bytes())
			s.Require().NoError(err)
			m := r.Manifest()
			s.Len(m.Segments, test.segments)
			s.Equal(int64(seg), m.DefaultSegmentSize)
			s.Equal(int64(seg+gcmOverhead), m.DefaultEncryptedSegSize)

			var out bytes.Buffer
			_, err = r.WriteTo(&out)
			s.Require().NoError(err)
			s.Equal(plain, append([]byte{}, out.Bytes()...))

			// Random access across segment boundaries.
			for _, off := range []int{0, seg - 3, seg, 2*seg - 1} {
				if off >= test.size {
					continue
				}
				buf := make([]byte, min(10, test.size-off))
				n, err := r.ReadAt(buf, int64(off))
				if err != nil && !errors.Is(err, io.EOF) {
					s.Require().NoError(err)
				}
				s.Equal(plain[off:off+n], buf[:n], "ReadAt %d", off)
			}
		})
	}
}

func (s *TDFSuite) Test_KeepContainer_DefaultsAndOverride() {
	plain := bytes.Repeat([]byte("k"), 1<<20)

	s.Run("default segment size fits 1 MiB encrypted", func() {
		var tdf bytes.Buffer
		obj, err := s.sdk.CreateTDF(&tdf, bytes.NewReader(plain), s.keepOpts()...)
		s.Require().NoError(err)
		s.Equal(int64(1<<20-gcmOverhead), obj.manifest.DefaultSegmentSize)
		s.Len(obj.manifest.Segments, 2)
	})

	s.Run("per-call ZIP overrides the SDK default", func() {
		var tdf bytes.Buffer
		obj, err := s.sdk.CreateTDF(&tdf, bytes.NewReader(plain),
			append(s.keepOpts(), WithContainer(TDFContainerZIP))...)
		s.Require().NoError(err)
		s.Equal([]byte("PK"), tdf.Bytes()[:2])
		s.Equal(tdfAsZip, obj.manifest.Protocol)
		s.Equal(int64(defaultSegmentSize), obj.manifest.DefaultSegmentSize)
	})

	s.Run("unknown container is rejected", func() {
		_, err := s.sdk.CreateTDF(&bytes.Buffer{}, bytes.NewReader(plain),
			append(s.keepOpts(), WithContainer(TDFContainer(99)))...)
		s.Require().ErrorContains(err, "unknown TDF container")
	})
}

func (s *TDFSuite) Test_KeepContainer_Tamper() {
	plain := bytes.Repeat([]byte("tamper"), 20000)
	var tdf bytes.Buffer
	obj, err := s.sdk.CreateTDF(&tdf, bytes.NewReader(plain), s.keepOpts(WithSegmentSize(minSegmentSize))...)
	s.Require().NoError(err)

	s.Run("payload byte", func() {
		b := bytes.Clone(tdf.Bytes())
		b[keepstream.HeaderLen+keepstream.SegmentPrefixLen+40] ^= 1
		r, err := s.keepLoad(b)
		s.Require().NoError(err)
		_, err = r.WriteTo(io.Discard)
		s.Require().Error(err)
	})

	s.Run("manifest byte", func() {
		b := bytes.Clone(tdf.Bytes())
		at := bytes.Index(b, []byte(`"protocol":"keep"`))
		s.Require().Positive(at)
		b[at+len(`"protocol":"`)] = 'z'
		_, err := s.keepLoad(b)
		s.Require().Error(err)
	})

	s.Run("truncated", func() {
		_, err := s.keepLoad(tdf.Bytes()[:obj.size-1])
		s.Require().Error(err)
	})

	// mimeType is outside the policy binding and the payload tags, so only the container can
	// notice an edit to it. Keep refuses the file; the ZIP reader does not check its CRC-32
	// and decrypts with the edited value. test/keep-plot-demo shows the same contrast live.
	s.Run("unbound manifest field", func() {
		for _, test := range []struct {
			container TDFContainer
			refused   bool
		}{
			{container: TDFContainerKeep, refused: true},
			{container: TDFContainerZIP, refused: false},
		} {
			var out bytes.Buffer
			_, err := s.sdk.CreateTDF(&out, bytes.NewReader(plain),
				s.keepOpts(WithContainer(test.container), WithMimeType("text/plain"))...)
			s.Require().NoError(err)
			b := out.Bytes()
			at := bytes.Index(b, []byte(`"text/plain"`))
			s.Require().Positive(at)
			b[at+len(`"text/plai`)] = 'N'

			r, err := s.keepLoad(b)
			if test.refused {
				s.Require().ErrorContains(err, "hash mismatch")
				continue
			}
			s.Require().NoError(err)
			s.Equal("text/plaiN", r.Manifest().MimeType)
			var got bytes.Buffer
			_, err = r.WriteTo(&got)
			s.Require().NoError(err)
			s.Equal(plain, got.Bytes())
		}
	})
}

func TestChunkedKeepRoundTrip(t *testing.T) {
	ctx := t.Context()
	s := newChunkedTestSDK(t)
	const segSize = 1024 - gcmOverhead
	writer, kasBundle := newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize))

	plain := make([]byte, 3*segSize+100)
	for i := range plain {
		plain[i] = byte(i)
	}
	chunks := [][]byte{plain[:segSize], plain[segSize : 2*segSize], plain[2*segSize : 3*segSize], plain[3*segSize:]}

	// Out of order: Keep places segments by index, like ZIP.
	parts := make([][]byte, len(chunks))
	for _, i := range []int{2, 0, 3, 1} {
		res, err := writer.WriteSegment(ctx, i, chunks[i])
		require.NoError(t, err)
		parts[i], err = io.ReadAll(res.TDFData)
		require.NoError(t, err)
	}
	fin, err := writer.Finalize(ctx)
	require.NoError(t, err)
	assert.Equal(t, tdfAsKeep, fin.Manifest.Protocol)
	assert.Equal(t, int64(segSize), fin.Manifest.DefaultSegmentSize)

	tdf := bytes.Join(append(parts[:len(parts):len(parts)], fin.Data), nil)
	require.True(t, keepstream.IsKeep(tdf))
	reader, err := s.LoadTDF(bytes.NewReader(tdf), WithKasAllowlist([]string{kasBundle.url}))
	require.NoError(t, err)
	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	verifyWithRustKeep(t, tdf, fin.Manifest)
}

// TestChunkedDefaultsToKeep checks that a writer given no container option
// writes Keep with CreateTDF's default segment size fitted to Keep, and that
// WithChunkedZipContainer still writes ZIP.
func TestChunkedDefaultsToKeep(t *testing.T) {
	s := newChunkedTestSDK(t)
	kasBundle := newChunkedFakeKAS(t)
	t.Cleanup(kasBundle.server.Close)

	for _, tc := range []struct {
		name     string
		opts     []ChunkedWriterOption
		protocol string
	}{
		{name: "default", protocol: tdfAsKeep},
		{name: "zip", opts: []ChunkedWriterOption{WithChunkedZipContainer()}, protocol: tdfAsZip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			writer, err := NewChunkedWriter(ctx, append([]ChunkedWriterOption{WithChunkedDefaultKAS(kasBundle.simpleKey())}, tc.opts...)...)
			require.NoError(t, err)
			seg := int(defaultChunkedKeepSegmentSize)
			plain := bytes.Repeat([]byte("k"), 2*seg+5)
			body := writeChunkedSegments(ctx, t, writer, [][]byte{plain[:seg], plain[seg : 2*seg], plain[2*seg:]})
			fin, err := writer.Finalize(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.protocol, fin.Manifest.Protocol)
			tdf := bytes.Join([][]byte{body, fin.Data}, nil)
			assert.Equal(t, tc.protocol == tdfAsKeep, keepstream.IsKeep(tdf))
			if tc.protocol == tdfAsKeep {
				assert.Equal(t, keepSegmentSize(defaultSegmentSize), fin.Manifest.DefaultSegmentSize)
			}
			assert.Equal(t, plain, decryptForTest(t, s, tdf, kasBundle.url))
		})
	}
}

// decryptForTest loads tdf against the fake KAS at kasURL and returns the
// plaintext.
func decryptForTest(t *testing.T, s SDK, tdf []byte, kasURL string) []byte {
	t.Helper()
	reader, err := s.LoadTDF(bytes.NewReader(tdf), WithKasAllowlist([]string{kasURL}))
	require.NoError(t, err)
	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	return got
}

// failOnceCipher fails its first encryption, then defers to inner.
type failOnceCipher struct {
	inner segmentCipher
	fail  *bool
}

func (c failOnceCipher) EncryptInPlace(data []byte) ([]byte, []byte, error) {
	if *c.fail {
		*c.fail = false
		return nil, nil, errors.New("injected encryption failure")
	}
	return c.inner.EncryptInPlace(data)
}

func TestChunkedKeepGeometry(t *testing.T) {
	ctx := t.Context()
	const segSize = 1024 - gcmOverhead

	t.Run("invalid segment size", func(t *testing.T) {
		for _, size := range []int64{0, 1000, 1024, 2048 - gcmOverhead + 1, 2*1024*1024 - gcmOverhead} {
			_, err := NewChunkedWriter(ctx, WithChunkedKeepContainer(size))
			require.Error(t, err, "size %d", size)
		}
	})

	t.Run("gap is retryable", func(t *testing.T) {
		writer, _ := newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize))
		full := bytes.Repeat([]byte("x"), segSize)
		_, err := writer.WriteSegment(ctx, 0, full)
		require.NoError(t, err)
		_, err = writer.WriteSegment(ctx, 2, []byte("tail"))
		require.NoError(t, err)

		_, err = writer.Finalize(ctx)
		require.ErrorIs(t, err, keepstream.ErrSegmentGeometry)

		_, err = writer.WriteSegment(ctx, 1, full)
		require.NoError(t, err)
		_, err = writer.Finalize(ctx)
		require.NoError(t, err)
	})

	t.Run("short non-final segment is rejected when written", func(t *testing.T) {
		writer, _ := newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize))
		full := bytes.Repeat([]byte("x"), segSize)
		_, err := writer.WriteSegment(ctx, 0, []byte("short"))
		require.NoError(t, err)
		// Above a short segment.
		_, err = writer.WriteSegment(ctx, 1, full)
		require.ErrorIs(t, err, keepstream.ErrSegmentGeometry)

		writer, _ = newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize))
		_, err = writer.WriteSegment(ctx, 2, []byte("tail"))
		require.NoError(t, err)
		// Short, below a higher index.
		_, err = writer.WriteSegment(ctx, 1, []byte("short"))
		require.ErrorIs(t, err, keepstream.ErrSegmentGeometry)
		// The rejection reserved nothing: full segments still fit.
		_, err = writer.WriteSegment(ctx, 0, full)
		require.NoError(t, err)
		_, err = writer.WriteSegment(ctx, 1, full)
		require.NoError(t, err)
		_, err = writer.Finalize(ctx)
		require.NoError(t, err)
	})

	t.Run("a failed write releases its geometry", func(t *testing.T) {
		failing := true
		cipher := func(dek []byte) (segmentCipher, error) {
			inner, err := defaultSegmentCipherFactory(dek)
			return failOnceCipher{inner: inner, fail: &failing}, err
		}
		writer, _ := newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize), withChunkedCipherFactory(cipher))
		// Segment 3 is short and fails to encrypt; its reservation goes.
		_, err := writer.WriteSegment(ctx, 3, []byte("tail"))
		require.Error(t, err)
		full := bytes.Repeat([]byte("x"), segSize)
		for i := range 5 {
			_, err = writer.WriteSegment(ctx, i, full)
			require.NoError(t, err, "segment %d", i)
		}
		_, err = writer.Finalize(ctx)
		require.NoError(t, err)
	})

	t.Run("oversized segment", func(t *testing.T) {
		writer, _ := newChunkedWriterForTest(ctx, t, WithChunkedKeepContainer(segSize))
		_, err := writer.WriteSegment(ctx, 0, bytes.Repeat([]byte("x"), segSize+1))
		require.ErrorIs(t, err, ErrChunkedSegmentTooLarge)
		// The failed write released its reservation.
		_, err = writer.WriteSegment(ctx, 0, []byte("fits"))
		require.NoError(t, err)
	})
}

// verifyWithRustKeep runs the reference Rust implementation over an
// SDK-produced TDF when KEEP_BIN names a keep binary, confirming the
// whole-entry BLAKE3 hashes and that the payload entry extracts to the
// concatenated encrypted segments.
func verifyWithRustKeep(t *testing.T, tdf []byte, m *Manifest) {
	t.Helper()
	bin := os.Getenv("KEEP_BIN")
	if bin == "" {
		return
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "sdk.tdf")
	require.NoError(t, os.WriteFile(archive, tdf, 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "verify", archive).CombinedOutput()
	require.NoError(t, err, "keep verify: %s", out)
	extracted := filepath.Join(dir, "out")
	out, err = exec.CommandContext(ctx, bin, "extract", archive, extracted).CombinedOutput()
	require.NoError(t, err, "keep extract: %s", out)
	payload, err := os.ReadFile(filepath.Join(extracted, zipstream.TDFPayloadFileName))
	require.NoError(t, err)
	var total int64
	for _, seg := range m.Segments {
		total += seg.EncryptedSize
	}
	assert.Equal(t, total, int64(len(payload)))
}
