package sdk

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// rangeCountingReadSeeker counts the bytes read and the contiguous read runs.
// Each run is one range request when the source is object storage, so runs
// approximate the round trips an inspection costs.
type rangeCountingReadSeeker struct {
	io.ReadSeeker
	pos, next int64
	bytes     int64
	runs      int
}

func (c *rangeCountingReadSeeker) Read(p []byte) (int, error) {
	n, err := c.ReadSeeker.Read(p)
	if n > 0 {
		if c.runs == 0 || c.pos != c.next {
			c.runs++
		}
		c.bytes += int64(n)
		c.pos += int64(n)
		c.next = c.pos
	}
	return n, err
}

func (c *rangeCountingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	pos, err := c.ReadSeeker.Seek(offset, whence)
	if err == nil {
		c.pos = pos
	}
	return pos, err
}

// Test_InspectionCost measures what reading a TDF's manifest costs an
// inspector holding no key: open the container and read the manifest, as
// LoadTDF does before any key is requested. It pins the property the outcome
// brief's G4 depends on. With a seekable source, the bytes read and the read
// runs do not depend on payload size, for ZIP and for Keep.
//
//	go test -run '^Test_InspectionCost$' -v .
func Test_InspectionCost(t *testing.T) {
	kas := newChunkedFakeKAS(t)
	t.Cleanup(kas.server.Close)
	s := newChunkedTestSDK(t)
	opts := []TDFOption{
		WithKasInformation(KASInfo{URL: kas.url, PublicKey: kas.publicPEM, KID: kas.kid, Algorithm: "rsa:2048"}),
		WithAutoconfigure(false),
	}
	sizes := []int{4 << 10, 1 << 20, 16 << 20, 64 << 20}
	for _, c := range benchContainers {
		var firstBytes int64
		var firstRuns int
		for i, n := range sizes {
			var out bytes.Buffer
			_, err := s.CreateTDF(&out, bytes.NewReader(benchPayload(n)), append(opts, c.tdf...)...)
			require.NoError(t, err)

			src := &rangeCountingReadSeeker{ReadSeeker: bytes.NewReader(out.Bytes())}
			r, err := openTDFContainer(src, 0)
			require.NoError(t, err)
			manifest, err := r.Manifest()
			require.NoError(t, err)

			t.Logf("%-4s payload=%-6s tdf=%9d B manifest=%6d B read=%6d B runs=%d",
				c.name, benchSizeName(n), out.Len(), len(manifest), src.bytes, src.runs)

			// The manifest lists one hash per segment, so it grows with the
			// segment count. Bytes read beyond the manifest must not.
			overhead := src.bytes - int64(len(manifest))
			if i == 0 {
				firstBytes, firstRuns = overhead, src.runs
				continue
			}
			require.Equal(t, firstRuns, src.runs, "%s: read runs depend on payload size", c.name)
			require.InDelta(t, firstBytes, overhead, 64, "%s: bytes read beyond the manifest depend on payload size", c.name)
		}
	}
}
