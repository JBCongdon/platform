package keepstream

import (
	"math/rand/v2"
	"testing"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"
)

// segmentedHash hashes data the way the writer does: as segments of
// segmentLen bytes, each split into the given number of parts.
func segmentedHash(data []byte, segmentLen, partsPerSegment int) [32]byte {
	var nodes []guts.Node
	for i := 0; i*segmentLen < len(data); i++ {
		seg := data[i*segmentLen : min(len(data), (i+1)*segmentLen)]
		var parts [][]byte
		step := max(1, len(seg)/partsPerSegment)
		for len(seg) > 0 {
			n := min(step, len(seg))
			parts = append(parts, seg[:n])
			seg = seg[n:]
		}
		counter := uint64(i) * uint64(segmentLen/chunkLen)
		nodes = append(nodes, subtreeNode(counter, parts...))
	}
	return rootHash(mergeLeftBalanced(nodes))
}

func TestSegmentedHashMatchesBLAKE3(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	data := make([]byte, 5<<20+333)
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	lengths := []int{
		1, 63, 64, 1023, 1024, 1025, 16383, 16384, 16385, 65536, 100000,
		1 << 20, 1<<20 + 1, 3<<20 + 7, len(data),
	}
	segments := []int{1 << 10, 4 << 10, 16 << 10, 32 << 10, 64 << 10, 256 << 10, 1 << 20}
	for _, n := range lengths {
		want := blake3.Sum256(data[:n])
		for _, seg := range segments {
			if n/seg > 4096 {
				continue
			}
			for _, parts := range []int{1, 2, 3} {
				if got := segmentedHash(data[:n], seg, parts); got != want {
					t.Fatalf("len %d segment %d parts %d: got %x want %x", n, seg, parts, got, want)
				}
			}
		}
	}
}
