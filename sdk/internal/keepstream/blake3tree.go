package keepstream

import (
	"math/bits"
	"sync"

	"lukechampine.com/blake3/guts"
)

// Keep records the BLAKE3 hash of each entry's content. A TDF payload arrives
// one segment at a time, possibly out of order and possibly from different
// goroutines, and the writer never holds the whole payload. BLAKE3 is a
// Merkle tree over 1 KiB chunks, so the root can still be computed without
// the payload, provided each segment is a complete subtree of the final tree.
//
// That holds when every segment but the last has the same power-of-two
// length in KiB and the segment's chunk counter is index * segmentChunks. A
// left-balanced tree then splits only on segment boundaries above segment
// height, so merging segment nodes left-balanced reproduces the root. The
// same argument applies one level down, to the 16-chunk leaves inside a
// segment.

const (
	chunkLen   = guts.ChunkSize
	leafChunks = guts.MaxSIMD
	leafLen    = leafChunks * chunkLen
)

var leafPool = sync.Pool{New: func() any { return new([leafLen]byte) }}

// subtreeNode returns the root node, without the ROOT flag, of the BLAKE3
// subtree covering the concatenation of parts, whose first chunk has the
// given chunk counter. The concatenation must be non-empty.
func subtreeNode(counter uint64, parts ...[]byte) guts.Node {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	leaves := make([]guts.Node, 0, (total+leafLen-1)/leafLen)

	var scratch *[leafLen]byte
	defer func() {
		if scratch != nil {
			leafPool.Put(scratch)
		}
	}()

	part, off := 0, 0
	for consumed := 0; consumed < total; {
		n := min(leafLen, total-consumed)
		leafCounter := counter + uint64(len(leaves))*leafChunks
		// A full leaf that sits inside one part is hashed in place.
		if n == leafLen && len(parts[part])-off >= leafLen {
			buf := (*[leafLen]byte)(parts[part][off : off+leafLen])
			leaves = append(leaves, guts.CompressBuffer(buf, n, &guts.IV, leafCounter, 0))
			off += leafLen
		} else {
			if scratch == nil {
				scratch = pooledLeaf()
			}
			part, off = gather(scratch[:n], parts, part, off)
			leaves = append(leaves, guts.CompressBuffer(scratch, n, &guts.IV, leafCounter, 0))
		}
		for part < len(parts) && off == len(parts[part]) {
			part, off = part+1, 0
		}
		consumed += n
	}
	return mergeLeftBalanced(leaves)
}

// pooledLeaf returns a leaf-sized scratch buffer from leafPool.
func pooledLeaf() *[leafLen]byte {
	if b, ok := leafPool.Get().(*[leafLen]byte); ok {
		return b
	}
	return new([leafLen]byte)
}

// gather fills dst from parts starting at parts[part][off:], which must hold
// at least len(dst) bytes, and returns the position just past them.
func gather(dst []byte, parts [][]byte, part, off int) (int, int) {
	for filled := 0; filled < len(dst); {
		c := copy(dst[filled:], parts[part][off:])
		filled += c
		off += c
		if off == len(parts[part]) {
			part, off = part+1, 0
		}
	}
	return part, off
}

// mergeLeftBalanced merges sibling subtree nodes into their parent node.
// Every node but the last must cover the same power-of-two number of chunks,
// and the first must start at a counter aligned to that size.
func mergeLeftBalanced(nodes []guts.Node) guts.Node {
	if len(nodes) == 1 {
		return nodes[0]
	}
	split := 1 << (bits.Len(uint(len(nodes)-1)) - 1)
	left := guts.ChainingValue(mergeLeftBalanced(nodes[:split]))
	right := guts.ChainingValue(mergeLeftBalanced(nodes[split:]))
	return guts.ParentNode(left, right, &guts.IV, 0)
}

// rootHash finalizes a tree root node into the 32-byte BLAKE3 digest.
func rootHash(root guts.Node) [32]byte {
	root.Flags |= guts.FlagRoot
	out := guts.WordsToBytes(guts.CompressNode(root))
	return [32]byte(out[:32])
}
