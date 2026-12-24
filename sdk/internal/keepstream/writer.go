package keepstream

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"

	"github.com/opentdf/platform/sdk/internal/zipstream"
)

// Errors specific to the Keep writer. Errors shared with the ZIP writer
// (ErrSegmentMissing, ErrNoSegmentZero, ErrDuplicateSegment,
// ErrInvalidSegment, ErrInvalidSize, ErrWriterClosed) are the zipstream
// sentinels, and every error is a *zipstream.Error, so callers that match on
// either keep working when the container changes.
var (
	// ErrSegmentContentRequired is returned by WriteSegment: Keep hashes
	// segment content and cannot accept a size and CRC alone.
	ErrSegmentContentRequired = errors.New("keep writer needs segment content; use WriteSegmentContent")
	// ErrSegmentGeometry is returned by Finalize when the written segments
	// are not contiguous from 0 or a segment other than the last is short.
	ErrSegmentGeometry = errors.New("keep segments must be contiguous and full except the last")
	// ErrSegmentSize is returned when the declared encrypted segment size is
	// not a power-of-two number of KiB no larger than MaxBlockSize.
	ErrSegmentSize = errors.New("keep encrypted segment size must be a power-of-two KiB, at most 1 MiB")
)

const writerType = "keep"

func opErr(op string, err error) error {
	return &zipstream.Error{Op: op, Type: writerType, Err: err}
}

// ValidSegmentSize reports whether an encrypted segment size can be written
// as Keep: a power-of-two number of KiB, at most MaxBlockSize.
func ValidSegmentSize(size uint64) bool {
	return size >= chunkLen && size <= MaxBlockSize && bits.OnesCount64(size) == 1
}

// FitSegmentSize returns the largest valid encrypted segment size no larger
// than size, or chunkLen when size is smaller than that.
func FitSegmentSize(size uint64) uint64 {
	size = min(size, MaxBlockSize)
	if size < chunkLen {
		return chunkLen
	}
	return 1 << (bits.Len64(size) - 1)
}

// Option configures a SegmentWriter.
type Option func(*SegmentWriter)

// WithMaxSegments bounds the segment index. The default is unbounded.
func WithMaxSegments(n int) Option {
	return func(w *SegmentWriter) {
		if n > 0 {
			w.maxSegments = n
		}
	}
}

// WithClock sets the clock that stamps entry modification times.
func WithClock(now func() time.Time) Option {
	return func(w *SegmentWriter) {
		if now != nil {
			w.now = now
		}
	}
}

type segmentRecord struct {
	size uint64
	node guts.Node
}

// SegmentWriter writes a Keep TDF one encrypted segment at a time. Segments
// may arrive in any order and concurrently. It satisfies the SDK's archive
// writer contract (zipstream.SegmentWriter) plus WriteSegmentContent, which
// the SDK uses whenever the archive writer offers it.
type SegmentWriter struct {
	segmentSize uint64
	maxSegments int
	now         func() time.Time

	mu        sync.Mutex
	segments  map[int]segmentRecord
	finalized bool
	closed    bool
}

// NewSegmentWriter returns a writer for segments of encryptedSegmentSize
// bytes (nonce, ciphertext and tag). Only the last segment may be shorter.
func NewSegmentWriter(encryptedSegmentSize uint64, opts ...Option) (*SegmentWriter, error) {
	if !ValidSegmentSize(encryptedSegmentSize) {
		return nil, fmt.Errorf("%w: %d", ErrSegmentSize, encryptedSegmentSize)
	}
	w := &SegmentWriter{
		segmentSize: encryptedSegmentSize,
		now:         time.Now,
		segments:    make(map[int]segmentRecord),
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// WriteSegment rejects the call: see ErrSegmentContentRequired.
func (w *SegmentWriter) WriteSegment(context.Context, int, uint64, uint32) ([]byte, error) {
	return nil, opErr("write", ErrSegmentContentRequired)
}

// WriteSegmentContent records segment index, whose bytes are the
// concatenation of parts with CRC-32 (IEEE) crc, and returns the archive
// bytes that precede those parts: the archive header for segment 0, then the
// segment's frame and block headers. The caller emits the returned prefix
// followed by parts. parts are hashed and not retained.
func (w *SegmentWriter) WriteSegmentContent(ctx context.Context, index int, crc uint32, parts ...[]byte) ([]byte, error) {
	var size uint64
	for _, p := range parts {
		size += uint64(len(p))
	}
	if size == 0 || size > w.segmentSize {
		return nil, opErr("write", fmt.Errorf("%w: segment %d is %d bytes, limit %d",
			zipstream.ErrInvalidSize, index, size, w.segmentSize))
	}
	if index < 0 || (w.maxSegments > 0 && index >= w.maxSegments) {
		return nil, opErr("write", zipstream.ErrInvalidSegment)
	}
	if err := ctx.Err(); err != nil {
		return nil, opErr("write", err)
	}
	if err := w.writable(index); err != nil {
		return nil, opErr("write", err)
	}

	// Hash outside the lock: this is the expensive part and segments are
	// written concurrently.
	node := subtreeNode(uint64(index)*(w.segmentSize/chunkLen), parts...)

	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.writableLocked(index); err != nil {
		return nil, opErr("write", err)
	}
	w.segments[index] = segmentRecord{size: size, node: node}

	prefix := segmentPrefix(uint32(size), crc)
	if index == 0 {
		return append(encodeHeader(flagStreaming, 0, 0), prefix...), nil
	}
	return prefix, nil
}

// CleanupSegment forgets segment index, so the caller may leave its bytes
// out or write it again. Cleaning up an unwritten index is a no-op.
func (w *SegmentWriter) CleanupSegment(index int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.segments, index)
	return nil
}

// Finalize returns the archive bytes that follow the last segment: the
// manifest entry, the catalog and the footer. It validates before changing
// anything, so every error leaves the writer as it was (Mutated false).
func (w *SegmentWriter) Finalize(ctx context.Context, manifest []byte) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed || w.finalized {
		return nil, opErr("finalize", zipstream.ErrWriterClosed)
	}
	if err := ctx.Err(); err != nil {
		return nil, opErr("finalize", err)
	}
	if len(w.segments) == 0 {
		return nil, opErr("finalize", zipstream.ErrSegmentMissing)
	}
	if _, ok := w.segments[0]; !ok {
		return nil, opErr("finalize", zipstream.ErrNoSegmentZero)
	}
	if len(manifest) == 0 {
		return nil, opErr("finalize", fmt.Errorf("%w: empty manifest", zipstream.ErrInvalidSize))
	}

	n := len(w.segments)
	nodes := make([]guts.Node, n)
	var payloadSize uint64
	for i := range n {
		seg, ok := w.segments[i]
		if !ok {
			return nil, opErr("finalize", fmt.Errorf("%w: segment %d missing of %d", ErrSegmentGeometry, i, n))
		}
		if i < n-1 && seg.size != w.segmentSize {
			return nil, opErr("finalize", fmt.Errorf("%w: segment %d is %d bytes, want %d",
				ErrSegmentGeometry, i, seg.size, w.segmentSize))
		}
		nodes[i] = seg.node
		payloadSize += seg.size
	}

	payloadOffset := uint64(headerLen)
	manifestOffset := payloadOffset + payloadSize + uint64(n)*SegmentPrefixLen
	payloadVO, err := virtualOffset(payloadOffset)
	if err != nil {
		return nil, opErr("finalize", err)
	}
	manifestVO, err := virtualOffset(manifestOffset)
	if err != nil {
		return nil, opErr("finalize", err)
	}

	mtime := uint64(max(0, w.now().UnixNano()))
	out := appendStoredFrames(nil, manifest)
	catalogOffset := manifestOffset + uint64(len(out))
	catalog := encodeCatalog([]entry{
		{
			path: PayloadPath, size: payloadSize, firstBlockOffset: payloadVO,
			mtime: mtime, mode: defaultMode, hash: rootHash(mergeLeftBalanced(nodes)),
		},
		{
			path: ManifestPath, size: uint64(len(manifest)), firstBlockOffset: manifestVO,
			mtime: mtime, mode: defaultMode, hash: blake3.Sum256(manifest),
		},
	})
	out = append(out, catalog...)
	out = append(out, footer{
		catalogOffset:     catalogOffset,
		catalogSize:       uint64(len(catalog)),
		totalUncompressed: payloadSize + uint64(len(manifest)),
	}.encode()...)

	w.finalized = true
	return out, nil
}

// Close releases the writer. Further writes fail with ErrWriterClosed.
func (w *SegmentWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	w.segments = nil
	return nil
}

func (w *SegmentWriter) writable(index int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writableLocked(index)
}

func (w *SegmentWriter) writableLocked(index int) error {
	if w.closed || w.finalized {
		return zipstream.ErrWriterClosed
	}
	if _, ok := w.segments[index]; ok {
		return zipstream.ErrDuplicateSegment
	}
	return nil
}
