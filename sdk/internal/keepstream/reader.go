package keepstream

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"

	"lukechampine.com/blake3"
)

const (
	// maxCatalogSize bounds the catalog read before it is parsed. A TDF
	// catalog holds two entries; the bound leaves room for extra fields.
	maxCatalogSize = 1 << 20
	maxEntries     = 1024
	// manifestNameSpec is the TDF specification's manifest name, preferred
	// over ManifestPath when an archive carries both, as in the ZIP reader.
	manifestNameSpec = "manifest.json"
)

// ErrEntryNotFound reports a missing payload or manifest entry.
var ErrEntryNotFound = errors.New("keep: entry not found")

// TDFReader reads the payload and manifest of a Keep TDF. It mirrors
// zipstream.TDFReader. Methods are safe for concurrent use; reads are
// serialized over the underlying io.ReadSeeker.
type TDFReader struct {
	mu              sync.Mutex
	src             io.ReadSeeker
	frameEnd        uint64 // frames occupy [HeaderLen, frameEnd)
	payload         *entryReader
	manifest        *entryReader
	manifestMaxSize int64
}

// ReaderOption configures a TDFReader.
type ReaderOption func(*TDFReader)

// WithManifestMaxSize caps the manifest size in bytes. Zero or less means no
// cap beyond the archive's own bounds.
func WithManifestMaxSize(size int64) ReaderOption {
	return func(r *TDFReader) { r.manifestMaxSize = size }
}

// IsKeep reports whether prefix starts with the Keep archive magic.
func IsKeep(prefix []byte) bool {
	return len(prefix) >= len(Magic) && [4]byte(prefix[:4]) == Magic
}

// NewTDFReader validates the archive header, footer and catalog of src and
// locates the payload and manifest entries. Frame headers are validated as
// they are reached.
func NewTDFReader(src io.ReadSeeker, opts ...ReaderOption) (*TDFReader, error) {
	end, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("keep: seek end: %w", err)
	}
	size := uint64(end)
	if size < headerLen+footerLen {
		return nil, formatErr("archive is %d bytes", size)
	}
	r := &TDFReader{src: src}
	for _, opt := range opts {
		opt(r)
	}

	hb, err := r.readAt(0, headerLen)
	if err != nil {
		return nil, err
	}
	h, err := decodeHeader(hb)
	if err != nil {
		return nil, err
	}
	fb, err := r.readAt(size-footerLen, footerLen)
	if err != nil {
		return nil, err
	}
	f, err := decodeFooter(fb)
	if err != nil {
		return nil, err
	}

	// Streaming archives defer the layout to the footer (ADR-0005).
	streaming := h.flags&flagStreaming != 0
	if streaming {
		if h.catalogOffset != 0 || h.entryCount != 0 {
			return nil, formatErr("streaming archive header must defer catalog offset and entry count")
		}
	} else if h.catalogOffset != f.catalogOffset {
		return nil, formatErr("header and footer catalog offsets differ")
	}
	footerStart := size - footerLen
	if f.catalogOffset < headerLen || f.catalogOffset > footerStart ||
		f.catalogSize != footerStart-f.catalogOffset {
		return nil, formatErr("catalog must end at the footer")
	}
	if f.catalogSize > maxCatalogSize {
		return nil, formatErr("catalog is %d bytes, limit %d", f.catalogSize, maxCatalogSize)
	}
	r.frameEnd = f.catalogOffset
	if f.indexSize != 0 {
		if f.indexOffset < headerLen || f.indexOffset > f.catalogOffset ||
			f.catalogOffset-f.indexOffset != f.indexSize {
			return nil, formatErr("sparse index must immediately precede the catalog")
		}
		r.frameEnd = f.indexOffset
	}

	cb, err := r.readAt(f.catalogOffset, f.catalogSize)
	if err != nil {
		return nil, err
	}
	entries, err := decodeCatalog(cb, maxEntries)
	if err != nil {
		return nil, err
	}
	if !streaming && uint64(len(entries)) != h.entryCount {
		return nil, formatErr("header entry count %d, catalog has %d", h.entryCount, len(entries))
	}

	var total uint64
	byPath := make(map[string]entry, len(entries))
	for _, e := range entries {
		if _, dup := byPath[e.path]; dup {
			return nil, formatErr("duplicate entry %q", e.path)
		}
		byPath[e.path] = e
		if total+e.size < total {
			return nil, formatErr("entry sizes overflow")
		}
		total += e.size
	}
	if total != f.totalUncompressed {
		return nil, formatErr("footer total %d, entries total %d", f.totalUncompressed, total)
	}

	if e, ok := byPath[PayloadPath]; ok {
		if r.payload, err = r.newEntryReader(e); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{manifestNameSpec, ManifestPath} {
		if e, ok := byPath[name]; ok {
			if r.manifest, err = r.newEntryReader(e); err != nil {
				return nil, err
			}
			break
		}
	}
	return r, nil
}

// Manifest returns the manifest entry, verified against its catalog hash.
func (r *TDFReader) Manifest() (string, error) {
	if r.manifest == nil {
		return "", fmt.Errorf("no %s or %s entry: %w", manifestNameSpec, ManifestPath, ErrEntryNotFound)
	}
	limit := r.manifestMaxSize
	if limit <= 0 {
		limit = math.MaxInt64
	}
	if r.manifest.entry.size > uint64(limit) {
		return "", fmt.Errorf("keep: manifest is %d bytes, limit %d", r.manifest.entry.size, limit)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	data, err := r.manifest.read(0, r.manifest.entry.size)
	if err != nil {
		return "", err
	}
	if blake3.Sum256(data) != r.manifest.entry.hash {
		return "", formatErr("manifest content hash mismatch")
	}
	return string(data), nil
}

// ReadPayload returns length payload bytes starting at index. The payload's
// content hash is not checked here: TDF segment integrity covers it, and
// VerifyPayload checks the whole payload without a key.
func (r *TDFReader) ReadPayload(index, length int64) ([]byte, error) {
	if r.payload == nil {
		return nil, fmt.Errorf("no %s entry: %w", PayloadPath, ErrEntryNotFound)
	}
	if index < 0 || length < 0 || uint64(index)+uint64(length) > r.payload.entry.size {
		return nil, fmt.Errorf("keep: payload read [%d,+%d) outside %d bytes", index, length, r.payload.entry.size)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.payload.read(uint64(index), uint64(length))
}

// VerifyPayload reads the whole payload and checks it against its catalog hash. It needs no key.
// The hash is unkeyed BLAKE3, so a match rules out corruption, not deliberate tampering; the
// keyed TDF segment integrity checked at decrypt covers that.
func (r *TDFReader) VerifyPayload() error {
	if r.payload == nil {
		return fmt.Errorf("no %s entry: %w", PayloadPath, ErrEntryNotFound)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	const chunk = 1 << 20
	hasher := blake3.New(32, nil) //nolint:mnd // BLAKE3-256
	size := r.payload.entry.size
	for off := uint64(0); off < size; off += chunk {
		data, err := r.payload.read(off, min(chunk, size-off))
		if err != nil {
			return err
		}
		_, _ = hasher.Write(data)
	}
	if [32]byte(hasher.Sum(nil)) != r.payload.entry.hash {
		return formatErr("payload content hash mismatch")
	}
	return nil
}

// PayloadSize returns the payload entry size.
func (r *TDFReader) PayloadSize() (int64, error) {
	if r.payload == nil {
		return -1, fmt.Errorf("no %s entry: %w", PayloadPath, ErrEntryNotFound)
	}
	if r.payload.entry.size > math.MaxInt64 {
		return -1, formatErr("payload size overflows int64")
	}
	return int64(r.payload.entry.size), nil
}

func (r *TDFReader) readAt(off, n uint64) ([]byte, error) {
	if n > math.MaxInt32 {
		return nil, formatErr("read of %d bytes", n)
	}
	if _, err := r.src.Seek(int64(off), io.SeekStart); err != nil {
		return nil, fmt.Errorf("keep: seek %d: %w", off, err)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r.src, b); err != nil {
		return nil, fmt.Errorf("keep: read %d bytes at %d: %w", n, off, err)
	}
	return b, nil
}

// span maps a run of entry content onto stored block bytes.
type span struct {
	logical  uint64 // offset within the entry
	physical uint64 // archive offset of the first byte
	length   uint64
}

// entryReader maps an entry's content onto the stored blocks of consecutive
// frames, indexing frames only as far as reads require.
type entryReader struct {
	r         *TDFReader
	entry     entry
	spans     []span
	indexed   uint64 // entry bytes covered by spans
	nextFrame uint64 // archive offset of the next unindexed frame
	skip      uint64 // content bytes to skip in the first frame
}

func (r *TDFReader) newEntryReader(e entry) (*entryReader, error) {
	er := &entryReader{r: r, entry: e}
	if e.size == 0 {
		return er, nil
	}
	er.nextFrame = e.firstBlockOffset >> virtualBlockBits
	er.skip = e.firstBlockOffset & (1<<virtualBlockBits - 1)
	if er.nextFrame < headerLen || er.nextFrame >= r.frameEnd {
		return nil, formatErr("entry %q starts outside the frame region", e.path)
	}
	return er, nil
}

func (er *entryReader) read(off, n uint64) ([]byte, error) {
	out := make([]byte, 0, n)
	for n > 0 {
		for off >= er.indexed {
			if err := er.indexFrame(); err != nil {
				return nil, err
			}
		}
		i := sort.Search(len(er.spans), func(i int) bool {
			return er.spans[i].logical+er.spans[i].length > off
		})
		s := er.spans[i]
		within := off - s.logical
		take := min(n, s.length-within)
		b, err := er.r.readAt(s.physical+within, take)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		off += take
		n -= take
	}
	return out, nil
}

// indexFrame validates the next frame and appends its block spans.
func (er *entryReader) indexFrame() error {
	start := er.nextFrame
	if start >= er.r.frameEnd || er.r.frameEnd-start < frameHeaderPrefix {
		return formatErr("entry %q runs past the frame region", er.entry.path)
	}
	// One read covers the frame header and, for single-block frames, the
	// block header that follows it.
	pre, err := er.r.readAt(start, min(SegmentPrefixLen, er.r.frameEnd-start))
	if err != nil {
		return err
	}
	if [4]byte(pre[:4]) != frameMagic {
		return formatErr("bad frame magic at %d", start)
	}
	frameSize := uint64(binary.LittleEndian.Uint32(pre[4:]))
	blockCount := uint64(binary.LittleEndian.Uint16(pre[8:]))
	if pre[10] != 0 {
		return formatErr("compressed frames are not supported")
	}
	if pre[11]&^(frameFlagSealed|1<<1) != 0 {
		return formatErr("reserved frame flags set at %d", start)
	}
	tableLen := frameHeaderPrefix + blockOffsetLen*blockCount
	if blockCount == 0 || frameSize < tableLen || frameSize > er.r.frameEnd-start {
		return formatErr("bad frame layout at %d", start)
	}
	hdr := pre
	if uint64(len(hdr)) < tableLen {
		if hdr, err = er.r.readAt(start, tableLen); err != nil {
			return err
		}
	}

	cursor := tableLen
	for b := range blockCount {
		if uint64(binary.LittleEndian.Uint32(hdr[frameHeaderPrefix+4*b:])) != cursor ||
			frameSize-cursor < blockHeaderLen {
			return formatErr("bad block table at %d", start)
		}
		var bh []byte
		if cursor+blockHeaderLen <= uint64(len(pre)) {
			bh = pre[cursor : cursor+blockHeaderLen]
		} else if bh, err = er.r.readAt(start+cursor, blockHeaderLen); err != nil {
			return err
		}
		stored := uint64(binary.LittleEndian.Uint32(bh))
		if stored != uint64(binary.LittleEndian.Uint32(bh[4:])) || stored > MaxBlockSize {
			return formatErr("bad stored block at %d", start+cursor)
		}
		dataStart := cursor + blockHeaderLen
		if frameSize-dataStart < stored {
			return formatErr("block overruns frame at %d", start)
		}
		phys, length := start+dataStart, stored
		if er.skip > 0 {
			cut := min(er.skip, length)
			phys, length, er.skip = phys+cut, length-cut, er.skip-cut
		}
		if remaining := er.entry.size - er.indexed; length > remaining {
			length = remaining
		}
		if length > 0 {
			er.spans = append(er.spans, span{logical: er.indexed, physical: phys, length: length})
			er.indexed += length
		}
		cursor = dataStart + stored
	}
	if cursor != frameSize {
		return formatErr("frame size mismatch at %d", start)
	}
	er.nextFrame = start + frameSize
	return nil
}
