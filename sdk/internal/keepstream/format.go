// Package keepstream writes and reads TDF containers in the Keep archive
// format (Keep specification v0.1) in place of ZIP.
//
// A Keep TDF holds two stored entries, "0.payload" and "0.manifest.json",
// in that order. The archive is written in streaming mode: the header is
// emitted with segment 0 and defers the catalog offset and entry count to
// the footer and catalog header (Rutter ADR-0283). Each payload segment is
// one sealed, single-block frame, so its archive bytes are a fixed 28-byte
// prefix followed by the segment exactly as the SDK encrypted it.
package keepstream

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// Entry paths inside a Keep TDF. They match the ZIP TDF names so the manifest
// payload reference is unchanged.
const (
	PayloadPath  = "0.payload"
	ManifestPath = "0.manifest.json"
)

// Magic is the first four bytes of every Keep archive.
var Magic = [4]byte{'K', 'E', 'E', 'P'}

var (
	footerMagic  = [4]byte{'P', 'E', 'E', 'K'}
	frameMagic   = [4]byte{'F', 'R', 'M', 0}
	catalogMagic = [4]byte{'C', 'A', 'T', 0}
)

const (
	versionMajor = 0
	versionMinor = 1

	headerLen         = 32
	footerLen         = 48
	frameHeaderPrefix = 16
	blockOffsetLen    = 4 // one u32 entry in a frame's block table
	blockHeaderLen    = 8
	catalogHeaderLen  = 24
	entryFixedLen     = 82 // header without path and extra fields
	entryPrefixLen    = 4  // header_size u16 and path_len u16
	// entryExtrasAt is where the extra fields begin, measured from the end
	// of the path.
	entryExtrasAt    = entryFixedLen - entryPrefixLen
	extraFieldPrefix = 6

	// SegmentPrefixLen is the archive overhead per payload segment: a frame
	// header with a one-entry block table, then a block header.
	SegmentPrefixLen = frameHeaderPrefix + blockOffsetLen + blockHeaderLen

	// HeaderLen is the size of the archive header that precedes segment 0.
	HeaderLen = headerLen

	flagStreaming   uint32 = 1 << 3
	allowedFlags    uint32 = 0xff
	frameFlagSealed byte   = 1 << 0

	// MaxBlockSize is the largest stored block, and so the largest encrypted
	// segment, Keep v0.1 permits.
	MaxBlockSize = 1 << 20

	// Manifest frames follow the Rust reference builder: 64 KiB blocks,
	// sixteen to a frame. Matching it keeps small archives byte-identical.
	manifestBlockSize   = 64 << 10
	manifestFrameBlocks = 16

	defaultMode = 0o100644

	virtualBlockBits = 16
	maxFrameOffset   = 1<<48 - 1
)

// ErrFormat reports bytes that are not a valid Keep TDF.
var ErrFormat = errors.New("keep: invalid archive")

func formatErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, args...))
}

func encodeHeader(flags uint32, entryCount, catalogOffset uint64) []byte {
	b := make([]byte, headerLen)
	copy(b, Magic[:])
	binary.LittleEndian.PutUint16(b[4:], versionMajor)
	binary.LittleEndian.PutUint16(b[6:], versionMinor)
	binary.LittleEndian.PutUint32(b[8:], flags)
	binary.LittleEndian.PutUint64(b[12:], entryCount)
	binary.LittleEndian.PutUint64(b[20:], catalogOffset)
	binary.LittleEndian.PutUint32(b[28:], crc32.ChecksumIEEE(b[:28]))
	return b
}

type header struct {
	flags         uint32
	entryCount    uint64
	catalogOffset uint64
}

func decodeHeader(b []byte) (header, error) {
	if len(b) != headerLen {
		return header{}, formatErr("archive header is %d bytes", len(b))
	}
	if [4]byte(b[:4]) != Magic {
		return header{}, formatErr("bad archive magic")
	}
	if crc32.ChecksumIEEE(b[:28]) != binary.LittleEndian.Uint32(b[28:]) {
		return header{}, formatErr("archive header checksum mismatch")
	}
	if major := binary.LittleEndian.Uint16(b[4:]); major != versionMajor {
		return header{}, formatErr("unsupported major version %d", major)
	}
	h := header{
		flags:         binary.LittleEndian.Uint32(b[8:]),
		entryCount:    binary.LittleEndian.Uint64(b[12:]),
		catalogOffset: binary.LittleEndian.Uint64(b[20:]),
	}
	if h.flags&^allowedFlags != 0 {
		return header{}, formatErr("reserved archive flags set")
	}
	return h, nil
}

type footer struct {
	catalogOffset     uint64
	catalogSize       uint64
	indexOffset       uint64
	indexSize         uint64
	totalUncompressed uint64
}

func (f footer) encode() []byte {
	b := make([]byte, footerLen)
	binary.LittleEndian.PutUint64(b[0:], f.catalogOffset)
	binary.LittleEndian.PutUint64(b[8:], f.catalogSize)
	binary.LittleEndian.PutUint64(b[16:], f.indexOffset)
	binary.LittleEndian.PutUint64(b[24:], f.indexSize)
	binary.LittleEndian.PutUint64(b[32:], f.totalUncompressed)
	binary.LittleEndian.PutUint32(b[40:], crc32.ChecksumIEEE(b[:40]))
	copy(b[44:], footerMagic[:])
	return b
}

func decodeFooter(b []byte) (footer, error) {
	if len(b) != footerLen {
		return footer{}, formatErr("archive footer is %d bytes", len(b))
	}
	if [4]byte(b[44:48]) != footerMagic {
		return footer{}, formatErr("bad footer magic")
	}
	if crc32.ChecksumIEEE(b[:40]) != binary.LittleEndian.Uint32(b[40:]) {
		return footer{}, formatErr("archive footer checksum mismatch")
	}
	return footer{
		catalogOffset:     binary.LittleEndian.Uint64(b[0:]),
		catalogSize:       binary.LittleEndian.Uint64(b[8:]),
		indexOffset:       binary.LittleEndian.Uint64(b[16:]),
		indexSize:         binary.LittleEndian.Uint64(b[24:]),
		totalUncompressed: binary.LittleEndian.Uint64(b[32:]),
	}, nil
}

// segmentPrefix returns the frame and block headers for a sealed frame that
// holds size stored bytes whose CRC-32 (IEEE) is crc, as one block.
func segmentPrefix(size uint32, crc uint32) []byte {
	b := make([]byte, SegmentPrefixLen)
	copy(b, frameMagic[:])
	binary.LittleEndian.PutUint32(b[4:], uint32(SegmentPrefixLen)+size)
	binary.LittleEndian.PutUint16(b[8:], 1)
	b[10] = 0 // stored
	b[11] = frameFlagSealed
	binary.LittleEndian.PutUint32(b[12:], crc)
	binary.LittleEndian.PutUint32(b[16:], frameHeaderPrefix+blockOffsetLen)
	binary.LittleEndian.PutUint32(b[20:], size)
	binary.LittleEndian.PutUint32(b[24:], size)
	return b
}

// appendStoredFrames appends data as sealed stored frames and returns the
// extended buffer.
func appendStoredFrames(dst, data []byte) []byte {
	for len(data) > 0 {
		var blocks [][]byte
		for len(blocks) < manifestFrameBlocks && len(data) > 0 {
			n := min(manifestBlockSize, len(data))
			blocks = append(blocks, data[:n])
			data = data[n:]
		}
		tableLen := frameHeaderPrefix + blockOffsetLen*len(blocks)
		frameLen := tableLen
		crc := uint32(0)
		for _, blk := range blocks {
			frameLen += blockHeaderLen + len(blk)
			crc = crc32.Update(crc, crc32.IEEETable, blk)
		}
		start := len(dst)
		dst = append(dst, make([]byte, tableLen)...)
		h := dst[start:]
		copy(h, frameMagic[:])
		binary.LittleEndian.PutUint32(h[4:], uint32(frameLen))
		binary.LittleEndian.PutUint16(h[8:], uint16(len(blocks)))
		h[11] = frameFlagSealed
		binary.LittleEndian.PutUint32(h[12:], crc)
		cursor := tableLen
		for i, blk := range blocks {
			binary.LittleEndian.PutUint32(h[frameHeaderPrefix+4*i:], uint32(cursor))
			cursor += blockHeaderLen + len(blk)
		}
		for _, blk := range blocks {
			dst = binary.LittleEndian.AppendUint32(dst, uint32(len(blk)))
			dst = binary.LittleEndian.AppendUint32(dst, uint32(len(blk)))
			dst = append(dst, blk...)
		}
	}
	return dst
}

// entry is one catalog entry of a stored, extra-field-free Keep entry.
type entry struct {
	path             string
	size             uint64
	firstBlockOffset uint64
	mtime            uint64
	mode             uint32
	uid, gid         uint32
	hash             [32]byte
}

func encodeCatalog(entries []entry) []byte {
	var body []byte
	for _, e := range entries {
		body = binary.LittleEndian.AppendUint16(body, uint16(entryFixedLen+len(e.path)))
		body = binary.LittleEndian.AppendUint16(body, uint16(len(e.path)))
		body = append(body, e.path...)
		body = binary.LittleEndian.AppendUint64(body, e.size) // uncompressed
		body = binary.LittleEndian.AppendUint64(body, e.size) // compressed (stored)
		body = binary.LittleEndian.AppendUint64(body, e.firstBlockOffset)
		body = binary.LittleEndian.AppendUint64(body, e.mtime)
		body = binary.LittleEndian.AppendUint32(body, e.mode)
		body = binary.LittleEndian.AppendUint32(body, e.uid)
		body = binary.LittleEndian.AppendUint32(body, e.gid)
		body = append(body, e.hash[:]...)
		body = binary.LittleEndian.AppendUint16(body, 0) // extra fields
	}
	b := make([]byte, catalogHeaderLen, catalogHeaderLen+len(body))
	copy(b, catalogMagic[:])
	binary.LittleEndian.PutUint64(b[4:], uint64(len(entries)))
	binary.LittleEndian.PutUint32(b[16:], uint32(len(body)))
	binary.LittleEndian.PutUint32(b[20:], crc32.ChecksumIEEE(body))
	return append(b, body...)
}

// decodeCatalog parses a catalog, skipping catalog-level and entry extra
// fields. maxEntries bounds the allocation before the body is walked.
func decodeCatalog(b []byte, maxEntries uint64) ([]entry, error) {
	if len(b) < catalogHeaderLen {
		return nil, formatErr("catalog is %d bytes", len(b))
	}
	if [4]byte(b[:4]) != catalogMagic {
		return nil, formatErr("bad catalog magic")
	}
	count := binary.LittleEndian.Uint64(b[4:])
	if b[12] != 0 {
		return nil, formatErr("compressed catalogs are not supported")
	}
	if b[13] != 0 || b[14] != 0 || b[15] != 0 {
		return nil, formatErr("catalog reserved bytes set")
	}
	body := b[catalogHeaderLen:]
	if uint64(len(body)) != uint64(binary.LittleEndian.Uint32(b[16:])) {
		return nil, formatErr("catalog size mismatch")
	}
	if crc32.ChecksumIEEE(body) != binary.LittleEndian.Uint32(b[20:]) {
		return nil, formatErr("catalog checksum mismatch")
	}
	if count > maxEntries || count > uint64(len(body)/entryFixedLen) {
		return nil, formatErr("catalog declares %d entries", count)
	}

	pos := 0
	if len(body) >= 4 && binary.LittleEndian.Uint16(body) == 0 {
		// Catalog-level extra fields (specification 4.5).
		n := int(binary.LittleEndian.Uint16(body[2:]))
		pos = 4
		for range n {
			next, err := skipExtraField(body, pos)
			if err != nil {
				return nil, err
			}
			pos = next
		}
	}

	entries := make([]entry, 0, count)
	for range count {
		if len(body)-pos < entryPrefixLen {
			return nil, formatErr("truncated catalog entry")
		}
		size := int(binary.LittleEndian.Uint16(body[pos:]))
		pathLen := int(binary.LittleEndian.Uint16(body[pos+2:]))
		if size < entryFixedLen+pathLen || len(body)-pos < size {
			return nil, formatErr("bad catalog entry size")
		}
		h := body[pos : pos+size]
		p := entryPrefixLen + pathLen
		e := entry{
			path:             string(h[entryPrefixLen:p]),
			size:             binary.LittleEndian.Uint64(h[p:]),
			firstBlockOffset: binary.LittleEndian.Uint64(h[p+16:]),
			mtime:            binary.LittleEndian.Uint64(h[p+24:]),
			mode:             binary.LittleEndian.Uint32(h[p+32:]),
			uid:              binary.LittleEndian.Uint32(h[p+36:]),
			gid:              binary.LittleEndian.Uint32(h[p+40:]),
			hash:             [32]byte(h[p+44 : p+76]),
		}
		if compressed := binary.LittleEndian.Uint64(h[p+8:]); compressed != e.size {
			return nil, formatErr("entry %q is compressed", e.path)
		}
		extras := int(binary.LittleEndian.Uint16(h[p+76:]))
		xp := p + entryExtrasAt
		for range extras {
			next, err := skipExtraField(h, xp)
			if err != nil {
				return nil, err
			}
			xp = next
		}
		if xp != size {
			return nil, formatErr("catalog entry %q size mismatch", e.path)
		}
		entries = append(entries, e)
		pos += size
	}
	if pos != len(body) {
		return nil, formatErr("trailing catalog bytes")
	}
	return entries, nil
}

func skipExtraField(b []byte, pos int) (int, error) {
	if len(b)-pos < extraFieldPrefix {
		return 0, formatErr("truncated extra field")
	}
	n := uint64(binary.LittleEndian.Uint32(b[pos+2:]))
	if uint64(len(b)-pos-extraFieldPrefix) < n {
		return 0, formatErr("truncated extra field")
	}
	return pos + extraFieldPrefix + int(n), nil
}

func virtualOffset(frameOffset uint64) (uint64, error) {
	if frameOffset > maxFrameOffset {
		return 0, formatErr("frame offset %d exceeds 48 bits", frameOffset)
	}
	return frameOffset << virtualBlockBits, nil
}
