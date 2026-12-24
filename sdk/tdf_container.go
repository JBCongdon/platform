package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/opentdf/platform/sdk/internal/keepstream"
	"github.com/opentdf/platform/sdk/internal/zipstream"
)

// TDFContainer selects the archive format that wraps a TDF's encrypted
// payload and manifest.
type TDFContainer int

const (
	// TDFContainerKeep writes the TDF as a Keep archive: the payload and
	// manifest are stored entries, each payload segment is one sealed frame,
	// and the catalog records a BLAKE3 hash of each entry. This is the
	// default for CreateTDF.
	//
	// Keep requires the encrypted segment (plaintext plus the 28-byte AES-GCM
	// nonce and tag) to be a power of two of at most 1 MiB, so the requested
	// segment size is rounded down to the nearest such plaintext size (the
	// 2 MiB default becomes 1 MiB - 28 bytes). The manifest records the
	// sizes actually used, so readers need no special handling.
	TDFContainerKeep TDFContainer = iota
	// TDFContainerZIP writes the classic ZIP container, for readers that do
	// not support Keep.
	TDFContainerZIP
)

// tdfAsKeep is the manifest payload protocol for a Keep-contained TDF.
const tdfAsKeep = "keep"

const gcmOverhead = gcmIvSize + aesBlockSize

// WithContainer selects the archive format CreateTDF writes. Reading
// detects the container automatically.
func WithContainer(container TDFContainer) TDFOption {
	return func(c *TDFConfig) error {
		switch container {
		case TDFContainerKeep, TDFContainerZIP:
			c.container = container
			return nil
		default:
			return fmt.Errorf("unknown TDF container %d", container)
		}
	}
}

// keepSegmentSize returns the plaintext segment size closest to, and no
// larger than, requested whose encrypted size Keep accepts. It never goes
// below minSegmentSize.
func keepSegmentSize(requested int64) int64 {
	encrypted := keepstream.FitSegmentSize(uint64(max(requested, 0) + gcmOverhead))
	for int64(encrypted)-gcmOverhead < minSegmentSize {
		encrypted *= 2
	}
	return int64(encrypted) - gcmOverhead
}

// segmentContentWriter is implemented by archive writers that need segment
// bytes rather than just their size and CRC. Keep hashes every segment into
// the entry's BLAKE3 content hash. The parts are not retained.
type segmentContentWriter interface {
	WriteSegmentContent(ctx context.Context, index int, crc uint32, parts ...[]byte) ([]byte, error)
}

// validKeepSegmentSize reports whether plaintext segments of segmentSize
// bytes encrypt to a size Keep accepts.
func validKeepSegmentSize(segmentSize int64) bool {
	return segmentSize > 0 && keepstream.ValidSegmentSize(uint64(segmentSize+gcmOverhead))
}

// keepArchiveFactory returns an archive factory for a Keep writer over
// plaintext segments of segmentSize bytes, which callers validate first with
// validKeepSegmentSize. maxSegments of zero means unbounded.
func keepArchiveFactory(segmentSize int64, maxSegments int) archiveWriterFactory {
	return func(c clock) zipstream.SegmentWriter {
		w, err := keepstream.NewSegmentWriter(uint64(segmentSize+gcmOverhead),
			keepstream.WithClock(c.Now), keepstream.WithMaxSegments(maxSegments))
		if err != nil {
			return failedArchiveWriter{err: fmt.Errorf("plaintext segment size %d: %w", segmentSize, err)}
		}
		return w
	}
}

// failedArchiveWriter rejects every write. It stands in for an archive
// writer whose construction failed, since factories cannot return errors.
type failedArchiveWriter struct{ err error }

func (f failedArchiveWriter) WriteSegment(context.Context, int, uint64, uint32) ([]byte, error) {
	return nil, &zipstream.Error{Op: "write", Type: tdfAsKeep, Err: f.err}
}

func (f failedArchiveWriter) Finalize(context.Context, []byte) ([]byte, error) {
	return nil, &zipstream.Error{Op: "finalize", Type: tdfAsKeep, Err: f.err}
}

func (failedArchiveWriter) CleanupSegment(int) error { return nil }

func (failedArchiveWriter) Close() error { return nil }

// tdfContainerReader is the read side shared by the ZIP and Keep containers.
type tdfContainerReader interface {
	Manifest() (string, error)
	ReadPayload(index, length int64) ([]byte, error)
	PayloadSize() (int64, error)
}

// openTDFContainer detects the container from its leading magic and opens
// it. maxManifestSize of zero or less means no manifest cap.
func openTDFContainer(r io.ReadSeeker, maxManifestSize int64) (tdfContainerReader, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek TDF start: %w", err)
	}
	magic := make([]byte, len(keepstream.Magic))
	n, err := io.ReadFull(r, magic)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read TDF magic: %w", err)
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek TDF start: %w", err)
	}
	if keepstream.IsKeep(magic[:n]) {
		kr, err := keepstream.NewTDFReader(r, keepstream.WithManifestMaxSize(maxManifestSize))
		if err != nil {
			return nil, fmt.Errorf("keepstream.NewTDFReader failed: %w", err)
		}
		return kr, nil
	}
	zr, err := zipstream.NewTDFReader(r, zipstream.WithTDFManifestMaxSize(maxManifestSize))
	if err != nil {
		return nil, fmt.Errorf("zipstream.NewTDFReader failed: %w", err)
	}
	return zr, nil
}
