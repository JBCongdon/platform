package sdk

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"testing"
)

// These benchmarks compare the TDF containers end to end: CreateTDF, the
// chunked writer, a full decrypt (including the KAS rewrap against a local
// fake) and random-access reads. Each case runs on ZIP and on Keep with the
// writers' default segment sizes, which is what callers get.
//
//	go test -run '^$' -bench 'BenchmarkTDF|BenchmarkChunkedWrite' -benchmem .
//
// Beyond the usual metrics they report tdf-bytes (archive size per TDF) and,
// for ReadAt, src-bytes/op (bytes read from the underlying source per call).

type benchContainer struct {
	name    string
	tdf     []TDFOption
	chunked []ChunkedWriterOption
}

var benchContainers = []benchContainer{
	{name: "zip", tdf: []TDFOption{WithContainer(TDFContainerZIP)}, chunked: []ChunkedWriterOption{WithChunkedZipContainer()}},
	{name: "keep", tdf: []TDFOption{WithContainer(TDFContainerKeep)}},
}

var benchSizes = []int{4 << 10, 1 << 20, 16 << 20, 64 << 20}

func benchSizeName(n int) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%dMiB", n>>20)
	}
	return fmt.Sprintf("%dKiB", n>>10)
}

func benchPayload(n int) []byte {
	p := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(p)
	return p
}

type benchEnv struct {
	sdk SDK
	kas *chunkedFakeKAS
}

func newBenchEnv(b *testing.B) benchEnv {
	b.Helper()
	kas := newChunkedFakeKAS(b)
	b.Cleanup(kas.server.Close)
	return benchEnv{sdk: newChunkedTestSDK(b), kas: kas}
}

func (e benchEnv) kasInfo() KASInfo {
	return KASInfo{URL: e.kas.url, PublicKey: e.kas.publicPEM, KID: e.kas.kid, Algorithm: "rsa:2048"}
}

// tdfOpts encrypts to the fake KAS with its key supplied, so CreateTDF
// makes no network calls.
func (e benchEnv) tdfOpts() []TDFOption {
	return []TDFOption{WithKasInformation(e.kasInfo()), WithAutoconfigure(false)}
}

func (e benchEnv) create(b *testing.B, c benchContainer, plain []byte) []byte {
	b.Helper()
	var out bytes.Buffer
	_, err := e.sdk.CreateTDF(&out, bytes.NewReader(plain), append(e.tdfOpts(), c.tdf...)...)
	if err != nil {
		b.Fatal(err)
	}
	return out.Bytes()
}

func BenchmarkTDFEncrypt(b *testing.B) {
	env := newBenchEnv(b)
	for _, c := range benchContainers {
		for _, n := range benchSizes {
			b.Run(c.name+"/"+benchSizeName(n), func(b *testing.B) {
				plain := benchPayload(n)
				opts := append(env.tdfOpts(), c.tdf...)
				var out bytes.Buffer
				b.SetBytes(int64(n))
				b.ResetTimer()
				for b.Loop() {
					out.Reset()
					if _, err := env.sdk.CreateTDF(&out, bytes.NewReader(plain), opts...); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(out.Len()), "tdf-bytes")
			})
		}
	}
}

func BenchmarkTDFDecrypt(b *testing.B) {
	env := newBenchEnv(b)
	for _, c := range benchContainers {
		for _, n := range benchSizes {
			b.Run(c.name+"/"+benchSizeName(n), func(b *testing.B) {
				tdf := env.create(b, c, benchPayload(n))
				b.SetBytes(int64(n))
				b.ResetTimer()
				for b.Loop() {
					r, err := env.sdk.LoadTDF(bytes.NewReader(tdf), WithKasAllowlist([]string{env.kas.url}))
					if err != nil {
						b.Fatal(err)
					}
					if _, err := r.WriteTo(io.Discard); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(tdf)), "tdf-bytes")
			})
		}
	}
}

// BenchmarkTDFDecryptPayload decrypts the whole payload of a TDF whose key
// is already unwrapped, so it measures container reads and AES-GCM without
// the KAS round trip that dominates BenchmarkTDFDecrypt.
func BenchmarkTDFDecryptPayload(b *testing.B) {
	env := newBenchEnv(b)
	for _, c := range benchContainers {
		for _, n := range benchSizes {
			b.Run(c.name+"/"+benchSizeName(n), func(b *testing.B) {
				tdf := env.create(b, c, benchPayload(n))
				r, err := env.sdk.LoadTDF(bytes.NewReader(tdf), WithKasAllowlist([]string{env.kas.url}))
				if err != nil {
					b.Fatal(err)
				}
				buf := make([]byte, n)
				if _, err := r.ReadAt(buf[:1], 0); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(n))
				b.ResetTimer()
				for b.Loop() {
					if k, err := r.ReadAt(buf, 0); err != nil && (!errors.Is(err, io.EOF) || k != n) {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkTDFReadAt reads 4 KiB at random offsets of a 64 MiB TDF whose key
// is already unwrapped, so it measures the container's range mapping.
func BenchmarkTDFReadAt(b *testing.B) {
	env := newBenchEnv(b)
	const n, readLen = 64 << 20, 4 << 10
	for _, c := range benchContainers {
		b.Run(c.name, func(b *testing.B) {
			tdf := env.create(b, c, benchPayload(n))
			src := &countingReadSeeker{ReadSeeker: bytes.NewReader(tdf)}
			r, err := env.sdk.LoadTDF(src, WithKasAllowlist([]string{env.kas.url}))
			if err != nil {
				b.Fatal(err)
			}
			buf := make([]byte, readLen)
			if _, err := r.ReadAt(buf, 0); err != nil {
				b.Fatal(err)
			}
			rng := rand.New(rand.NewSource(1))
			src.n = 0
			b.SetBytes(readLen)
			b.ResetTimer()
			for b.Loop() {
				if _, err := r.ReadAt(buf, rng.Int63n(n-readLen)); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(src.n)/float64(b.N), "src-bytes/op")
		})
	}
}

func BenchmarkChunkedWrite(b *testing.B) {
	env := newBenchEnv(b)
	seg := int(defaultChunkedKeepSegmentSize)
	for _, c := range benchContainers {
		for _, n := range benchSizes {
			b.Run(c.name+"/"+benchSizeName(n), func(b *testing.B) {
				plain := benchPayload(n)
				opts := append([]ChunkedWriterOption{WithChunkedDefaultKAS(env.kas.simpleKey())}, c.chunked...)
				var size int64
				b.SetBytes(int64(n))
				b.ResetTimer()
				for b.Loop() {
					ctx := b.Context()
					w, err := NewChunkedWriter(ctx, opts...)
					if err != nil {
						b.Fatal(err)
					}
					size = 0
					for i := 0; i*seg < n; i++ {
						res, err := w.WriteSegment(ctx, i, plain[i*seg:min((i+1)*seg, n)])
						if err != nil {
							b.Fatal(err)
						}
						k, _ := io.Copy(io.Discard, res.TDFData)
						size += k
					}
					fin, err := w.Finalize(ctx)
					if err != nil {
						b.Fatal(err)
					}
					size += int64(len(fin.Data))
				}
				b.ReportMetric(float64(size), "tdf-bytes")
			})
		}
	}
}
