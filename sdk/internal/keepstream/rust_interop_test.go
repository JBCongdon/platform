package keepstream

import (
	"bytes"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRustReferenceVerifiesGoArchive checks a multi-segment Go archive with
// the Rust reference implementation, which recomputes every frame CRC and
// entry BLAKE3 hash. Set KEEP_BIN to the Rust `keep` binary to run it.
func TestRustReferenceVerifiesGoArchive(t *testing.T) {
	bin := os.Getenv("KEEP_BIN")
	if bin == "" {
		t.Skip("KEEP_BIN not set")
	}
	rng := rand.New(rand.NewPCG(7, 8))
	payload := make([]byte, 5<<20+12345)
	for i := range payload {
		payload[i] = byte(rng.Uint32())
	}
	manifest := bytes.Repeat([]byte(`{"manifest":true}`), 70000) // > 1 MiB: two frames
	archive := buildArchive(t, payload, manifest, 256<<10)

	dir := t.TempDir()
	path := filepath.Join(dir, "go.keep")
	if err := os.WriteFile(path, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "verify", path).CombinedOutput(); err != nil {
		t.Fatalf("keep verify: %v\n%s", err, out)
	}
	dest := filepath.Join(dir, "out")
	if out, err := exec.Command(bin, "extract", path, dest).CombinedOutput(); err != nil {
		t.Fatalf("keep extract: %v\n%s", err, out)
	}
	for name, want := range map[string][]byte{PayloadPath: payload, ManifestPath: manifest} {
		got, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s extracted by Rust differs: %v", name, err)
		}
	}
}
