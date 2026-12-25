package plotrelations

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const helperEnv = "PLOTRELATIONS_HELPER_MODE"

// TestMain lets the test binary act as a scripted sidecar.
func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		runHelper(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runHelper(mode string) {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	count := 0
	for scanner.Scan() {
		count++
		var request map[string]any
		_ = json.Unmarshal(scanner.Bytes(), &request)
		id := request["id"]
		switch {
		case mode == "hang-first" && count == 1:
			time.Sleep(time.Hour)
		case mode == "error":
			fmt.Fprintf(os.Stdout, `{"version":1,"id":%v,"ok":false,"error":"boom"}`+"\n", id)
		case mode == "bad-id":
			fmt.Fprintln(os.Stdout, `{"version":1,"id":999,"ok":true}`)
		case mode == "exit":
			os.Exit(3)
		default:
			fmt.Fprintf(os.Stdout, `{"version":1,"id":%v,"ok":true,"revision":%d,"digest":"sha256:x","changed":false,"results":[{"target":"b","path":[{"node":"a"},{"via":"t","node":"b"}]}]}`+"\n", id, count)
		}
	}
}

func helperClient(t *testing.T, mode string, timeout time.Duration) *Client {
	t.Helper()
	t.Setenv(helperEnv, mode)
	client, err := NewClient(Config{Command: os.Args[0], Args: []string{"-test.run=^$"}, Timeout: timeout})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func reachAB() ReachRequest {
	return ReachRequest{Sources: []string{"a"}, EdgeTypes: []string{"t"}, Targets: []string{"b"}}
}

func TestClientRoundTripReusesProcess(t *testing.T) {
	client := helperClient(t, "ok", 5*time.Second)
	for want := uint64(1); want <= 3; want++ {
		response, err := client.Reach(t.Context(), reachAB())
		require.NoError(t, err)
		require.Equal(t, want, response.Revision, "one long-running process answers every request")
		require.Equal(t, []Step{{Node: "a"}, {Via: "t", Node: "b"}}, response.Results[0].Path)
	}
}

func TestClientEngineError(t *testing.T) {
	client := helperClient(t, "error", 5*time.Second)
	_, err := client.Reach(t.Context(), reachAB())
	require.ErrorIs(t, err, ErrEngine)
	require.ErrorContains(t, err, "boom")
}

func TestClientRejectsMismatchedResponse(t *testing.T) {
	client := helperClient(t, "bad-id", 5*time.Second)
	_, err := client.Reach(t.Context(), reachAB())
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestClientTimeoutRestartsProcess(t *testing.T) {
	client := helperClient(t, "hang-first", 200*time.Millisecond)
	_, err := client.Reach(t.Context(), reachAB())
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// A fresh process answers; its first request would hang too, so the helper counts from one.
	t.Setenv(helperEnv, "ok")
	response, err := client.Reach(t.Context(), reachAB())
	require.NoError(t, err)
	require.Equal(t, uint64(1), response.Revision)
}

func TestClientProcessExit(t *testing.T) {
	client := helperClient(t, "exit", 5*time.Second)
	_, err := client.Reach(t.Context(), reachAB())
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestClientClosed(t *testing.T) {
	client := helperClient(t, "ok", 5*time.Second)
	require.NoError(t, client.Close())
	require.NoError(t, client.Close())
	_, err := client.Reach(t.Context(), reachAB())
	require.ErrorIs(t, err, ErrClosed)
}

func TestClientPinned(t *testing.T) {
	client := helperClient(t, "ok", 5*time.Second)
	var _ Pinner = client
	calls := 0
	err := client.Pinned(t.Context(), func(engine Engine) error {
		for range 2 {
			if _, err := engine.Reach(t.Context(), reachAB()); err != nil {
				return err
			}
			calls++
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	// The client is released afterwards.
	_, err = client.Reach(t.Context(), reachAB())
	require.NoError(t, err)
}

func TestNewClientRequiresCommand(t *testing.T) {
	_, err := NewClient(Config{})
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestNewClientRequiresBuiltSidecar(t *testing.T) {
	_, err := NewClient(Config{Command: filepath.Join(t.TempDir(), "plot-relations")})
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorContains(t, err, "make plot-relations")
}

// TestPlotSidecar exercises the real plot-relations binary when PLOT_RELATIONS_BIN is set.
func TestPlotSidecar(t *testing.T) {
	bin := os.Getenv("PLOT_RELATIONS_BIN")
	if bin == "" {
		t.Skip("PLOT_RELATIONS_BIN not set")
	}
	client, err := NewClient(Config{Command: bin})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	scope := Scope{
		ID:    "definition:d",
		Nodes: []Node{{ID: "sm"}, {ID: "v1"}, {ID: "v2"}},
		Edges: []Edge{{Source: "sm", Type: "grants:read", Target: "v1"}, {Source: "v1", Type: "dominates", Target: "v2"}},
	}
	request := ReachRequest{
		Sync:      []Scope{scope},
		Sources:   []string{"entity:e"},
		Overlay:   []Edge{{Source: "entity:e", Type: "matched", Target: "sm"}},
		EdgeTypes: []string{"matched", "grants:read", "dominates"},
		Targets:   []string{"v2", "missing"},
	}
	first, err := client.Reach(t.Context(), request)
	require.NoError(t, err)
	require.True(t, first.Changed)
	require.Len(t, first.Results, 2)
	require.Len(t, first.Results[0].Path, 4)
	require.Nil(t, first.Results[1].Path)

	again, err := client.Reach(t.Context(), request)
	require.NoError(t, err)
	require.False(t, again.Changed)
	require.Equal(t, first.Revision, again.Revision)
	require.Equal(t, first.Digest, again.Digest)

	scope.Edges = scope.Edges[1:]
	request.Sync = []Scope{scope}
	revoked, err := client.Reach(t.Context(), request)
	require.NoError(t, err)
	require.Greater(t, revoked.Revision, first.Revision)
	require.Nil(t, revoked.Results[0].Path)

	at := first.Revision
	historical, err := client.Reach(t.Context(), ReachRequest{
		Sources: request.Sources, Overlay: request.Overlay, EdgeTypes: request.EdgeTypes, Targets: []string{"v2"}, At: &at,
	})
	require.NoError(t, err)
	require.Equal(t, first.Revision, historical.Revision)
	require.NotNil(t, historical.Results[0].Path)

	_, err = client.Reach(t.Context(), ReachRequest{Sources: []string{"a"}, Targets: []string{"b"}})
	require.ErrorIs(t, err, ErrEngine)
}
