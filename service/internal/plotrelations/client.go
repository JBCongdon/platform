// Package plotrelations is a client for Plot's relationship sidecar
// (the plot-relations binary built in service/plot-relations).
//
// The sidecar holds named scopes of nodes and typed edges in a versioned graph
// and answers reachability queries with shortest paths plus the revision and
// content digest they were read from. Plot supplies relationship evidence
// only; callers decide what a path means.
//
// The protocol is one JSON object per line over the child's stdin/stdout.
// Every reach request can carry the scopes it depends on, so the sidecar's
// state is a rebuildable projection: if the process dies or a call times out,
// the client kills it and the next request starts a fresh one.
package plotrelations

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// ProtocolVersion is the sidecar wire version this client speaks.
const ProtocolVersion = 1

const maxResponseBytes = 64 << 20

var (
	// ErrEngine reports a request the sidecar rejected.
	ErrEngine = errors.New("plotrelations: engine rejected request")
	// ErrUnavailable reports a sidecar that could not be started or reached.
	ErrUnavailable = errors.New("plotrelations: engine unavailable")
	// ErrClosed reports use after Close.
	ErrClosed = errors.New("plotrelations: client closed")
)

// Node is a graph node owned by a scope.
type Node struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
}

// Edge is a typed, directed edge.
type Edge struct {
	Source string `json:"source"`
	Type   string `json:"type"`
	Target string `json:"target"`
}

// Scope is a named, wholly replaced unit of graph content. Edges must join
// nodes of the same scope; a node belongs to one scope.
type Scope struct {
	ID    string `json:"id"`
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// ReachRequest asks which targets are reachable from sources through the
// allowed edge types. Sync scopes are applied first, atomically with the query.
// Overlay edges apply to this request only and are never committed.
type ReachRequest struct {
	Sync      []Scope  `json:"sync,omitempty"`
	Sources   []string `json:"sources"`
	Overlay   []Edge   `json:"overlay,omitempty"`
	EdgeTypes []string `json:"edgeTypes"`
	Targets   []string `json:"targets"`
	MaxDepth  int      `json:"maxDepth,omitempty"`
	// At reads a historical revision instead of the current one.
	At *uint64 `json:"at,omitempty"`
}

// Step is one hop of a path. The first step has no Via.
type Step struct {
	Via  string `json:"via,omitempty"`
	Node string `json:"node"`
}

// Result is the shortest path to one target, or nil Path when unreachable.
type Result struct {
	Target string `json:"target"`
	Path   []Step `json:"path"`
}

// ReachResponse carries the paths and the revision evidence they came from.
type ReachResponse struct {
	Revision uint64   `json:"revision"`
	Digest   string   `json:"digest"`
	Changed  bool     `json:"changed"`
	Results  []Result `json:"results"`
}

// SyncResponse reports the revision a sync left current, and whether the sync committed it.
type SyncResponse struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
	Changed  bool   `json:"changed"`
}

// Engine is the reachability surface used by decision code.
type Engine interface {
	Reach(ctx context.Context, request ReachRequest) (*ReachResponse, error)
}

// Syncer is implemented by engines whose graph a long-lived owner maintains. A complete sync names
// every scope the owner holds; scopes it omits are emptied in the same commit.
type Syncer interface {
	Sync(ctx context.Context, scopes []Scope, complete bool) (*SyncResponse, error)
}

// Pinner is implemented by engines that can run several queries with no other request between
// them. A decision syncs in its first query and reads that revision in the rest; pinned, the
// revision is still current when they run, so the engine never rebuilds a past revision.
type Pinner interface {
	Pinned(ctx context.Context, fn func(Engine) error) error
}

// Config selects and bounds the sidecar process.
type Config struct {
	// Command is the plot-relations executable.
	Command string
	Args    []string
	// Timeout bounds one request when the context has no earlier deadline.
	Timeout time.Duration
}

// Client runs one sidecar process and serializes requests to it.
type Client struct {
	config Config

	mu      sync.Mutex
	closed  bool
	seq     uint64
	process *process
}

type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan line
	exited chan struct{}
}

type line struct {
	data []byte
	err  error
}

// NewClient returns a client that starts the sidecar on first use.
func NewClient(config Config) (*Client, error) {
	if config.Command == "" {
		return nil, fmt.Errorf("%w: command is required", ErrUnavailable)
	}
	// Fail at startup, not on the first decision, when the sidecar is missing.
	if _, err := exec.LookPath(config.Command); err != nil {
		return nil, fmt.Errorf("%w: sidecar [%s] not found; build it with `make plot-relations`: %w",
			ErrUnavailable, config.Command, err)
	}
	if config.Timeout <= 0 {
		config.Timeout = 5 * time.Second //nolint:mnd // documented default
	}
	return &Client{config: config}, nil
}

// Reach sends one reach request.
func (c *Client) Reach(ctx context.Context, request ReachRequest) (*ReachResponse, error) {
	var response ReachResponse
	if err := c.call(ctx, "reach", request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// Sync replaces the named scopes in one commit, which happens only if their content changed.
func (c *Client) Sync(ctx context.Context, scopes []Scope, complete bool) (*SyncResponse, error) {
	if scopes == nil {
		scopes = []Scope{}
	}
	request := struct {
		Scopes   []Scope `json:"scopes"`
		Complete bool    `json:"complete,omitempty"`
	}{Scopes: scopes, Complete: complete}
	var response SyncResponse
	if err := c.call(ctx, "sync", request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// Pinned runs fn while holding the sidecar, so no other request commits between fn's queries. fn
// must query only through the engine it is given. The sidecar answers one request at a time, so
// holding it for one decision's queries costs no throughput.
func (c *Client) Pinned(_ context.Context, fn func(Engine) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return fn(pinnedClient{c})
}

// pinnedClient queries through a Client whose lock the caller holds.
type pinnedClient struct{ c *Client }

func (p pinnedClient) Reach(ctx context.Context, request ReachRequest) (*ReachResponse, error) {
	var response ReachResponse
	if err := p.c.callLocked(ctx, "reach", request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// Close stops the sidecar. It is safe to call more than once.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.stopLocked()
	return nil
}

func (c *Client) call(ctx context.Context, operation string, body any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.callLocked(ctx, operation, body, out)
}

func (c *Client) callLocked(ctx context.Context, operation string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("plotrelations: encode request: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return fmt.Errorf("plotrelations: encode request: %w", err)
	}

	if c.closed {
		return ErrClosed
	}
	if c.process == nil {
		if err := c.startLocked(ctx); err != nil {
			return err
		}
	}
	c.seq++
	id := c.seq
	fields["version"] = json.RawMessage(strconv.Itoa(ProtocolVersion))
	fields["operation"], _ = json.Marshal(operation)
	fields["id"] = json.RawMessage(strconv.FormatUint(id, 10))
	request, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("plotrelations: encode request: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()

	proc := c.process
	if _, err := proc.stdin.Write(append(request, '\n')); err != nil {
		c.stopLocked()
		return fmt.Errorf("%w: write: %w", ErrUnavailable, err)
	}

	var reply line
	select {
	case reply = <-proc.lines:
	case <-ctx.Done():
		// The answer may still arrive; drop the process so it cannot be
		// misattributed to the next request.
		c.stopLocked()
		return fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
	if reply.err != nil {
		c.stopLocked()
		return fmt.Errorf("%w: read: %w", ErrUnavailable, reply.err)
	}

	var envelope struct {
		Version uint64 `json:"version"`
		ID      uint64 `json:"id"`
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(reply.data, &envelope); err != nil {
		c.stopLocked()
		return fmt.Errorf("%w: decode response: %w", ErrUnavailable, err)
	}
	if envelope.ID != id || envelope.Version != ProtocolVersion {
		c.stopLocked()
		return fmt.Errorf("%w: response id %d version %d for request %d", ErrUnavailable, envelope.ID, envelope.Version, id)
	}
	if !envelope.OK {
		return fmt.Errorf("%w: %s", ErrEngine, envelope.Error)
	}
	if err := json.Unmarshal(reply.data, out); err != nil {
		return fmt.Errorf("plotrelations: decode response: %w", err)
	}
	return nil
}

func (c *Client) startLocked(ctx context.Context) error {
	// The sidecar outlives the request that starts it; Close and protocol failures stop it.
	//nolint:gosec // the operator configures the sidecar command
	cmd := exec.CommandContext(context.WithoutCancel(ctx), c.config.Command, c.config.Args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: start %s: %w", ErrUnavailable, c.config.Command, err)
	}
	proc := &process{
		cmd:    cmd,
		stdin:  stdin,
		lines:  make(chan line, 1),
		exited: make(chan struct{}),
	}
	go func() {
		defer close(proc.exited)
		reader := bufio.NewReaderSize(stdout, 64<<10) //nolint:mnd // buffer size
		for {
			data, err := readLine(reader)
			proc.lines <- line{data: data, err: err}
			if err != nil {
				return
			}
		}
	}()
	c.process = proc
	return nil
}

func (c *Client) stopLocked() {
	proc := c.process
	if proc == nil {
		return
	}
	c.process = nil
	_ = proc.stdin.Close()
	if proc.cmd.Process != nil {
		_ = proc.cmd.Process.Kill()
	}
	// Drain so the reader goroutine can exit, then reap the child.
	go func() {
		for {
			select {
			case <-proc.lines:
			case <-proc.exited:
				_ = proc.cmd.Wait()
				return
			}
		}
	}()
}

func readLine(reader *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxResponseBytes {
			return nil, errors.New("response exceeds size limit")
		}
		if !isPrefix {
			return buf, nil
		}
	}
}
