package joern

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ClientOptions configures the Joern client used by an audit session.
type ClientOptions struct {
	JoernHome      string
	ServerURL      string
	Token          string
	CacheDir       string
	StartupTimeout time.Duration
	QueryTimeout   time.Duration
	BuildTimeout   time.Duration
	WorkDir        string // temp directory for query result files and logs
}

// Client is a stateful Joern CPGQL client. One Client owns at most one
// server process and one loaded CPG; queries are serialized because the Joern
// REPL session is stateful.
type Client struct {
	opts    ClientOptions
	builder *CPGBuilder

	mu        sync.Mutex
	proc      *serverProcess
	cpgPath   string
	repoRoot  string
	tmpDir    string
	seq       uint64
	closed    bool
	queryCnt  int64
	failCnt   int64
	startedAt time.Time
}

// NewClient creates a Joern client. The server is started lazily on the first
// query or CPG load.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = 120 * time.Second
	}
	if opts.StartupTimeout <= 0 {
		opts.StartupTimeout = 120 * time.Second
	}
	tmpBase := opts.WorkDir
	if opts.ServerURL != "" {
		// An external (often containerized, e.g. docker `-v /tmp:/tmp`) Joern
		// server must read/write query result files, so place them in the
		// system temp dir: host and container then share the same path.
		tmpBase = filepath.Join(os.TempDir(), "prajnaeye-wbs-joern")
	}
	if tmpBase == "" {
		tmpBase = filepath.Join(opts.CacheDir, "tmp")
	}
	if err := os.MkdirAll(tmpBase, 0o755); err != nil {
		return nil, fmt.Errorf("create joern tmp dir: %w", err)
	}
	tmpDir, err := os.MkdirTemp(tmpBase, "joern-*")
	if err != nil {
		return nil, err
	}
	if opts.ServerURL != "" {
		// Allow a differently-uid containerized server to write results here.
		_ = os.Chmod(tmpDir, 0o777)
	}
	logPath := filepath.Join(opts.WorkDir, "joern-server.log")
	if opts.WorkDir == "" {
		logPath = filepath.Join(opts.CacheDir, "logs", "joern-server.log")
	}
	c := &Client{
		opts:      opts,
		tmpDir:    tmpDir,
		startedAt: time.Now(),
		builder: &CPGBuilder{
			JoernHome:    opts.JoernHome,
			CacheDir:     opts.CacheDir,
			BuildTimeout: opts.BuildTimeout,
			LogPath:      filepath.Join(filepath.Dir(logPath), "joern-parse.log"),
		},
	}
	return c, nil
}

// Close stops the locally managed Joern server and removes temp files.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	if c.proc != nil {
		c.proc.stop()
		c.proc = nil
	}
	if c.tmpDir != "" {
		_ = os.RemoveAll(c.tmpDir)
	}
}

// Stats returns basic execution counters for reporting.
func (c *Client) Stats() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{
		"queries":  atomic.LoadInt64(&c.queryCnt),
		"failures": atomic.LoadInt64(&c.failCnt),
		"cpg":      c.cpgPath,
		"engine":   "joern",
		"uptime_s": time.Since(c.startedAt).Seconds(),
	}
}

// EnsureCPG builds (or reuses the cached) CPG for the repository and loads it
// into the Joern server session.
func (c *Client) EnsureCPG(ctx context.Context, repoRoot, fingerprint string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return fmt.Errorf("joern client is closed")
	}
	if c.cpgPath != "" && c.repoRoot == repoRoot {
		return nil
	}
	path, _, err := c.builder.Ensure(ctx, repoRoot, fingerprint)
	if err != nil {
		return err
	}
	if err := c.ensureServerLocked(ctx); err != nil {
		return err
	}
	if err := c.importCPGLocked(ctx, path); err != nil {
		return err
	}
	c.cpgPath = path
	c.repoRoot = repoRoot
	return nil
}

// ensureServerLocked starts the Joern server if it is not running.
func (c *Client) ensureServerLocked(ctx context.Context) error {
	if c.proc != nil {
		return nil
	}
	logPath := filepath.Join(c.tmpDir, "joern-server.log")
	proc, err := startServer(ctx, ServerOptions{
		JoernHome:      c.opts.JoernHome,
		URL:            c.opts.ServerURL,
		Token:          c.opts.Token,
		StartupTimeout: c.opts.StartupTimeout,
		LogPath:        logPath,
	})
	if err != nil {
		return err
	}
	c.proc = proc
	c.cpgPath = ""
	return nil
}

// importCPGLocked loads a CPG file into the REPL session (default `cpg` var).
func (c *Client) importCPGLocked(ctx context.Context, path string) error {
	q := "importCpg(" + ScalaStr(path) + ")"
	stdout, err := c.execLocked(ctx, q, c.opts.StartupTimeout)
	if err != nil {
		return fmt.Errorf("load CPG: %w", err)
	}
	clean := stripANSI(stdout)
	if strings.Contains(clean, "None") && strings.Contains(clean, "Option[Cpg]") {
		return fmt.Errorf("joern could not load CPG file %s", path)
	}
	if msg := scalaFailure(clean); msg != "" {
		return fmt.Errorf("load CPG: %s", msg)
	}
	return nil
}

// restartLocked restarts a dead local server and reloads the current CPG.
func (c *Client) restartLocked(ctx context.Context) error {
	saved := c.cpgPath
	if c.proc != nil && c.proc.isLocal() {
		c.proc.stop()
	}
	c.proc = nil
	if err := c.ensureServerLocked(ctx); err != nil {
		return err
	}
	if saved != "" {
		if err := c.importCPGLocked(ctx, saved); err != nil {
			return err
		}
		c.cpgPath = saved
	}
	return nil
}

// ErrCPGNotLoaded is returned when a query is attempted before EnsureCPG.
var ErrCPGNotLoaded = fmt.Errorf("joern CPG is not loaded yet: call EnsureCPG first")

// Query executes a CPGQL snippet and decodes its JSON result into out. The
// body is a Scala block whose last expression must evaluate to a JSON String
// (typically built with WB.arr / WB.obj / WB.str). All server interaction is
// serialized.
func (c *Client) Query(ctx context.Context, body string, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return fmt.Errorf("joern client is closed")
	}
	if c.proc == nil || c.cpgPath == "" {
		return ErrCPGNotLoaded
	}
	atomic.AddInt64(&c.queryCnt, 1)
	outPath := filepath.Join(c.tmpDir, fmt.Sprintf("q-%d.json", atomic.AddUint64(&c.seq, 1)))
	defer os.Remove(outPath)
	query := "WB.write(" + ScalaStr(outPath) + ", {\n" + body + "\n})"
	qctx, cancel := context.WithTimeout(ctx, c.opts.QueryTimeout)
	defer cancel()
	resp, err := c.proc.rawQuery(qctx, query)
	if err != nil && ctx.Err() == nil && c.proc.isLocal() {
		// The server may have crashed; restart and retry once.
		if rerr := c.restartLocked(ctx); rerr == nil {
			qctx2, cancel2 := context.WithTimeout(ctx, c.opts.QueryTimeout)
			resp, err = c.proc.rawQuery(qctx2, query)
			cancel2()
		}
	}
	if err != nil {
		atomic.AddInt64(&c.failCnt, 1)
		return fmt.Errorf("joern query failed: %w", err)
	}
	if data, rerr := os.ReadFile(outPath); rerr == nil {
		if jerr := json.Unmarshal(data, out); jerr != nil {
			atomic.AddInt64(&c.failCnt, 1)
			return fmt.Errorf("decode joern result: %w (raw: %s)", jerr, truncate(string(data), 300))
		}
		return nil
	}
	atomic.AddInt64(&c.failCnt, 1)
	clean := stripANSI(resp.Stdout + "\n" + resp.Stderr)
	if resp.Err != "" {
		return fmt.Errorf("joern: %s", resp.Err)
	}
	if msg := scalaFailure(clean); msg != "" {
		return fmt.Errorf("joern query error: %s", msg)
	}
	if !resp.ok() {
		return fmt.Errorf("joern query rejected: %s", truncate(clean, 600))
	}
	return fmt.Errorf("joern query returned no result: %s", truncate(clean, 600))
}

// execLocked runs a plain CPGQL statement (not JSON-returning) and returns stdout.
func (c *Client) execLocked(ctx context.Context, query string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = c.opts.QueryTimeout
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := c.proc.rawQuery(qctx, query)
	if err != nil {
		return "", err
	}
	if !resp.ok() {
		return "", fmt.Errorf("joern rejected query: %s", truncate(stripANSI(resp.Err+resp.Stdout), 500))
	}
	return resp.Stdout, nil
}

var errorFoundRe = regexp.MustCompile(`(?m)(\d+ errors? found|-- (Error|\[E\d+\] Error):)`)

// scalaFailure extracts a readable compile/runtime error from REPL output.
func scalaFailure(clean string) string {
	if !strings.Contains(clean, "error found") && !strings.Contains(clean, "Error:") && !strings.Contains(clean, "Exception") {
		return ""
	}
	idx := strings.LastIndex(clean, "-- Error")
	if idx < 0 {
		idx = strings.LastIndex(clean, "-- [E")
	}
	if idx >= 0 {
		return truncate(strings.TrimSpace(clean[idx:]), 900)
	}
	lines := strings.Split(clean, "\n")
	start := len(lines) - 12
	if start < 0 {
		start = 0
	}
	return truncate(strings.TrimSpace(strings.Join(lines[start:], "\n")), 900)
}

// RawQuery runs an arbitrary CPGQL statement. It is used for maintenance
// operations only (never for agent-controlled queries).
func (c *Client) RawQuery(ctx context.Context, query string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", fmt.Errorf("joern client is closed")
	}
	if c.proc == nil {
		if err := c.ensureServerLocked(ctx); err != nil {
			return "", err
		}
	}
	return c.execLocked(ctx, query, c.opts.QueryTimeout)
}
