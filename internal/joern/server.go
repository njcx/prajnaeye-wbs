package joern

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ServerOptions configures a Joern CPGQL server endpoint.
type ServerOptions struct {
	// JoernHome is the Joern CLI distribution directory (bin/repl-bridge).
	JoernHome string
	// URL, when non-empty, attaches to an already running Joern server
	// instead of launching a local process.
	URL string
	// Token is the bearer token for authentication. A random token is
	// generated for locally launched servers when empty.
	Token          string
	StartupTimeout time.Duration
	LogPath        string
}

// apiResponse is the JSON body returned by Joern's /query-sync endpoint.
type apiResponse struct {
	Success json.RawMessage `json:"success"`
	Stdout  string          `json:"stdout"`
	Stderr  string          `json:"stderr"`
	UUID    string          `json:"uuid"`
	Err     string          `json:"err"`
}

func (r apiResponse) ok() bool {
	s := strings.TrimSpace(strings.ToLower(string(r.Success)))
	return s == "true" || s == `"true"`
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// stripANSI removes terminal colour sequences emitted by the Scala REPL.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

// serverProcess owns a locally launched Joern CPGQL server.
type serverProcess struct {
	opts     ServerOptions
	url      string
	token    string
	cmd      *exec.Cmd
	logFile  *os.File
	mu       sync.Mutex
	exited   chan error
	stopping bool
}

// startServer launches the Joern server (if needed), waits until it answers
// queries and installs the JSON helper object in the REPL session.
func startServer(ctx context.Context, opts ServerOptions) (*serverProcess, error) {
	sp := &serverProcess{opts: opts, exited: make(chan error, 1)}
	if opts.URL != "" {
		sp.url = strings.TrimRight(opts.URL, "/")
		sp.token = opts.Token
		if err := sp.waitReady(ctx, 10*time.Second); err != nil {
			return nil, fmt.Errorf("joern server at %s is not reachable: %w", sp.url, err)
		}
		if _, err := sp.rawQuery(ctx, helperObject); err != nil {
			return nil, fmt.Errorf("install joern helper: %w", err)
		}
		return sp, nil
	}
	if opts.JoernHome == "" {
		return nil, fmt.Errorf("joern is not configured: set PRAJNAEYE_WBS_JOERN_HOME or PRAJNAEYE_WBS_JOERN_URL")
	}
	bridge := filepath.Join(opts.JoernHome, "bin", "repl-bridge")
	if _, err := os.Stat(bridge); err != nil {
		return nil, fmt.Errorf("joern repl-bridge not found at %s: %w", bridge, err)
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	sp.url = fmt.Sprintf("http://127.0.0.1:%d", port)
	sp.token = opts.Token
	if sp.token == "" {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		sp.token = hex.EncodeToString(b[:])
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = filepath.Join(os.TempDir(), fmt.Sprintf("prajnaeye-wbs-joern-%d.log", port))
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return nil, err
	}
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open joern log: %w", err)
	}
	sp.logFile = lf
	cmd := exec.Command(bridge, "--server", "--server-host", "127.0.0.1", "--server-port", fmt.Sprintf("%d", port))
	cmd.Dir = opts.JoernHome
	cmd.Env = append(os.Environ(), "JOERN_SERVER_AUTH_TOKEN="+sp.token)
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("start joern server: %w", err)
	}
	sp.cmd = cmd
	go func() { sp.exited <- cmd.Wait() }()

	timeout := opts.StartupTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if err := sp.waitReady(ctx, timeout); err != nil {
		sp.stop()
		return nil, fmt.Errorf("joern server did not become ready: %w (log: %s)", err, logPath)
	}
	// Install the JSON helper object once per session.
	installCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, err := sp.rawQuery(installCtx, helperObject)
	if err != nil {
		sp.stop()
		return nil, fmt.Errorf("install joern helper: %w (log: %s)", err, logPath)
	}
	if resp == nil || !resp.ok() {
		sp.stop()
		return nil, fmt.Errorf("install joern helper failed (log: %s)", logPath)
	}
	return sp, nil
}

// waitReady polls the server until it responds to a trivial query.
func (s *serverProcess) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := s.rawQuery(pctx, "val __wbPing = 1")
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		select {
		case werr := <-s.exited:
			// Put the result back so a later stop() can observe it.
			select {
			case s.exited <- werr:
			default:
			}
			return fmt.Errorf("joern process exited: %v", werr)
		case <-time.After(time.Second):
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timeout after %s", timeout)
	}
	return lastErr
}

// rawQuery posts a CPGQL snippet to /query-sync.
func (s *serverProcess) rawQuery(ctx context.Context, query string) (*apiResponse, error) {
	body, err := json.Marshal(map[string]string{"query": query})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+"/query-sync", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusUnsupportedMediaType:
		return nil, fmt.Errorf("joern server rejected request (HTTP %d): %s", resp.StatusCode, truncate(string(data), 300))
	default:
		return nil, fmt.Errorf("joern server returned HTTP %d: %s", resp.StatusCode, truncate(string(data), 300))
	}
	var out apiResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode joern response: %w: %s", err, truncate(string(data), 300))
	}
	return &out, nil
}

// stop terminates a locally launched server. External servers are untouched.
func (s *serverProcess) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return
	}
	s.stopping = true
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		select {
		case <-s.exited:
		case <-time.After(5 * time.Second):
		}
	}
	if s.logFile != nil {
		_ = s.logFile.Close()
	}
}

// isLocal reports whether this process manages the server.
func (s *serverProcess) isLocal() bool { return s.cmd != nil }

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
