package joern

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CPGBuilder builds and caches Code Property Graphs using joern-parse.
type CPGBuilder struct {
	JoernHome    string
	CacheDir     string
	BuildTimeout time.Duration
	LogPath      string

	mu sync.Mutex
}

// CPGPath returns the deterministic cache location for a repository
// fingerprint (combined with the language-agnostic frontend output).
func (b *CPGBuilder) CPGPath(fingerprint string) string {
	return filepath.Join(b.CacheDir, "cpg", fingerprint+".cpg.bin")
}

// Ensure returns the path to a CPG for the given repository, building it with
// joern-parse if it is not already cached. Building is serialized per builder.
func (b *CPGBuilder) Ensure(ctx context.Context, repoRoot, fingerprint string) (path string, fromCache bool, err error) {
	if b.JoernHome == "" {
		return "", false, fmt.Errorf("joern home is not configured")
	}
	if fingerprint == "" {
		return "", false, fmt.Errorf("repository fingerprint is required")
	}
	parseBin := filepath.Join(b.JoernHome, "bin", "joern-parse")
	if _, statErr := os.Stat(parseBin); statErr != nil {
		return "", false, fmt.Errorf("joern-parse not found at %s: %w", parseBin, statErr)
	}
	dest := b.CPGPath(fingerprint)
	if fi, statErr := os.Stat(dest); statErr == nil && fi.Size() > 0 {
		return dest, true, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if fi, statErr := os.Stat(dest); statErr == nil && fi.Size() > 0 {
		return dest, true, nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", false, err
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	tmp := dest + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	timeout := b.BuildTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	buildCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(buildCtx, parseBin, repoRoot, "-o", tmp)
	cmd.Dir = b.JoernHome
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	start := time.Now()
	runErr := cmd.Run()
	if b.LogPath != "" {
		_ = os.MkdirAll(filepath.Dir(b.LogPath), 0o755)
		if f, ferr := os.OpenFile(b.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); ferr == nil {
			fmt.Fprintf(f, "\n=== joern-parse %s -> %s (%.1fs) ===\n%s\n", repoRoot, dest, time.Since(start).Seconds(), out.String())
			_ = f.Close()
		}
	}
	if runErr != nil {
		_ = os.Remove(tmp)
		return "", false, fmt.Errorf("joern-parse failed: %v: %s", runErr, truncate(strings.TrimSpace(out.String()), 1500))
	}
	if fi, statErr := os.Stat(tmp); statErr != nil || fi.Size() == 0 {
		_ = os.Remove(tmp)
		return "", false, fmt.Errorf("joern-parse produced no CPG file: %s", truncate(strings.TrimSpace(out.String()), 800))
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return "", false, fmt.Errorf("store CPG: %w", err)
	}
	return dest, false, nil
}
