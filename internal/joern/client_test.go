package joern

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// External servers (typically a Joern container launched with `-v /tmp:/tmp`)
// must be able to read/write query result files, so the client places them in
// the system temp dir with world-writable permissions.
func TestNewClientExternalServerUsesSharedTempDir(t *testing.T) {
	c, err := NewClient(ClientOptions{
		ServerURL: "http://127.0.0.1:1",
		CacheDir:  t.TempDir(),
		WorkDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	base := filepath.Join(os.TempDir(), "prajnaeye-wbs-joern")
	if !strings.HasPrefix(c.tmpDir, base+string(filepath.Separator)) {
		t.Errorf("external server tmp dir = %s, want under %s", c.tmpDir, base)
	}
	fi, err := os.Stat(c.tmpDir)
	if err != nil {
		t.Fatalf("stat tmp dir: %v", err)
	}
	if fi.Mode().Perm()&0o007 != 0o007 {
		t.Errorf("tmp dir permissions = %v, want world-writable for container access", fi.Mode().Perm())
	}
	dir := c.tmpDir
	c.Close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("tmp dir should be removed on Close, stat err=%v", err)
	}
}

// Locally launched servers keep query temp files in the audit work directory.
func TestNewClientLocalServerKeepsWorkDir(t *testing.T) {
	work := t.TempDir()
	c, err := NewClient(ClientOptions{WorkDir: work, CacheDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.HasPrefix(c.tmpDir, work) {
		t.Errorf("local server tmp dir = %s, want under %s", c.tmpDir, work)
	}
}
