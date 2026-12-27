package repo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newTestRepo(t *testing.T) *Repo {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n\nfunc main() {\n\tprintln(\"hi\")\n}\n")
	writeFile(t, root, "internal/app/handler.go", "package app\n\nfunc Handle(req string) {\n\tquery := \"select \" + req\n\t_ = query\n}\n")
	writeFile(t, root, "internal/app/handler_test.go", "package app\n\nfunc TestHandle() {}\n")
	writeFile(t, root, "node_modules/pkg/index.js", "console.log('x')\n")
	writeFile(t, root, ".git/config", "[core]\n")
	r, err := Prepare(context.Background(), root, PrepareOptions{})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return r
}

func TestResolvePathGuards(t *testing.T) {
	r := newTestRepo(t)
	bad := []string{"../etc/passwd", "internal/../../x", "/etc/passwd", ".git/config", "node_modules/pkg/index.js"}
	for _, p := range bad {
		if _, err := r.ResolvePath(p); err == nil {
			t.Errorf("ResolvePath(%q) should fail", p)
		}
	}
	if _, err := r.ResolvePath("internal/app/handler.go"); err != nil {
		t.Errorf("valid path rejected: %v", err)
	}
	if _, err := r.ResolvePath(""); err != nil {
		t.Errorf("root path rejected: %v", err)
	}
}

func TestReadFileRanges(t *testing.T) {
	r := newTestRepo(t)
	fc, err := r.ReadFile("internal/app/handler.go", 0, 0)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if fc.TotalLines != 6 {
		t.Fatalf("total lines = %d, want 6", fc.TotalLines)
	}
	if !strings.Contains(fc.Content, "3: func Handle(req string)") {
		t.Errorf("unexpected content: %q", fc.Content)
	}
	part, err := r.ReadFile("internal/app/handler.go", 3, 4)
	if err != nil {
		t.Fatalf("ReadFile range: %v", err)
	}
	if part.StartLine != 3 || part.EndLine != 4 || strings.Contains(part.Content, "1: package") {
		t.Errorf("unexpected range result: %+v", part)
	}
	if _, err := r.ReadFile("../secret", 0, 0); err == nil {
		t.Errorf("expected traversal rejection")
	}
	line, total, err := r.LineAt("internal/app/handler.go", 3)
	if err != nil || total != 6 || !strings.Contains(line, "func Handle") {
		t.Errorf("LineAt = %q, %d, %v", line, total, err)
	}
	if _, _, err := r.LineAt("internal/app/handler.go", 99); err == nil {
		t.Errorf("expected out-of-range error")
	}
}

func TestListFilesGlobAndSkips(t *testing.T) {
	r := newTestRepo(t)
	files, truncated, err := r.ListFiles(ListOptions{Limit: 50})
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if truncated {
		t.Errorf("unexpected truncation")
	}
	got := map[string]bool{}
	for _, f := range files {
		got[f.Path] = true
	}
	if got["node_modules/pkg/index.js"] || got[".git/config"] {
		t.Errorf("skipped dirs leaked into listing: %v", got)
	}
	if !got["main.go"] || !got["internal/app/handler.go"] {
		t.Errorf("missing expected files: %v", got)
	}
	goFiles, _, err := r.ListFiles(ListOptions{Glob: "**/*.go", Limit: 50})
	if err != nil || len(goFiles) != 3 {
		t.Errorf("glob **/*.go returned %d files (err=%v)", len(goFiles), err)
	}
	sub, _, err := r.ListFiles(ListOptions{Path: "internal/app", Glob: "*_test.go"})
	if err != nil || len(sub) != 1 || sub[0].Path != "internal/app/handler_test.go" {
		t.Errorf("subdir glob returned %+v (err=%v)", sub, err)
	}
	if _, _, err := r.ListFiles(ListOptions{Path: "internal/app/handler.go"}); err == nil {
		t.Errorf("expected error listing a file as dir")
	}
}

func TestSearch(t *testing.T) {
	r := newTestRepo(t)
	m, _, err := r.Search(SearchOptions{Query: "query :="})
	if err != nil || len(m) != 1 || m[0].Line != 4 {
		t.Fatalf("literal search: %+v err=%v", m, err)
	}
	m, _, err = r.Search(SearchOptions{Query: `func\s+Handle\(`, IsRegex: true, CaseSensitive: true})
	if err != nil || len(m) != 1 || m[0].File != "internal/app/handler.go" {
		t.Errorf("regex search: %+v err=%v", m, err)
	}
	m, _, err = r.Search(SearchOptions{Query: "HANDLE", CaseSensitive: false, FileGlob: "*.go"})
	if err != nil || len(m) < 1 {
		t.Errorf("case-insensitive search: %+v err=%v", m, err)
	}
	m, _, _ = r.Search(SearchOptions{Query: "HANDLE", CaseSensitive: true})
	if len(m) != 0 {
		t.Errorf("case-sensitive search should not match: %+v", m)
	}
	if _, _, err := r.Search(SearchOptions{Query: "(", IsRegex: true}); err == nil {
		t.Errorf("invalid regex should error")
	}
	if _, _, err := r.Search(SearchOptions{Query: "x", Path: "internal/app/handler.go"}); err == nil {
		t.Errorf("search path must be a directory")
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, rel string
		want         bool
	}{
		{"*.go", "main.go", true},
		{"*.go", "internal/app/handler.go", true},
		{"internal/**/*.go", "internal/app/handler.go", true},
		{"internal/**/*.go", "internal/deep/a/b/c.go", true},
		{"internal/**/*.go", "main.go", false},
		{"**/*.java", "x/y/Z.java", true},
		{"*_test.go", "internal/app/handler_test.go", true},
		{"handler.go", "internal/app/handler.go", true},
	}
	for _, c := range cases {
		if got := MatchGlob(c.pattern, c.rel); got != c.want {
			t.Errorf("MatchGlob(%q,%q)=%v want %v", c.pattern, c.rel, got, c.want)
		}
	}
}

func TestFingerprintAndInventory(t *testing.T) {
	r1 := newTestRepo(t)
	r2 := newTestRepo(t)
	if r1.Fingerprint == "" || len(r1.Fingerprint) < 8 {
		t.Errorf("bad fingerprint %q", r1.Fingerprint)
	}
	if r1.Fingerprint == r2.Fingerprint {
		t.Errorf("different repos should have different fingerprints")
	}
	inv := r1.Inventory(10)
	if !strings.Contains(inv, "main.go") {
		t.Errorf("inventory missing main.go: %s", inv)
	}
	if r1.FileCount() != 3 {
		t.Errorf("FileCount = %d, want 3", r1.FileCount())
	}
}
