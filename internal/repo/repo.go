// Package repo provides a sandboxed view over an audited source repository.
// All file system access performed on behalf of the agent goes through this
// package: paths are constrained to the repository root, VCS and dependency
// directories are skipped, and every operation is read-only.
package repo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SkipDirs are directory names never traversed by exploration tools.
var SkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true,
	"vendor": true, ".idea": true, ".vscode": true, "dist": true,
	"build": true, "target": true, "out": true, ".venv": true,
	"venv": true, "__pycache__": true, ".tox": true, ".cache": true,
	".next": true, ".gradle": true, "bower_components": true,
}

const (
	// MaxReadBytes caps the size of a file that read_file will return.
	MaxReadBytes = 1 << 20 // 1 MiB
	// MaxSearchFileBytes caps the size of files scanned by search_code.
	MaxSearchFileBytes = 2 << 20 // 2 MiB
	// MaxListedFiles caps the total number of files tracked in an inventory.
	MaxListedFiles = 20000
)

// PrepareOptions controls repository preparation.
type PrepareOptions struct {
	WorkspaceDir string
	Branch       string
	Timeout      time.Duration
}

// Repo is a prepared, read-only repository view.
type Repo struct {
	Root        string // absolute path of the working tree
	Name        string
	Source      string // original user input (path or git URL)
	Fingerprint string // content-derived identifier used for CPG caching
	Cloned      bool
}

// Prepare turns user input into a Repo. Local directories are used in place;
// anything that looks like a git URL is cloned into the workspace.
func Prepare(ctx context.Context, source string, opts PrepareOptions) (*Repo, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, fmt.Errorf("repository path or URL is required")
	}
	if strings.HasPrefix(source, "-") {
		return nil, fmt.Errorf("invalid repository source: %q", source)
	}
	if fi, err := os.Stat(source); err == nil && fi.IsDir() {
		abs, err := filepath.Abs(source)
		if err != nil {
			return nil, err
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			abs = resolved
		}
		r := &Repo{Root: abs, Name: filepath.Base(abs), Source: source}
		r.Fingerprint = fingerprint(ctx, r.Root)
		return r, nil
	}
	if !isGitURL(source) {
		return nil, fmt.Errorf("repository source %q is neither an existing directory nor a supported git URL (https://, ssh://, git@, git://)", source)
	}
	return clone(ctx, source, opts)
}

func isGitURL(s string) bool {
	for _, p := range []string{"https://", "http://", "ssh://", "git://", "git@"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func clone(ctx context.Context, url string, opts PrepareOptions) (*Repo, error) {
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	if opts.WorkspaceDir == "" {
		return nil, fmt.Errorf("workspace directory is required for cloning")
	}
	name := deriveName(url)
	dest := filepath.Join(opts.WorkspaceDir, "repos", name)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dest, ".git")); err == nil {
		return &Repo{Root: dest, Name: name, Source: url, Cloned: true, Fingerprint: fingerprint(ctx, dest)}, nil
	}
	args := []string{"clone", "--depth", "1"}
	if opts.Branch != "" && !strings.HasPrefix(opts.Branch, "-") && !strings.ContainsAny(opts.Branch, " \t\n") {
		args = append(args, "--branch", opts.Branch)
	}
	args = append(args, "--", url, dest)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(dest)
		return nil, fmt.Errorf("git clone failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return &Repo{Root: dest, Name: name, Source: url, Cloned: true, Fingerprint: fingerprint(ctx, dest)}, nil
}

func deriveName(url string) string {
	s := strings.TrimSuffix(strings.TrimSpace(url), "/")
	s = strings.TrimSuffix(s, ".git")
	if i := strings.LastIndexAny(s, "/:"); i >= 0 {
		s = s[i+1:]
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "repo"
	}
	return fmt.Sprintf("%s-%s", b.String(), shortHash(url))
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:4])
}

// fingerprint identifies the repository state for CPG cache lookups.
func fingerprint(ctx context.Context, root string) string {
	if out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output(); err == nil {
		commit := strings.TrimSpace(string(out))
		if commit != "" {
			dirty := ""
			if st, err := exec.CommandContext(ctx, "git", "-C", root, "status", "--porcelain").Output(); err == nil && len(bytes.TrimSpace(st)) > 0 {
				dirty = "-dirty"
			}
			h := sha256.Sum256([]byte("git:" + commit + dirty))
			return hex.EncodeToString(h[:8])
		}
	}
	h := sha256.New()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && SkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		info, _ := d.Info()
		var size int64
		var mod int64
		if info != nil {
			size = info.Size()
			mod = info.ModTime().UnixNano()
		}
		fmt.Fprintf(h, "%s|%d|%d\n", filepath.ToSlash(rel), size, mod)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// ResolvePath validates a repo-relative path and returns its absolute form.
func (r *Repo) ResolvePath(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." || rel == "/" {
		return r.Root, nil
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("path %q must be relative to the repository root", rel)
	}
	clean := path.Clean(strings.ReplaceAll(rel, "\\", "/"))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path %q escapes the repository root", rel)
	}
	for _, seg := range strings.Split(clean, "/") {
		if SkipDirs[seg] {
			return "", fmt.Errorf("path %q points into a skipped directory (%s)", rel, seg)
		}
	}
	abs := filepath.Join(r.Root, filepath.FromSlash(clean))
	realRoot, err := filepath.EvalSymlinks(r.Root)
	if err != nil {
		realRoot = r.Root
	}
	realAbs, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		realAbs = abs
	}
	relCheck, err := filepath.Rel(realRoot, realAbs)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes the repository root", rel)
	}
	return abs, nil
}

// Rel converts an absolute path to a repo-relative slash path.
func (r *Repo) Rel(abs string) string {
	rel, err := filepath.Rel(r.Root, abs)
	if err != nil {
		return filepath.ToSlash(abs)
	}
	return filepath.ToSlash(rel)
}

// FileContent is the result of ReadFile.
type FileContent struct {
	File       string `json:"file"`
	Content    string `json:"content"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	TotalLines int    `json:"total_lines"`
	Truncated  bool   `json:"truncated"`
	Note       string `json:"note,omitempty"`
}

// ReadFile reads a repo-relative text file with optional 1-based line bounds.
// Lines are returned with a "N: " prefix when Number is true. When start and
// end are both zero the whole file (up to MaxReadBytes) is returned.
func (r *Repo) ReadFile(rel string, start, end int) (*FileContent, error) {
	abs, err := r.ResolvePath(rel)
	if err != nil {
		return nil, err
	}
	if abs == r.Root {
		return nil, fmt.Errorf("path %q is a directory", rel)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", rel, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("path %q is a directory", rel)
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxReadBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(data) > MaxReadBytes {
		data = data[:MaxReadBytes]
		truncated = true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("file %s looks binary; read_file only returns text", rel)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	total := len(lines)
	if start < 1 {
		start = 1
	}
	if end <= 0 || end > total {
		end = total
	}
	fc := &FileContent{File: r.Rel(abs), StartLine: start, EndLine: end, TotalLines: total, Truncated: truncated}
	if start > total {
		fc.StartLine, fc.EndLine = total, total
		fc.Note = fmt.Sprintf("start_line %d exceeds total lines %d", start, total)
		fc.Content = ""
		return fc, nil
	}
	var b strings.Builder
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%d: %s\n", i, lines[i-1])
	}
	fc.Content = b.String()
	if end < total {
		fc.Note = fmt.Sprintf("showing lines %d-%d of %d; request another range to see more", start, end, total)
	}
	return fc, nil
}

// ReadText returns the raw text content of a repository file without line
// number prefixes (bounded by MaxReadBytes). It is used for lightweight
// textual parsing such as import extraction.
func (r *Repo) ReadText(rel string) (string, error) {
	abs, err := r.ResolvePath(rel)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", rel, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("path %q is a directory", rel)
	}
	f, err := os.Open(abs)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxReadBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > MaxReadBytes {
		data = data[:MaxReadBytes]
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("file %s looks binary", rel)
	}
	return string(data), nil
}

// LineAt returns the source line (1-based, trimmed) and the total line count.
func (r *Repo) LineAt(rel string, line int) (string, int, error) {
	abs, err := r.ResolvePath(rel)
	if err != nil {
		return "", 0, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", 0, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if line < 1 || line > len(lines) {
		return "", len(lines), fmt.Errorf("line %d out of range (file has %d lines)", line, len(lines))
	}
	return strings.TrimSpace(lines[line-1]), len(lines), nil
}

// ListOptions controls ListFiles.
type ListOptions struct {
	Path  string // optional sub-directory
	Glob  string // optional doublestar pattern matched against the repo-relative path
	Limit int
}

// FileInfo describes a file entry returned by ListFiles.
type FileInfo struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Dir  string `json:"dir"`
}

// ListFiles walks the repository (or a sub-directory) returning matching files.
func (r *Repo) ListFiles(opts ListOptions) ([]FileInfo, bool, error) {
	base, err := r.ResolvePath(opts.Path)
	if err != nil {
		return nil, false, err
	}
	if fi, err := os.Stat(base); err != nil {
		return nil, false, fmt.Errorf("stat %s: %w", opts.Path, err)
	} else if !fi.IsDir() {
		return nil, false, fmt.Errorf("path %q is not a directory", opts.Path)
	}
	limit := opts.Limit
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	pattern := strings.TrimSpace(opts.Glob)
	out := make([]FileInfo, 0, 64)
	truncated := false
	err = filepath.WalkDir(base, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != base && SkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel := r.Rel(p)
		if pattern != "" && !MatchGlob(pattern, rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if len(out) >= limit {
			truncated = true
			return filepath.SkipAll
		}
		out = append(out, FileInfo{Path: rel, Size: info.Size(), Dir: filepath.ToSlash(filepath.Dir(rel))})
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, truncated, nil
}

// SearchOptions controls Search.
type SearchOptions struct {
	Query         string
	IsRegex       bool
	CaseSensitive bool
	Path          string
	FileGlob      string
	MaxResults    int
}

// Match is a single search hit.
type Match struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// Search scans text files for a literal or regular expression.
func (r *Repo) Search(opts SearchOptions) ([]Match, bool, error) {
	if strings.TrimSpace(opts.Query) == "" {
		return nil, false, fmt.Errorf("query is required")
	}
	limit := opts.MaxResults
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	pattern := opts.Query
	if !opts.IsRegex {
		pattern = regexp.QuoteMeta(opts.Query)
	}
	if !opts.CaseSensitive {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false, fmt.Errorf("invalid search pattern: %w", err)
	}
	base, err := r.ResolvePath(opts.Path)
	if err != nil {
		return nil, false, err
	}
	if fi, err := os.Stat(base); err != nil {
		return nil, false, fmt.Errorf("stat %s: %w", opts.Path, err)
	} else if !fi.IsDir() {
		return nil, false, fmt.Errorf("path %q is not a directory", opts.Path)
	}
	glob := strings.TrimSpace(opts.FileGlob)
	matches := make([]Match, 0, 32)
	truncated := false
	err = filepath.WalkDir(base, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != base && SkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel := r.Rel(p)
		if glob != "" && !MatchGlob(glob, rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > MaxSearchFileBytes {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		head := make([]byte, 4096)
		n, _ := f.Read(head)
		if bytes.IndexByte(head[:n], 0) >= 0 {
			return nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if re.MatchString(line) {
				if len(matches) >= limit {
					truncated = true
					return filepath.SkipAll
				}
				text := line
				if len(text) > 400 {
					text = text[:400] + "..."
				}
				matches = append(matches, Match{File: rel, Line: lineNo, Text: text})
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return matches, truncated, nil
}

// MatchGlob matches a repo-relative path against a glob supporting "**".
// A pattern without "/" is matched against the base name and the full path.
func MatchGlob(pattern, rel string) bool {
	pattern = filepath.ToSlash(strings.TrimSpace(pattern))
	rel = filepath.ToSlash(rel)
	if pattern == "" {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(rel)); ok {
			return true
		}
	}
	if ok, _ := path.Match(pattern, rel); ok {
		return true
	}
	if strings.Contains(pattern, "**") {
		return matchDoublestar(pattern, rel)
	}
	return false
}

func matchDoublestar(pattern, s string) bool {
	return matchSegs(strings.Split(pattern, "/"), strings.Split(s, "/"))
}

func matchSegs(p, s []string) bool {
	if len(p) == 0 {
		return len(s) == 0
	}
	if p[0] == "**" {
		if matchSegs(p[1:], s) {
			return true
		}
		if len(s) > 0 {
			return matchSegs(p, s[1:])
		}
		return false
	}
	if len(s) == 0 {
		return false
	}
	if ok, _ := path.Match(p[0], s[0]); !ok {
		return false
	}
	return matchSegs(p[1:], s[1:])
}

// FileCount returns the number of regular files tracked by the inventory.
func (r *Repo) FileCount() int {
	n := 0
	_ = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != r.Root && SkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		n++
		if n >= MaxListedFiles {
			return filepath.SkipAll
		}
		return nil
	})
	return n
}

// Inventory returns a compact overview of the repository for prompts.
func (r *Repo) Inventory(maxEntries int) string {
	if maxEntries <= 0 || maxEntries > 1000 {
		maxEntries = 300
	}
	files, truncated, err := r.ListFiles(ListOptions{Limit: maxEntries})
	if err != nil {
		return fmt.Sprintf("(inventory failed: %v)", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Repository root: %s\n", r.Root)
	fmt.Fprintf(&b, "Files (first %d):\n", len(files))
	for _, f := range files {
		fmt.Fprintf(&b, "- %s (%d bytes)\n", f.Path, f.Size)
	}
	if truncated {
		b.WriteString("... more files exist; use list_files to explore further\n")
	}
	return b.String()
}
