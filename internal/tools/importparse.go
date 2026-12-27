package tools

import (
	"path"
	"regexp"
	"strings"
)

type importEntry struct {
	Line     int    `json:"line"`
	Raw      string `json:"raw"`
	Path     string `json:"path"`
	Language string `json:"language,omitempty"`
	Internal bool   `json:"internal,omitempty"`
}

var (
	javaImportRe = regexp.MustCompile(`^import\s+(?:static\s+)?([\w.*]+)\s*;?\s*$`)
	csUsingRe    = regexp.MustCompile(`^using\s+(?:static\s+)?([\w.]+)\s*;\s*$`)
	jsImportRe   = regexp.MustCompile(`(?:from\s+|require\(\s*|import\s*)['"]([^'"]+)['"]`)
	pyFromRe     = regexp.MustCompile(`^from\s+([\w.]+)\s+import\b`)
	pyImportRe   = regexp.MustCompile(`^import\s+(.+)$`)
	cIncludeRe   = regexp.MustCompile(`^#include\s+[<"]([^>"]+)[>"]`)
	packageRe    = regexp.MustCompile(`(?m)^\s*package\s+([\w.]+)`)
	rustUseRe    = regexp.MustCompile(`^use\s+([\w:]+)`)
)

// languageFor maps a file path to a language label.
func languageFor(p string) string {
	switch strings.ToLower(path.Ext(strings.ReplaceAll(p, "\\", "/"))) {
	case ".go":
		return "go"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".cxx", ".hpp", ".hh":
		return "cpp"
	case ".cs":
		return "csharp"
	case ".rb":
		return "ruby"
	case ".php":
		return "php"
	case ".rs":
		return "rust"
	case ".swift":
		return "swift"
	case ".scala":
		return "scala"
	}
	return ""
}

// detectPackage extracts the package declaration (Go/Java style) if present.
func detectPackage(content string) string {
	if m := packageRe.FindStringSubmatch(content); len(m) == 2 {
		return m[1]
	}
	return ""
}

// goModulePath reads the module path from the repository's go.mod (if any).
func goModulePath(env *Env) string {
	if env == nil || env.Repo == nil {
		return ""
	}
	fc, err := env.Repo.ReadFile("go.mod", 1, 80)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(fc.Content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}

// extractImports extracts import statements from source text for the common
// languages. It is intentionally text-based: it works regardless of whether
// the Joern frontend models imports for a language.
func extractImports(content, lang, modulePath string) []importEntry {
	lines := strings.Split(content, "\n")
	out := make([]importEntry, 0, 16)
	add := func(lineNo int, raw, p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		internal := modulePath != "" && (p == modulePath || strings.HasPrefix(p, modulePath+"/"))
		out = append(out, importEntry{Line: lineNo, Raw: strings.TrimSpace(raw), Path: p, Language: lang, Internal: internal})
	}
	switch lang {
	case "go":
		inBlock := false
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if inBlock {
				if strings.HasPrefix(t, ")") {
					inBlock = false
					continue
				}
				if t == "" || strings.HasPrefix(t, "//") {
					continue
				}
				add(i+1, line, goImportLiteral(t))
				continue
			}
			if strings.HasPrefix(t, "import (") {
				inBlock = true
				continue
			}
			if strings.HasPrefix(t, "import ") && !strings.HasPrefix(t, "import (") {
				add(i+1, line, goImportLiteral(strings.TrimPrefix(t, "import ")))
			}
		}
	case "java", "kotlin", "scala":
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if m := javaImportRe.FindStringSubmatch(t); len(m) == 2 {
				add(i+1, line, m[1])
			}
		}
	case "javascript", "typescript":
		for i, line := range lines {
			for _, m := range jsImportRe.FindAllStringSubmatch(line, -1) {
				add(i+1, line, m[1])
			}
		}
	case "python":
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if m := pyFromRe.FindStringSubmatch(t); len(m) == 2 {
				add(i+1, line, m[1])
				continue
			}
			if m := pyImportRe.FindStringSubmatch(t); len(m) == 2 {
				for _, part := range strings.Split(m[1], ",") {
					part = strings.TrimSpace(part)
					if idx := strings.Index(part, " as "); idx > 0 {
						part = part[:idx]
					}
					add(i+1, line, part)
				}
			}
		}
	case "c", "cpp":
		for i, line := range lines {
			if m := cIncludeRe.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
				add(i+1, line, m[1])
			}
		}
	case "csharp":
		for i, line := range lines {
			if m := csUsingRe.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
				add(i+1, line, m[1])
			}
		}
	case "rust":
		for i, line := range lines {
			if m := rustUseRe.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
				add(i+1, line, m[1])
			}
		}
	}
	return out
}

// goImportLiteral extracts the quoted import path from a Go import spec line
// such as `"fmt"`, `alias "net/http"` or `_ "embed"`.
func goImportLiteral(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	// Strip trailing comments.
	if idx := strings.Index(spec, "//"); idx >= 0 {
		spec = strings.TrimSpace(spec[:idx])
	}
	for i := 0; i < len(spec); i++ {
		if spec[i] == '"' || spec[i] == '`' {
			quote := spec[i]
			rest := spec[i+1:]
			if j := strings.IndexByte(rest, quote); j >= 0 {
				return rest[:j]
			}
			return strings.Trim(rest, "\"`")
		}
	}
	return ""
}
