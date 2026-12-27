package tools

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strings"

	"prajnaeye-wbs/internal/joern"
	"prajnaeye-wbs/internal/repo"
)

// RegisterContextTools registers the context analysis group.
func RegisterContextTools(reg *Registry) error {
	specs := []*Spec{
		{
			Name:  "get_class_context",
			Group: GroupContext,
			Description: "Inspect a class/struct/interface: its declaration, fields/members, methods (from the CPG when modeled; textual declaration search always included) and related methods. " +
				"Use it to understand object state and method sets. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"name"}, map[string]*toolSchemaT{
				"name": Str("Type/class/struct name, e.g. UserService"),
				"file": Str("Optional repository-relative file to disambiguate"),
			}),
			Handler: handleClassContext,
		},
		{
			Name:  "get_module_context",
			Group: GroupContext,
			Description: "Inspect a module/package (a source directory): files directly in it, detected package name, languages, functions defined there and aggregated imports. " +
				"Use it to understand which module a file belongs to and what else lives next to it. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj(nil, map[string]*toolSchemaT{
				"path":  Str("Optional repository-relative directory or a file inside it (default: repository root)"),
				"limit": Int("Maximum files/functions returned (default 100, max 300)"),
			}),
			Handler: handleModuleContext,
		},
		{
			Name:  "get_imports",
			Group: GroupContext,
			Description: "List the imports of a source file (Go, Java/Kotlin, JS/TS, Python, C/C++) with line numbers, marking imports that resolve inside the repository. " +
				"Use it to see which libraries/frameworks the code relies on. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"file"}, map[string]*toolSchemaT{
				"file": Str("Repository-relative source file path"),
			}),
			Handler: handleGetImports,
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}

type classContextResult struct {
	Name           string              `json:"name"`
	Found          bool                `json:"found"`
	CPG            *joern.TypeContext  `json:"cpg_context,omitempty"`
	Declarations   []repo.Match        `json:"declaration_matches,omitempty"`
	RelatedMethods []joern.FunctionRef `json:"related_methods,omitempty"`
	Note           string              `json:"note,omitempty"`
}

func handleClassContext(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Name string `json:"name"`
		File string `json:"file"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, badArg("name is required")
	}
	res := classContextResult{Name: req.Name}
	searchPath := dirOf(req.File)
	pattern := `(class|struct|interface|enum|type|record|object)\s+` + regexp.QuoteMeta(req.Name) + `\b`
	if matches, _, err := env.Repo.Search(repo.SearchOptions{Query: pattern, IsRegex: true, CaseSensitive: true, Path: searchPath, MaxResults: 15}); err == nil {
		res.Declarations = matches
	}
	// Receiver-method search covers Go-style methods when the CPG lacks types.
	receiverPattern := `func\s*\([^)]*\b` + regexp.QuoteMeta(req.Name) + `\b`
	if matches, _, err := env.Repo.Search(repo.SearchOptions{Query: receiverPattern, IsRegex: true, CaseSensitive: true, Path: searchPath, MaxResults: 20}); err == nil && len(matches) > 0 {
		res.Declarations = append(res.Declarations, matches...)
	}
	ev, err := env.evidence()
	if err != nil {
		res.Found = len(res.Declarations) > 0
		res.Note = "Joern evidence unavailable; only textual declaration matches are returned"
		return res, nil
	}
	if tc, terr := ev.TypeContext(ctx, req.Name, req.File); terr != nil {
		res.Note = "CPG type lookup failed: " + terr.Error()
	} else {
		res.CPG = tc
		if tc.Found {
			res.Found = true
		}
	}
	if methods, merr := ev.FunctionsContaining(ctx, "."+req.Name+".", 40); merr == nil && len(methods) > 0 {
		res.RelatedMethods = methods
		res.Found = true
	}
	if len(res.Declarations) > 0 {
		res.Found = true
	}
	if !res.Found {
		res.Note = "type not found by declaration search or CPG; verify the name with search_code or find_symbol"
	}
	return res, nil
}

// dirOf returns the slash-separated directory of a repo-relative path ("" for
// top-level files).
func dirOf(file string) string {
	f := strings.TrimSpace(strings.ReplaceAll(file, "\\", "/"))
	if f == "" {
		return ""
	}
	d := path.Dir(f)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

type moduleContextResult struct {
	Path        string              `json:"path"`
	Directory   string              `json:"directory"`
	Package     string              `json:"package,omitempty"`
	Languages   []string            `json:"languages,omitempty"`
	Files       []repo.FileInfo     `json:"files"`
	Functions   []joern.FunctionRef `json:"functions,omitempty"`
	Imports     []string            `json:"imports,omitempty"`
	ImportCount int                 `json:"import_count"`
	Note        string              `json:"note,omitempty"`
}

func handleModuleContext(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Path  string `json:"path"`
		Limit int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 100, 300)
	dir := strings.TrimSpace(strings.ReplaceAll(req.Path, "\\", "/"))
	if dir == "" {
		dir = "."
	} else {
		clean := path.Clean(dir)
		abs, err := env.Repo.ResolvePath(clean)
		if err != nil {
			return nil, badArg("%v", err)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			return nil, notFound("cannot stat %s: %v", req.Path, err)
		}
		if !fi.IsDir() {
			dir = dirOf(clean)
			if dir == "" {
				dir = "."
			}
		} else {
			dir = clean
		}
	}
	listPath := ""
	if dir != "." {
		listPath = dir
	}
	files, truncated, err := env.Repo.ListFiles(repo.ListOptions{Path: listPath, Limit: limit})
	if err != nil {
		return nil, badArg("%v", err)
	}
	dirKey := ""
	if dir != "." {
		dirKey = dir
	}
	direct := make([]repo.FileInfo, 0, len(files))
	langSet := map[string]bool{}
	for _, f := range files {
		if dirOf(f.Path) != dirKey {
			continue
		}
		direct = append(direct, f)
		if l := languageFor(f.Path); l != "" {
			langSet[l] = true
		}
	}
	res := moduleContextResult{Path: req.Path, Directory: dir, Files: direct}
	for l := range langSet {
		res.Languages = append(res.Languages, l)
	}
	modulePath := goModulePath(env)
	for i, f := range direct {
		if i >= 25 {
			break
		}
		text, rerr := env.Repo.ReadText(f.Path)
		if rerr != nil {
			continue
		}
		if res.Package == "" {
			if pkg := detectPackage(text); pkg != "" {
				res.Package = pkg
			}
		}
		for _, imp := range extractImports(text, languageFor(f.Path), modulePath) {
			res.Imports = appendUnique(res.Imports, imp.Path)
		}
	}
	res.ImportCount = len(res.Imports)
	if truncated {
		res.Note = "file listing truncated; narrow the path or raise limit"
	}
	if ev, jerr := env.evidence(); jerr == nil {
		if fns, ferr := ev.FunctionsInDir(ctx, dir, limit); ferr == nil {
			res.Functions = fns
		} else {
			res.Note = appendNote(res.Note, "function listing failed: "+ferr.Error())
		}
	} else {
		res.Note = appendNote(res.Note, "Joern evidence unavailable: functions are not listed")
	}
	return res, nil
}

func handleGetImports(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		File string `json:"file"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.File) == "" {
		return nil, badArg("file is required")
	}
	fc, err := env.Repo.ReadFile(req.File, 1, 0)
	if err != nil {
		return nil, notFound("cannot read file: %v", err)
	}
	text, err := env.Repo.ReadText(req.File)
	if err != nil {
		return nil, notFound("cannot read file: %v", err)
	}
	lang := languageFor(req.File)
	imports := extractImports(text, lang, goModulePath(env))
	out := map[string]any{
		"file":     fc.File,
		"language": lang,
		"imports":  imports,
		"count":    len(imports),
	}
	if len(imports) == 0 {
		out["note"] = "no import statements were recognized for this language; inspect the top of the file with read_file"
	}
	return out, nil
}

func appendUnique(list []string, item string) []string {
	for _, x := range list {
		if x == item {
			return list
		}
	}
	return append(list, item)
}

func appendNote(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}
