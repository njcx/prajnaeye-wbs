package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"prajnaeye-wbs/internal/repo"
)

// RegisterRepositoryTools registers the repository exploration group.
func RegisterRepositoryTools(reg *Registry) error {
	specs := []*Spec{
		{
			Name:  "list_files",
			Group: GroupRepository,
			Description: "List files in the repository (or a sub-directory), optionally filtered by a glob pattern. " +
				"Use it to understand the project layout before reading code. VCS/dependency/build directories are skipped. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj(nil, map[string]*toolSchemaT{
				"path":  Str("Optional repository-relative directory to list (default: repository root)"),
				"glob":  Str("Optional glob pattern matched against repo-relative paths, e.g. *.go, **/*.java, internal/**/*.go"),
				"limit": Int("Maximum number of files to return (default 100, max 1000)"),
			}),
			Handler: handleListFiles,
		},
		{
			Name:  "read_file",
			Group: GroupRepository,
			Description: "Read a text file from the repository with 1-based line numbers. " +
				"Use start_line/end_line to read a focused window around a suspicious location. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"file"}, map[string]*toolSchemaT{
				"file":       Str("Repository-relative file path, e.g. internal/service/user.go"),
				"start_line": Int("First line to include (1-based, optional; default 1)"),
				"end_line":   Int("Last line to include (1-based, optional; default end of file, capped to 400 lines per call)"),
			}),
			Handler: handleReadFile,
		},
		{
			Name:  "search_code",
			Group: GroupRepository,
			Description: "Search repository text files for a literal string or regular expression and return matching file/line/snippet. " +
				"Use it to find entry points (routes, controllers), risky APIs, configuration and call sites. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"query"}, map[string]*toolSchemaT{
				"query":          Str("Literal text or regular expression to search for"),
				"regex":          Bool("Treat query as a regular expression (default false = literal substring)"),
				"case_sensitive": Bool("Case-sensitive matching (default false)"),
				"path":           Str("Optional repository-relative directory to restrict the search"),
				"file_glob":      Str("Optional file glob filter, e.g. *.go or internal/**/*.java"),
				"limit":          Int("Maximum number of matches to return (default 50, max 200)"),
			}),
			Handler: handleSearchCode,
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}

type listFilesArgs struct {
	Path  string `json:"path"`
	Glob  string `json:"glob"`
	Limit int    `json:"limit"`
}

type listFilesResult struct {
	Files     []repo.FileInfo `json:"files"`
	Count     int             `json:"count"`
	Truncated bool            `json:"truncated"`
	Note      string          `json:"note,omitempty"`
}

func handleListFiles(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req listFilesArgs
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 100, 500)
	files, truncated, err := env.Repo.ListFiles(repo.ListOptions{Path: req.Path, Glob: req.Glob, Limit: limit})
	if err != nil {
		return nil, badArg("%v", err)
	}
	out := listFilesResult{Files: files, Count: len(files), Truncated: truncated}
	if truncated {
		out.Note = fmt.Sprintf("listing truncated at %d files; narrow path/glob or raise limit", limit)
	}
	return out, nil
}

type readFileArgs struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

const maxReadLines = 400

func handleReadFile(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req readFileArgs
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if req.File == "" {
		return nil, badArg("file is required")
	}
	if req.StartLine < 0 || req.EndLine < 0 {
		return nil, badArg("start_line and end_line must be non-negative")
	}
	if req.StartLine > 0 && req.EndLine > 0 && req.EndLine < req.StartLine {
		return nil, badArg("end_line must be >= start_line")
	}
	start, end := req.StartLine, req.EndLine
	if start > 0 && (end <= 0 || end-start > maxReadLines) {
		end = start + maxReadLines - 1
	}
	fc, err := env.Repo.ReadFile(req.File, start, end)
	if err != nil {
		return nil, notFound("cannot read file: %v", err)
	}
	return fc, nil
}

type searchCodeArgs struct {
	Query         string `json:"query"`
	Regex         bool   `json:"regex"`
	CaseSensitive bool   `json:"case_sensitive"`
	Path          string `json:"path"`
	FileGlob      string `json:"file_glob"`
	Limit         int    `json:"limit"`
}

type searchCodeResult struct {
	Query     string       `json:"query"`
	Matches   []repo.Match `json:"matches"`
	Count     int          `json:"count"`
	Truncated bool         `json:"truncated"`
	Note      string       `json:"note,omitempty"`
}

func handleSearchCode(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req searchCodeArgs
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if req.Query == "" {
		return nil, badArg("query is required")
	}
	limit := env.itemLimit(req.Limit, 50, 200)
	matches, truncated, err := env.Repo.Search(repo.SearchOptions{
		Query:         req.Query,
		IsRegex:       req.Regex,
		CaseSensitive: req.CaseSensitive,
		Path:          req.Path,
		FileGlob:      req.FileGlob,
		MaxResults:    limit,
	})
	if err != nil {
		return nil, badArg("%v", err)
	}
	out := searchCodeResult{Query: req.Query, Matches: matches, Count: len(matches), Truncated: truncated}
	if truncated {
		out.Note = fmt.Sprintf("search truncated at %d matches; narrow the query or path", limit)
	}
	if len(matches) == 0 {
		out.Note = "no matches found; check spelling, use a broader pattern, or remove path/glob filters"
	}
	return out, nil
}
