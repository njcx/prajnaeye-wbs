package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"prajnaeye-wbs/internal/joern"
)

// RegisterSymbolTools registers the code understanding (symbol) group.
func RegisterSymbolTools(reg *Registry) error {
	specs := []*Spec{
		{
			Name:  "find_symbol",
			Group: GroupSymbol,
			Description: "Find functions/methods, types/classes/structs or fields by name in the Joern CPG. " +
				"Use it to resolve a name you saw in source into concrete code locations before reading or tracing it. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"name"}, map[string]*toolSchemaT{
				"name":  Str("Symbol name (short name or full name); substring match unless exact=true"),
				"kind":  Enum("Symbol kind to search", "any", "function", "type", "field"),
				"file":  Str("Optional repository-relative file to restrict the search"),
				"exact": Bool("Require an exact name match (default false)"),
				"limit": Int("Maximum results (default 30, max 100)"),
			}),
			Handler: handleFindSymbol,
		},
		{
			Name:  "get_function",
			Group: GroupSymbol,
			Description: "Get a function's definition: signature, source code, parameters, locals, call expressions and control structures from the CPG. " +
				"Use it as the primary code-understanding step before tracing data flow or verifying a finding. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"name"}, map[string]*toolSchemaT{
				"name":         Str("Function name (short name) or full name, e.g. GetUser or example.com/app/internal/handler.GetUser"),
				"file":         Str("Optional repository-relative file to disambiguate functions with the same name"),
				"include_code": Bool("Include the function source lines from the repository (default true)"),
				"limit":        Int("Maximum number of matching functions to detail (default 3, max 10)"),
			}),
			Handler: handleGetFunction,
		},
		{
			Name:  "find_references",
			Group: GroupSymbol,
			Description: "Find references to a symbol: identifier occurrences, calls with that name and optionally string literals, with file/line/enclosing function. " +
				"Use it to locate where a function, variable or constant is used. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"name"}, map[string]*toolSchemaT{
				"name":            Str("Identifier, function or variable name to find"),
				"file":            Str("Optional repository-relative file to restrict the search"),
				"function":        Str("Optional enclosing function name to restrict the search"),
				"include_strings": Bool("Also return string literals containing the name (default false)"),
				"limit":           Int("Maximum references (default 50, max 200)"),
			}),
			Handler: handleFindReferences,
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}
func handleFindSymbol(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		File  string `json:"file"`
		Exact bool   `json:"exact"`
		Limit int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, badArg("name is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 30, 100)
	syms, err := ev.Symbols(ctx, req.Name, req.Kind, req.File, req.Exact, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	out := map[string]any{"symbols": syms, "count": len(syms)}
	if len(syms) == 0 {
		out["note"] = "no symbol matched; try a shorter substring, kind=any, or no file filter. Use search_code if the CPG does not index this language construct."
	}
	return out, nil
}

// functionOut is a function detail enriched with repository source lines.
type functionOut struct {
	Function   joern.FunctionRef  `json:"function"`
	Parameters []joern.Param      `json:"parameters,omitempty"`
	Locals     []joern.Local      `json:"locals,omitempty"`
	Calls      []joern.CallRef    `json:"calls,omitempty"`
	Controls   []joern.ControlRef `json:"controls,omitempty"`
	SourceCode string             `json:"source_code,omitempty"`
	SourceNote string             `json:"source_note,omitempty"`
}

func handleGetFunction(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Name        string `json:"name"`
		File        string `json:"file"`
		IncludeCode *bool  `json:"include_code"`
		Limit       int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, badArg("name is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 3, 10)
	details, err := ev.GetFunction(ctx, req.Name, req.File, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	includeCode := req.IncludeCode == nil || *req.IncludeCode
	out := make([]functionOut, 0, len(details))
	for _, d := range details {
		fo := functionOut{
			Function: d.Function, Parameters: d.Parameters, Locals: d.Locals,
			Calls: d.Calls, Controls: d.Controls,
		}
		if includeCode && d.Function.File != "" && d.Function.Line > 0 {
			end := d.Function.EndLine
			if end <= 0 || end < d.Function.Line {
				end = d.Function.Line + maxReadLines - 1
			}
			if end-d.Function.Line+1 > maxReadLines {
				end = d.Function.Line + maxReadLines - 1
				fo.SourceNote = fmt.Sprintf("function longer than %d lines; source truncated", maxReadLines)
			}
			fc, rerr := env.Repo.ReadFile(d.Function.File, d.Function.Line, end)
			if rerr != nil {
				fo.SourceNote = fmt.Sprintf("could not read source lines: %v", rerr)
			} else {
				fo.SourceCode = fc.Content
			}
		}
		out = append(out, fo)
	}
	res := map[string]any{"functions": out, "count": len(out)}
	if len(out) == 0 {
		res["note"] = "function not found in CPG; confirm the name with find_symbol or search_code"
	}
	return res, nil
}

func handleFindReferences(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Name           string `json:"name"`
		File           string `json:"file"`
		Function       string `json:"function"`
		IncludeStrings bool   `json:"include_strings"`
		Limit          int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, badArg("name is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 50, 200)
	refs, err := ev.FindReferences(ctx, req.Name, req.File, req.Function, req.IncludeStrings, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	res := map[string]any{"references": refs, "count": len(refs)}
	if len(refs) == 0 {
		res["note"] = "no references found in the given scope; remove file/function filters or check the exact identifier name with search_code"
	}
	return res, nil
}
