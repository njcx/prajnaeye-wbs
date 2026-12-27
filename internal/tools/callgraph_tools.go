package tools

import (
	"context"
	"encoding/json"
	"strings"
)

// RegisterCallGraphTools registers the call analysis group.
func RegisterCallGraphTools(reg *Registry) error {
	specs := []*Spec{
		{
			Name:  "get_callers",
			Group: GroupCallGraph,
			Description: "Find who calls a function: call-graph resolved caller functions and syntactic call sites (file, line, call expression). " +
				"Use it to decide how an attacker-controlled value can reach a function. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"function"}, map[string]*toolSchemaT{
				"function": Str("Target function name (short name or full name)"),
				"file":     Str("Optional repository-relative file of the target function"),
				"limit":    Int("Maximum caller entries (default 30, max 100)"),
			}),
			Handler: handleGetCallers,
		},
		{
			Name:  "get_callees",
			Group: GroupCallGraph,
			Description: "List the calls a function makes, with callee resolution (full name, defining file when resolved, call site line/code). " +
				"Use it to follow a code path deeper and to see which library APIs are used. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"function"}, map[string]*toolSchemaT{
				"function": Str("Function name (short name or full name)"),
				"file":     Str("Optional repository-relative file of the function"),
				"limit":    Int("Maximum callee entries (default 40, max 150)"),
			}),
			Handler: handleGetCallees,
		},
		{
			Name:  "get_call_path",
			Group: GroupCallGraph,
			Description: "Search the call graph breadth-first for a call path from one function to another (e.g. an HTTP handler to a dangerous sink). " +
				"Returns each hop with full names, files, call-site code and line, or found=false with the number of functions explored. " +
				"This is objective evidence: never invent call chains that this tool did not confirm. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"from", "to"}, map[string]*toolSchemaT{
				"from":      Str("Starting function name (short name or full name)"),
				"to":        Str("Destination function name; use a qualified name like DB.Query when the short name is ambiguous"),
				"from_file": Str("Optional file of the starting function"),
				"to_file":   Str("Optional file of the destination function"),
				"max_depth": Int("Maximum call depth to explore (default 5, max 8)"),
				"max_nodes": Int("Maximum functions to expand (default 60, max 150)"),
			}),
			Handler: handleGetCallPath,
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}

func handleGetCallers(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Function string `json:"function"`
		File     string `json:"file"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Function) == "" {
		return nil, badArg("function is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 30, 100)
	callers, err := ev.Callers(ctx, req.Function, req.File, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	out := map[string]any{"target": req.Function, "callers": callers, "count": len(callers)}
	if len(callers) == 0 {
		out["note"] = "no callers found; the function may be an entry point, called via a function value/interface, or called from outside the repository. Use search_code with the function name to double-check."
	}
	return out, nil
}

func handleGetCallees(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Function string `json:"function"`
		File     string `json:"file"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Function) == "" {
		return nil, badArg("function is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 40, 150)
	callees, err := ev.Callees(ctx, req.Function, req.File, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	out := map[string]any{"function": req.Function, "callees": callees, "count": len(callees)}
	if len(callees) == 0 {
		out["note"] = "no calls found; the function may not exist in the CPG or contains no non-operator calls"
	}
	return out, nil
}

func handleGetCallPath(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		From     string `json:"from"`
		To       string `json:"to"`
		FromFile string `json:"from_file"`
		ToFile   string `json:"to_file"`
		MaxDepth int    `json:"max_depth"`
		MaxNodes int    `json:"max_nodes"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.From) == "" || strings.TrimSpace(req.To) == "" {
		return nil, badArg("from and to are required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	depth := env.pathDepth(req.MaxDepth)
	nodes := req.MaxNodes
	if nodes <= 0 {
		nodes = 60
	}
	if nodes > 150 {
		nodes = 150
	}
	res, err := ev.CallPath(ctx, req.From, req.To, req.FromFile, req.ToFile, depth, nodes)
	if err != nil {
		return nil, joernFailed(err)
	}
	return res, nil
}
