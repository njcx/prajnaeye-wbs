package tools

import (
	"context"
	"encoding/json"
	"strings"

	"prajnaeye-wbs/internal/joern"
)

// RegisterDataFlowTools registers the data-flow analysis group.
func RegisterDataFlowTools(reg *Registry) error {
	sourceSchema := NodeSelectSchema("Where the tainted value starts: a program point (file + 1-based line, optional enclosing function) and optional name/code/kind selector")
	sourceSchema.Required = []string{"line"}
	sinkSchema := NodeSelectSchema("Where the tainted value is used dangerously: a program point (file + 1-based line, optional enclosing function) and optional name/code/kind selector. The sink must be an expression (call/identifier/literal).")
	sinkSchema.Required = []string{"line"}

	specs := []*Spec{
		{
			Name:  "trace_variable",
			Group: GroupDataFlow,
			Description: "Trace a local variable or parameter inside a function: list its identifier occurrences, assignments (left-hand side) and data-flow paths from the variable to calls. " +
				"Use it to see how a request value is transformed before reaching a sensitive call. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"variable"}, map[string]*toolSchemaT{
				"variable": Str("Variable or parameter name, e.g. id, query, name"),
				"function": Str("Enclosing function name; strongly recommended to keep the trace focused"),
				"file":     Str("Optional repository-relative file of the function"),
				"limit":    Int("Maximum flow paths to return (default 8, max 20)"),
			}),
			Handler: handleTraceVariable,
		},
		{
			Name:  "trace_dataflow",
			Group: GroupDataFlow,
			Description: "Ask Joern's data-flow engine whether a value can flow from a source expression to a sink expression, returning concrete flow paths (code, line, function, file per step). " +
				"Use it to prove or refute taint propagation, including across functions. reachable=false is evidence of no found path, not proof of safety: check unresolved calls. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"source", "sink"}, map[string]*toolSchemaT{
				"source": sourceSchema,
				"sink":   sinkSchema,
				"limit":  Int("Maximum flow paths to return (default 5, max 15)"),
			}),
			Handler: handleTraceDataflow,
		},
		{
			Name:  "get_data_dependencies",
			Group: GroupDataFlow,
			Description: "Inspect what flows into the call(s) on a specific line: CPG nodes on the line, parameter sources of the enclosing function, flow paths from parameters to the calls, and earlier calls in the function as context. " +
				"Use it to understand how a dangerous sink argument is computed and whether inputs are controllable. Read-only, cacheable.",
			Cacheable: true,
			InputSchema: Obj([]string{"line"}, map[string]*toolSchemaT{
				"file":     Str("Repository-relative file containing the sink call"),
				"line":     Int("1-based line number containing the sink call expression"),
				"function": Str("Optional enclosing function name to narrow the analysis"),
				"limit":    Int("Maximum sink calls and flow paths to inspect (default 5, max 10)"),
			}),
			Handler: handleDataDependencies,
		},
	}
	for _, s := range specs {
		if err := reg.Register(s); err != nil {
			return err
		}
	}
	return nil
}

func handleTraceVariable(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Variable string `json:"variable"`
		Function string `json:"function"`
		File     string `json:"file"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Variable) == "" {
		return nil, badArg("variable is required")
	}
	if strings.TrimSpace(req.Function) == "" && strings.TrimSpace(req.File) == "" {
		return nil, badArg("function or file is required to scope trace_variable")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 8, 20)
	tr, err := ev.TraceVariable(ctx, req.Variable, req.Function, req.File, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	return tr, nil
}

func handleTraceDataflow(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Source joern.NodeSelect `json:"source"`
		Sink   joern.NodeSelect `json:"sink"`
		Limit  int              `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if req.Source.Line <= 0 || req.Sink.Line <= 0 {
		return nil, badArg("source.line and sink.line must be positive 1-based line numbers")
	}
	if req.Source.File == "" && req.Source.Function == "" {
		return nil, badArg("source.file or source.function is required")
	}
	if req.Sink.File == "" && req.Sink.Function == "" {
		return nil, badArg("sink.file or sink.function is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 5, 15)
	res, err := ev.Flows(ctx, req.Source, req.Sink, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	return res, nil
}

func handleDataDependencies(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Function string `json:"function"`
		Limit    int    `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if req.Line <= 0 {
		return nil, badArg("line must be a positive 1-based line number")
	}
	if strings.TrimSpace(req.File) == "" && strings.TrimSpace(req.Function) == "" {
		return nil, badArg("file or function is required")
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 5, 10)
	deps, err := ev.DataDependenciesAt(ctx, req.File, req.Line, req.Function, limit)
	if err != nil {
		return nil, joernFailed(err)
	}
	return deps, nil
}
