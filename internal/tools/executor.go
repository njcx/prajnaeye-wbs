package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"prajnaeye-wbs/internal/config"
)

// Executor applies validation, budget, timeout, caching, logging and error
// handling around tool handlers. It is the single choke point through which
// the agent reaches the codebase.
type Executor struct {
	reg    *Registry
	cfg    config.AgentConfig
	budget *Budget
	cache  *Cache
	log    *CallLog
	env    *Env
	logger *slog.Logger
}

// NewExecutor builds an executor for the given registry and environment.
func NewExecutor(reg *Registry, env *Env, cfg config.AgentConfig, log *CallLog, logger *slog.Logger) *Executor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Executor{
		reg:    reg,
		cfg:    cfg,
		budget: NewBudget(cfg.MaxToolCalls, cfg.MaxCallsPerTool),
		cache:  NewCache(cfg.ToolCacheEnabled, cfg.ToolCacheMaxItems),
		log:    log,
		env:    env,
		logger: logger,
	}
}

// Execute runs a tool call through the full middleware chain. The returned
// value is a JSON raw message so results can be cached and returned verbatim.
func (e *Executor) Execute(ctx context.Context, name string, rawArgs json.RawMessage) (result any, err error) {
	spec, ok := e.reg.Get(name)
	if !ok {
		return nil, toolErr(CodeUnknownTool, fmt.Sprintf("tool %q is not registered", name), "Only tools listed in the tool definitions are available.")
	}
	args := rawArgs
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	rec := e.log.begin(name, string(spec.Group), args)
	finishErr := func(terr error) (any, error) {
		e.log.finish(rec, terr, 0, "")
		te := AsToolError(terr)
		e.logger.Warn("tool call failed", "tool", name, "code", te.Code, "error", te.Message, "seq", rec.Seq)
		return nil, terr
	}

	if ctx.Err() != nil {
		return finishErr(toolErr(CodeCancelled, "audit was cancelled or timed out", "Stop tool use and return the current state."))
	}
	// 1. Argument validation against the declared JSON schema.
	if verr := spec.Validate(args); verr != nil {
		return finishErr(toolErr(CodeInvalidArguments, verr.Error(), "Fix the arguments to match the tool's input schema."))
	}
	// 2. Budget check.
	if berr := e.budget.Allow(name); berr != nil {
		return finishErr(berr)
	}
	// 3. Result cache for read-only tools.
	cacheable := spec.Cacheable && !spec.Mutating
	cacheKey := CacheKey(name, args)
	if cacheable {
		if data, ok := e.cache.Get(cacheKey); ok {
			out := e.finalizeResult(data)
			rec.CacheHit = true
			e.log.finish(rec, nil, len(out), briefJSON(out))
			return json.RawMessage(out), nil
		}
	}
	// 4. Execution with a per-tool timeout and panic recovery.
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = e.cfg.ToolTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	value, herr := e.invoke(callCtx, spec, args)
	if herr != nil {
		if errors.Is(herr, context.DeadlineExceeded) || callCtx.Err() == context.DeadlineExceeded {
			return finishErr(toolErr(CodeTimeout, fmt.Sprintf("tool %q exceeded its %s timeout", name, timeout), "Narrow the request (smaller limit, specific file/function) and retry."))
		}
		if ctx.Err() != nil {
			return finishErr(toolErr(CodeCancelled, "audit was cancelled while the tool was running", ""))
		}
		return finishErr(herr)
	}
	// 5. Serialize, cap and cache the result.
	data, merr := json.Marshal(value)
	if merr != nil {
		return finishErr(toolErr(CodeExecutionError, fmt.Sprintf("tool %q returned a non-serializable result: %v", name, merr), ""))
	}
	data = e.finalizeResult(data)
	if cacheable {
		e.cache.Put(cacheKey, data)
	}
	e.log.finish(rec, nil, len(data), briefJSON(data))
	e.logger.Debug("tool call ok", "tool", name, "bytes", len(data), "duration_ms", rec.DurationMS)
	return json.RawMessage(data), nil
}

// invoke runs the handler with panic recovery.
func (e *Executor) invoke(ctx context.Context, spec *Spec, args json.RawMessage) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			e.logger.Error("tool handler panic", "tool", spec.Name, "panic", fmt.Sprint(r))
			res = nil
			err = toolErr(CodeExecutionError, fmt.Sprintf("tool %q panicked: %v", spec.Name, r), "Report this as an internal tool error; try a different approach.")
		}
	}()
	return spec.Handler(ctx, args, e.env)
}

// finalizeResult caps oversized results with an explanatory wrapper.
func (e *Executor) finalizeResult(data []byte) []byte {
	limit := e.cfg.MaxResultBytes
	if limit <= 0 || len(data) <= limit {
		return data
	}
	previewLen := limit / 2
	if previewLen > len(data) {
		previewLen = len(data)
	}
	wrapped, _ := json.Marshal(map[string]any{
		"truncated":      true,
		"original_bytes": len(data),
		"note":           "Tool result exceeded the size limit and was truncated. Retry with a smaller limit or narrower scope (specific file/function).",
		"preview":        string(data[:previewLen]),
	})
	return wrapped
}

func briefJSON(data []byte) string {
	const max = 300
	if len(data) <= max {
		return string(data)
	}
	return string(data[:max]) + "..."
}

// Stats returns execution statistics for logs and reports.
func (e *Executor) Stats() map[string]any {
	calls, errs := e.log.Summary()
	return map[string]any{
		"tool_calls":  calls,
		"tool_errors": errs,
		"cache_hits":  e.cache.Hits(),
		"cache":       e.cache.Stats(),
		"budget":      e.budget.Snapshot(),
	}
}

// Records returns the tool call log.
func (e *Executor) Records() []CallRecord { return e.log.Records() }

// Budget returns the budget tracker.
func (e *Executor) Budget() *Budget { return e.budget }

// Cache returns the result cache.
func (e *Executor) Cache() *Cache { return e.cache }

// Env returns the execution environment.
func (e *Executor) Env() *Env { return e.env }

// Registry returns the tool registry.
func (e *Executor) Registry() *Registry { return e.reg }
