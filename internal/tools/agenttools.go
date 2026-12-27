package tools

import (
	"context"
	"log/slog"

	"trpc.group/trpc-go/trpc-agent-go/tool"
)

// AgentTool adapts a registry Spec to the trpc-agent-go tool interfaces.
// Expected failures are returned as structured, successful tool results so the
// agent can observe them and replan; only context cancellation aborts the call.
type AgentTool struct {
	spec *Spec
	exec *Executor
}

// NewAgentTool wraps a spec as an agent-visible tool.
func NewAgentTool(spec *Spec, exec *Executor) *AgentTool {
	return &AgentTool{spec: spec, exec: exec}
}

// Declaration returns the tool declaration sent to the LLM.
func (t *AgentTool) Declaration() *tool.Declaration {
	return &tool.Declaration{
		Name:        t.spec.Name,
		Description: t.spec.Description,
		InputSchema: t.spec.InputSchema,
	}
}

// Call executes the tool. Tool-level failures (validation, budget, timeout,
// Joern errors) become structured results with ok=false so the model can adapt.
func (t *AgentTool) Call(ctx context.Context, jsonArgs []byte) (any, error) {
	res, err := t.exec.Execute(ctx, t.spec.Name, jsonArgs)
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return ErrorResult(err), nil
}

// IsConcurrencySafe reports that calls can run concurrently: the executor,
// cache, state store and Joern client are all concurrency-safe.
func (t *AgentTool) IsConcurrencySafe() bool { return true }

// ToolMetadata publishes read-only metadata for host policies.
func (t *AgentTool) ToolMetadata() tool.ToolMetadata {
	return tool.ToolMetadata{
		ReadOnly:        true,
		ConcurrencySafe: true,
		SearchOrRead:    true,
	}
}

// AgentTools builds the trpc-agent-go tool list for all registered specs.
func (e *Executor) AgentTools() []tool.Tool {
	specs := e.reg.List()
	out := make([]tool.Tool, 0, len(specs))
	for _, s := range specs {
		out = append(out, NewAgentTool(s, e))
	}
	return out
}

// NewLogger builds the default structured logger used by tools.
func NewLogger() *slog.Logger { return slog.Default() }
