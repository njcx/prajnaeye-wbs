package tools

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Tool error codes surfaced to the agent.
const (
	CodeInvalidArguments = "invalid_arguments"
	CodeBudgetExceeded   = "budget_exceeded"
	CodeTimeout          = "timeout"
	CodeJoernUnavailable = "joern_unavailable"
	CodeJoernError       = "joern_query_error"
	CodeNotFound         = "not_found"
	CodeExecutionError   = "execution_error"
	CodeCancelled        = "cancelled"
	CodeUnknownTool      = "unknown_tool"
)

// ToolError is an expected, structured failure. It is reported to the agent as
// an observation so the agent can adapt its plan instead of aborting the run.
type ToolError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// Error implements the error interface.
func (e *ToolError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("%s: %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func toolErr(code, message, hint string) *ToolError {
	return &ToolError{Code: code, Message: message, Hint: hint}
}

func badArg(format string, args ...any) *ToolError {
	return &ToolError{
		Code:    CodeInvalidArguments,
		Message: fmt.Sprintf(format, args...),
		Hint:    "Check the argument values against the tool's input schema and retry.",
	}
}

func notFound(format string, args ...any) *ToolError {
	return &ToolError{
		Code:    CodeNotFound,
		Message: fmt.Sprintf(format, args...),
		Hint:    "Use list_files / search_code / find_symbol to confirm the exact path or symbol name.",
	}
}

func joernUnavailable(reason string) *ToolError {
	return &ToolError{
		Code:    CodeJoernUnavailable,
		Message: "Joern code analysis is not available: " + reason,
		Hint:    "Rely on repository text tools (list_files, read_file, search_code) and state the limitation in the report.",
	}
}

func joernFailed(err error) *ToolError {
	return &ToolError{
		Code:    CodeJoernError,
		Message: err.Error(),
		Hint:    "The query was rejected by Joern. Verify names/files/lines against the repository and retry with narrower scope.",
	}
}

// AsToolError converts any error into a *ToolError.
func AsToolError(err error) *ToolError {
	if err == nil {
		return nil
	}
	var te *ToolError
	if errors.As(err, &te) {
		return te
	}
	return &ToolError{Code: CodeExecutionError, Message: err.Error()}
}

// payload returns a model-friendly representation of the error.
func (e *ToolError) payload() map[string]any {
	return map[string]any{"code": e.Code, "message": e.Message, "hint": e.Hint}
}

// ErrorResult builds the tool result returned to the LLM on failure.
func ErrorResult(err error) map[string]any {
	te := AsToolError(err)
	return map[string]any{
		"ok":    false,
		"error": te.payload(),
	}
}

// decodeArgs decodes validated arguments into a typed request struct.
func decodeArgs(args json.RawMessage, v any) error {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	if err := json.Unmarshal(args, v); err != nil {
		return badArg("cannot decode arguments: %v", err)
	}
	return nil
}
