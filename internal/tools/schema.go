// Package tools implements the whitelist of capabilities exposed to the audit
// agent. Every tool is declared with a JSON schema, validated, time-limited,
// budgeted, cached and logged by the Executor before its handler runs. The
// agent never executes shell commands: all capabilities are explicit tools.
package tools

import "trpc.group/trpc-go/trpc-agent-go/tool"

// toolSchemaT is a short alias for the framework schema type.
type toolSchemaT = tool.Schema

// Schema builder helpers. The produced *tool.Schema is simultaneously the
// declaration sent to the LLM and (via JSON round-trip) the validation schema.

// Obj builds an object schema with additionalProperties disabled.
func Obj(required []string, props map[string]*tool.Schema) *tool.Schema {
	return &tool.Schema{
		Type:                 "object",
		Properties:           props,
		Required:             required,
		AdditionalProperties: false,
	}
}

// Str builds a string property.
func Str(desc string) *tool.Schema {
	return &tool.Schema{Type: "string", Description: desc}
}

// Int builds an integer property.
func Int(desc string) *tool.Schema {
	return &tool.Schema{Type: "integer", Description: desc}
}

// Bool builds a boolean property.
func Bool(desc string) *tool.Schema {
	return &tool.Schema{Type: "boolean", Description: desc}
}

// Enum builds a string property restricted to the given values.
func Enum(desc string, values ...string) *tool.Schema {
	enum := make([]any, 0, len(values))
	for _, v := range values {
		enum = append(enum, v)
	}
	return &tool.Schema{Type: "string", Description: desc, Enum: enum}
}

// Arr builds an array property.
func Arr(desc string, items *tool.Schema) *tool.Schema {
	return &tool.Schema{Type: "array", Description: desc, Items: items}
}

// NodeSelectSchema describes the location selector shared by data-flow and
// validation tools.
func NodeSelectSchema(desc string) *tool.Schema {
	s := Obj(nil, map[string]*tool.Schema{
		"file":     Str("Repository-relative file path (e.g. internal/service/user.go)"),
		"line":     Int("1-based line number of the expression"),
		"function": Str("Name of the enclosing function (optional, narrows the search)"),
		"name":     Str("Exact identifier/variable/callee name to select at that line (optional)"),
		"code":     Str("Substring of the expression code to select (optional)"),
		"kind":     Enum("Node kind to select; auto prefers non-operator calls then identifiers then literals", "auto", "call", "identifier", "literal", "parameter"),
	})
	s.Description = desc
	return s
}
