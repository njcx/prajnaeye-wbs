package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"trpc.group/trpc-go/trpc-agent-go/tool"
)

// Group identifies a tool family.
type Group string

// Tool groups.
const (
	GroupRepository Group = "repository"
	GroupSymbol     Group = "symbol"
	GroupCallGraph  Group = "callgraph"
	GroupDataFlow   Group = "dataflow"
	GroupContext    Group = "context"
	GroupValidation Group = "validation"
	GroupReport     Group = "report"
)

// Handler executes a tool with validated JSON arguments.
type Handler func(ctx context.Context, args json.RawMessage, env *Env) (any, error)

// Spec is the registry entry for a tool.
type Spec struct {
	Name        string
	Group       Group
	Description string
	InputSchema *tool.Schema
	Timeout     time.Duration
	Cacheable   bool
	Mutating    bool
	Handler     Handler

	compiled *jsonschema.Schema
}

var toolNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{1,60}$`)

// Registry holds all registered tool specs.
type Registry struct {
	specs map[string]*Spec
	order []string
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{specs: map[string]*Spec{}}
}

// Register validates and adds a tool spec.
func (r *Registry) Register(spec *Spec) error {
	if spec == nil || spec.Handler == nil {
		return fmt.Errorf("tool spec must define a handler")
	}
	if !toolNameRe.MatchString(spec.Name) {
		return fmt.Errorf("invalid tool name %q: must match %s", spec.Name, toolNameRe.String())
	}
	if strings.TrimSpace(spec.Description) == "" {
		return fmt.Errorf("tool %q must have a description", spec.Name)
	}
	if spec.InputSchema == nil {
		return fmt.Errorf("tool %q must have an input schema", spec.Name)
	}
	if _, exists := r.specs[spec.Name]; exists {
		return fmt.Errorf("tool %q is already registered", spec.Name)
	}
	schemaJSON, err := json.Marshal(spec.InputSchema)
	if err != nil {
		return fmt.Errorf("marshal schema for %q: %w", spec.Name, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaJSON))
	if err != nil {
		return fmt.Errorf("invalid schema for %q: %w", spec.Name, err)
	}
	compiler := jsonschema.NewCompiler()
	resURL := "prajnaeye-wbs://tools/" + spec.Name + ".json"
	if err := compiler.AddResource(resURL, doc); err != nil {
		return fmt.Errorf("add schema resource for %q: %w", spec.Name, err)
	}
	compiled, err := compiler.Compile(resURL)
	if err != nil {
		return fmt.Errorf("compile schema for %q: %w", spec.Name, err)
	}
	spec.compiled = compiled
	r.specs[spec.Name] = spec
	r.order = append(r.order, spec.Name)
	return nil
}

// Get returns a spec by name.
func (r *Registry) Get(name string) (*Spec, bool) {
	s, ok := r.specs[name]
	return s, ok
}

// List returns specs in registration order.
func (r *Registry) List() []*Spec {
	out := make([]*Spec, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.specs[n])
	}
	return out
}

// Validate checks raw JSON arguments against the spec schema and returns the
// decoded argument object (numbers preserved as-is).
func (s *Spec) Validate(args json.RawMessage) error {
	if len(bytes.TrimSpace(args)) == 0 {
		args = json.RawMessage("{}")
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(args))
	if err != nil {
		return fmt.Errorf("arguments are not valid JSON: %w", err)
	}
	if err := s.compiled.Validate(instance); err != nil {
		return fmt.Errorf("arguments do not match %s schema: %v", s.Name, err)
	}
	return nil
}
