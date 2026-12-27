package tools

import (
	"prajnaeye-wbs/internal/joern"
	"prajnaeye-wbs/internal/repo"
	"prajnaeye-wbs/internal/state"
)

// Env is the per-audit environment shared by tool handlers. Handlers are
// read-only with respect to the repository; only validation and report tools
// update audit state through Env.State.
type Env struct {
	Repo     *repo.Repo
	Evidence *joern.Evidence
	State    *state.Session
	AuditID  string
	JoernOK  bool
	MaxItems int
	MaxDepth int
}

// evidence returns the Joern evidence helper or a structured unavailability
// error. A missing CPG must never panic or fabricate results.
func (e *Env) evidence() (*joern.Evidence, error) {
	if e == nil || !e.JoernOK || e.Evidence == nil {
		return nil, joernUnavailable("no CPG is loaded for this repository (Joern disabled, unavailable, or CPG build failed)")
	}
	return e.Evidence, nil
}

// itemLimit clamps a caller-provided limit to configured bounds.
func (e *Env) itemLimit(requested, def, max int) int {
	lim := requested
	if lim <= 0 {
		lim = def
	}
	if lim > max {
		lim = max
	}
	if e.MaxItems > 0 && lim > e.MaxItems {
		lim = e.MaxItems
	}
	return lim
}

// maxDepth clamps call-path depth.
func (e *Env) pathDepth(requested int) int {
	d := requested
	if d <= 0 {
		d = 5
	}
	if d > 8 {
		d = 8
	}
	if e.MaxDepth > 0 && d > e.MaxDepth {
		d = e.MaxDepth
	}
	return d
}
