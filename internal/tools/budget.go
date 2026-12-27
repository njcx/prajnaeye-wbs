package tools

import (
	"fmt"
	"sync"
)

// Budget enforces the per-audit tool call budget: a global cap plus a
// per-tool cap so a single tool cannot monopolise the run.
type Budget struct {
	mu         sync.Mutex
	maxTotal   int
	maxPerTool int
	total      int
	perTool    map[string]int
	denied     int
}

// NewBudget creates a budget. Non-positive limits mean "unlimited" only for
// maxPerTool; the total limit must be positive to be enforced.
func NewBudget(maxTotal, maxPerTool int) *Budget {
	return &Budget{maxTotal: maxTotal, maxPerTool: maxPerTool, perTool: map[string]int{}}
}

// Allow reserves one call for the tool or returns a structured budget error.
func (b *Budget) Allow(tool string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxTotal > 0 && b.total >= b.maxTotal {
		b.denied++
		return toolErr(CodeBudgetExceeded,
			fmt.Sprintf("total tool budget exhausted (%d/%d calls used)", b.total, b.maxTotal),
			"Stop exploring, record any remaining confirmed findings with verify_finding, and finalize with submit_report.")
	}
	if b.maxPerTool > 0 && b.perTool[tool] >= b.maxPerTool {
		b.denied++
		return toolErr(CodeBudgetExceeded,
			fmt.Sprintf("per-tool budget exhausted for %q (%d/%d calls used)", tool, b.perTool[tool], b.maxPerTool),
			"Use a different tool or scope, or finalize the report with what you have verified.")
	}
	b.total++
	b.perTool[tool]++
	return nil
}

// Snapshot returns budget usage for logs and reports.
func (b *Budget) Snapshot() map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	per := make(map[string]int, len(b.perTool))
	for k, v := range b.perTool {
		per[k] = v
	}
	return map[string]any{
		"total_used":   b.total,
		"max_total":    b.maxTotal,
		"max_per_tool": b.maxPerTool,
		"per_tool":     per,
		"denied":       b.denied,
	}
}

// Used returns the total calls reserved so far.
func (b *Budget) Used() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}
