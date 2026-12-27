package tools

import (
	"context"
	"encoding/json"
	"strings"

	"prajnaeye-wbs/internal/state"
)

// RegisterReportTools registers the reporting tool.
func RegisterReportTools(reg *Registry) error {
	return reg.Register(&Spec{
		Name:  "submit_report",
		Group: GroupReport,
		Description: "Finalize the audit: store the structured report built from verified findings (rejected candidates are kept for transparency) together with your summary. " +
			"Call it once when you have finished verifying findings. If finding_ids is omitted, all verified findings are included. Mutating, not cacheable.",
		Mutating: true,
		InputSchema: Obj([]string{"summary"}, map[string]*toolSchemaT{
			"summary":     Str("Executive summary of the audit: scope explored, confirmed vulnerabilities, overall risk, and important limitations (unresolved dynamic calls, CPG gaps, skipped areas)."),
			"finding_ids": Arr("Optional subset/order of verified finding ids to include (default: all verified findings)", Str("finding id, e.g. F-1")),
			"notes":       Arr("Optional additional notes or limitations to include in the report", Str("note")),
		}),
		Handler: handleSubmitReport,
	})
}

func handleSubmitReport(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Summary    string   `json:"summary"`
		FindingIDs []string `json:"finding_ids"`
		Notes      []string `json:"notes"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(req.Summary)) < 10 {
		return nil, badArg("summary must be a meaningful summary (at least 10 characters)")
	}
	invalid := make([]string, 0)
	for _, id := range req.FindingIDs {
		f, ok := env.State.GetFinding(id)
		if !ok {
			invalid = append(invalid, id+" (unknown)")
			continue
		}
		if f.Status != state.FindingVerified {
			invalid = append(invalid, id+" (not verified)")
		}
	}
	if len(invalid) > 0 {
		return nil, badArg("finding_ids must reference verified findings; invalid entries: %s. Verify them with verify_finding first, or omit finding_ids to include all verified findings.", strings.Join(invalid, ", "))
	}
	report := env.State.BuildReport(env.AuditID, env.Repo.Name, strings.TrimSpace(req.Summary))
	if len(req.Notes) > 0 {
		report.Notes = append(report.Notes, req.Notes...)
	}
	if len(req.FindingIDs) > 0 {
		byID := make(map[string]state.Finding, len(report.Findings))
		for _, f := range report.Findings {
			byID[f.ID] = f
		}
		selected := make([]state.Finding, 0, len(req.FindingIDs))
		for _, id := range req.FindingIDs {
			if f, ok := byID[id]; ok {
				selected = append(selected, f)
			}
		}
		report.Findings = selected
		report.Stats.BySeverity = map[string]int{}
		for _, f := range selected {
			report.Stats.BySeverity[f.Severity]++
		}
		report.Stats.VerifiedFindings = len(selected)
	}
	env.State.SetReport(report)
	ids := make([]string, 0, len(report.Findings))
	for _, f := range report.Findings {
		ids = append(ids, f.ID)
	}
	return map[string]any{
		"ok":                true,
		"summary":           report.Summary,
		"verified_findings": len(report.Findings),
		"rejected_findings": len(report.Rejected),
		"finding_ids":       ids,
		"next_step":         "The report is stored and will be returned as the audit result. Respond with a brief final summary for the operator; call tools again only if you verify new findings (then call submit_report again).",
	}, nil
}
