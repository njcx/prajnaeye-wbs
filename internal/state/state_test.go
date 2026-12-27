package state

import "testing"

func TestSessionUpsertAndOrdering(t *testing.T) {
	s := NewSession()
	f1, created := s.UpsertFinding(Finding{
		Title: "b", VulnType: "sql_injection", Severity: SeverityMedium, Status: FindingVerified,
		File: "a.go", Line: 10, Sink: &SourceSink{File: "a.go", Line: 10},
	})
	if !created || f1.ID != "F-1" {
		t.Fatalf("unexpected first finding: %+v created=%v", f1, created)
	}
	// Same (vuln_type, file, line, sink) updates the existing record.
	f1b, created := s.UpsertFinding(Finding{
		Title: "b2", VulnType: "sql_injection", Severity: SeverityHigh, Status: FindingVerified,
		File: "a.go", Line: 10, Sink: &SourceSink{File: "a.go", Line: 10},
	})
	if created || f1b.ID != "F-1" || f1b.Severity != SeverityHigh {
		t.Fatalf("expected in-place update of F-1, got %+v created=%v", f1b, created)
	}
	if len(s.ListFindings()) != 1 {
		t.Fatalf("expected 1 finding after upsert")
	}
	// Explicit ID update keeps the record id and creation time, overwrites status.
	f1c, created := s.UpsertFinding(Finding{
		ID: "F-1", Title: "b3", VulnType: "sql_injection", Severity: SeverityHigh, Status: FindingRejected,
		File: "a.go", Line: 10, FailedChecks: []string{"dataflow"},
	})
	if created || f1c.ID != "F-1" || f1c.Status != FindingRejected || len(f1c.FailedChecks) != 1 {
		t.Fatalf("unexpected explicit update: %+v created=%v", f1c, created)
	}
	// New finding with different type.
	f2, created := s.UpsertFinding(Finding{
		Title: "c", VulnType: "path_traversal", Severity: SeverityCritical, Status: FindingVerified,
		File: "b.go", Line: 3,
	})
	if !created || f2.ID != "F-2" {
		t.Fatalf("unexpected second finding: %+v", f2)
	}
	verified := s.VerifiedFindings()
	if len(verified) != 1 || verified[0].ID != "F-2" {
		t.Fatalf("verified findings: %+v", verified)
	}
	if rejected := s.RejectedFindings(); len(rejected) != 1 || rejected[0].ID != "F-1" {
		t.Fatalf("rejected findings: %+v", rejected)
	}
	rep := s.BuildReport("audit-1", "repo", "")
	if rep.Stats.TotalFindings != 2 || rep.Stats.VerifiedFindings != 1 || rep.Stats.RejectedFindings != 1 {
		t.Errorf("unexpected stats: %+v", rep.Stats)
	}
	if rep.Stats.BySeverity[SeverityCritical] != 1 || len(rep.Findings) != 1 {
		t.Errorf("unexpected report: %+v", rep)
	}
	s.SetReport(rep)
	if s.Report() == nil {
		t.Errorf("report not stored")
	}
}

func TestValidSeverity(t *testing.T) {
	for _, s := range []string{"critical", "HIGH", "Medium", "low", "info"} {
		if !ValidSeverity(s) {
			t.Errorf("ValidSeverity(%q) = false", s)
		}
	}
	for _, s := range []string{"", "severe", "blocker", "none"} {
		if ValidSeverity(s) {
			t.Errorf("ValidSeverity(%q) = true", s)
		}
	}
}
