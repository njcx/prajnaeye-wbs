// Package state holds audit-session domain state: candidate findings,
// verification results and the final structured report. It is shared by the
// validation tools (which record findings) and the audit orchestrator (which
// assembles the report).
package state

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Severity levels accepted for findings.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Finding verification statuses.
const (
	FindingVerified = "verified"
	FindingRejected = "rejected"
)

// ValidSeverity reports whether s is an accepted severity label.
func ValidSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	}
	return false
}

// SourceSink pins a program point with source evidence.
type SourceSink struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function,omitempty"`
	Code     string `json:"code,omitempty"`
	Variable string `json:"variable,omitempty"`
}

// CallChainStep is one hop of a claimed call chain.
type CallChainStep struct {
	Function string `json:"function"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	CallSite string `json:"call_site,omitempty"`
}

// CheckResult records a single objective verification check.
type CheckResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Finding is a candidate vulnerability with its verification evidence.
type Finding struct {
	ID               string          `json:"id"`
	Title            string          `json:"title"`
	VulnType         string          `json:"vuln_type"`
	Severity         string          `json:"severity"`
	CWE              string          `json:"cwe,omitempty"`
	Status           string          `json:"status"`
	File             string          `json:"file"`
	Line             int             `json:"line"`
	Function         string          `json:"function,omitempty"`
	Source           *SourceSink     `json:"source,omitempty"`
	Sink             *SourceSink     `json:"sink,omitempty"`
	CallChain        []CallChainStep `json:"call_chain,omitempty"`
	Evidence         []string        `json:"evidence,omitempty"`
	Reasoning        string          `json:"reasoning,omitempty"`
	Checks           []CheckResult   `json:"checks,omitempty"`
	FailedChecks     []string        `json:"failed_checks,omitempty"`
	VerificationNote string          `json:"verification_note,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// ReportStats summarises an audit run.
type ReportStats struct {
	TotalFindings    int            `json:"total_findings"`
	VerifiedFindings int            `json:"verified_findings"`
	RejectedFindings int            `json:"rejected_findings"`
	BySeverity       map[string]int `json:"by_severity"`
	ToolCalls        int            `json:"tool_calls,omitempty"`
	ToolErrors       int            `json:"tool_errors,omitempty"`
	CacheHits        int            `json:"cache_hits,omitempty"`
}

// Report is the final structured audit output.
type Report struct {
	AuditID     string      `json:"audit_id,omitempty"`
	Repository  string      `json:"repository"`
	Summary     string      `json:"summary"`
	Findings    []Finding   `json:"findings"`
	Rejected    []Finding   `json:"rejected_findings,omitempty"`
	Notes       []string    `json:"notes,omitempty"`
	GeneratedAt time.Time   `json:"generated_at"`
	Stats       ReportStats `json:"stats"`
}

// Session stores findings for a single audit run. All methods are safe for
// concurrent use because tools may run in parallel.
type Session struct {
	mu       sync.Mutex
	findings map[string]*Finding
	order    []string
	seq      int
	report   *Report
}

// NewSession creates an empty finding store.
func NewSession() *Session {
	return &Session{findings: map[string]*Finding{}}
}

// UpsertFinding records or updates a finding. If f.ID is non-empty and exists,
// the record is updated. Otherwise an existing record with the same
// (vuln_type, file, line, sink) key is updated, or a new one is created. The
// returned bool reports whether a new record was created.
func (s *Session) UpsertFinding(f Finding) (*Finding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	f.VulnType = strings.TrimSpace(f.VulnType)
	f.File = strings.TrimSpace(f.File)
	var target *Finding
	if f.ID != "" {
		if existing, ok := s.findings[f.ID]; ok {
			target = existing
		}
	}
	if target == nil {
		for _, id := range s.order {
			existing := s.findings[id]
			if existing.VulnType == f.VulnType && existing.File == f.File && existing.Line == f.Line && sameSink(existing.Sink, f.Sink) {
				target = existing
				break
			}
		}
	}
	if target == nil {
		s.seq++
		f.ID = fmt.Sprintf("F-%d", s.seq)
		f.CreatedAt = now
		f.UpdatedAt = now
		cp := f
		s.findings[f.ID] = &cp
		s.order = append(s.order, f.ID)
		out := cp
		return &out, true
	}
	existingID := target.ID
	createdAt := target.CreatedAt
	f.ID = existingID
	f.CreatedAt = createdAt
	f.UpdatedAt = now
	*target = f
	out := *target
	return &out, false
}

func sameSink(a, b *SourceSink) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.File == b.File && a.Line == b.Line
}

// GetFinding returns a copy of a finding by ID.
func (s *Session) GetFinding(id string) (Finding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[id]
	if !ok {
		return Finding{}, false
	}
	return *f, true
}

// ListFindings returns all findings ordered by ID sequence.
func (s *Session) ListFindings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, *s.findings[id])
	}
	return out
}

// VerifiedFindings returns findings whose verification passed, highest
// severity first.
func (s *Session) VerifiedFindings() []Finding {
	all := s.ListFindings()
	out := make([]Finding, 0, len(all))
	for _, f := range all {
		if f.Status == FindingVerified {
			out = append(out, f)
		}
	}
	rank := map[string]int{SeverityCritical: 0, SeverityHigh: 1, SeverityMedium: 2, SeverityLow: 3, SeverityInfo: 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

// RejectedFindings returns findings whose verification did not pass.
func (s *Session) RejectedFindings() []Finding {
	all := s.ListFindings()
	out := make([]Finding, 0)
	for _, f := range all {
		if f.Status != FindingVerified {
			out = append(out, f)
		}
	}
	return out
}

// SetReport stores the final report.
func (s *Session) SetReport(r *Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.report = r
}

// Report returns the stored report, if any.
func (s *Session) Report() *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.report
}

// BuildReport assembles a report from stored findings.
func (s *Session) BuildReport(auditID, repository, summary string) *Report {
	verified := s.VerifiedFindings()
	rejected := s.RejectedFindings()
	stats := ReportStats{
		TotalFindings:    len(verified) + len(rejected),
		VerifiedFindings: len(verified),
		RejectedFindings: len(rejected),
		BySeverity:       map[string]int{},
	}
	for _, f := range verified {
		stats.BySeverity[f.Severity]++
	}
	if summary == "" {
		summary = fmt.Sprintf("Audited %d candidate findings: %d verified, %d rejected.", stats.TotalFindings, stats.VerifiedFindings, stats.RejectedFindings)
	}
	return &Report{
		AuditID:     auditID,
		Repository:  repository,
		Summary:     summary,
		Findings:    verified,
		Rejected:    rejected,
		GeneratedAt: time.Now(),
		Stats:       stats,
	}
}
