// Package audit orchestrates a single white-box audit run: it prepares the
// repository, brings up Joern evidence, wires the tool executor into a
// trpc-agent-go LLM agent and drives the Plan -> Execute -> Observe -> Replan
// loop until the agent finalizes its structured report.
package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"trpc.group/trpc-go/trpc-agent-go/model"

	"prajnaeye-wbs/internal/config"
	"prajnaeye-wbs/internal/state"
	"prajnaeye-wbs/internal/tools"
)

// Status is the audit lifecycle state.
type Status string

// Audit lifecycle states.
const (
	StatusQueued    Status = "queued"
	StatusPreparing Status = "preparing"
	StatusAnalyzing Status = "analyzing"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// ModelFactory builds the LLM client used for an audit.
type ModelFactory func(cfg config.LLMConfig) (model.Model, error)

// Request starts a new audit.
type Request struct {
	Repo            string `json:"repo"`
	Branch          string `json:"branch,omitempty"`
	MaxToolCalls    int    `json:"max_tool_calls,omitempty"`
	MaxCallsPerTool int    `json:"max_calls_per_tool,omitempty"`
	Model           string `json:"model,omitempty"`
}

// Audit is the externally visible state of an audit run.
type Audit struct {
	ID              string         `json:"id"`
	RepoSource      string         `json:"repo_source"`
	Branch          string         `json:"branch,omitempty"`
	RepoName        string         `json:"repo_name,omitempty"`
	RepoRoot        string         `json:"repo_root,omitempty"`
	RepoFingerprint string         `json:"repo_fingerprint,omitempty"`
	Status          Status         `json:"status"`
	Stage           string         `json:"stage,omitempty"`
	Error           string         `json:"error,omitempty"`
	Notes           []string       `json:"notes,omitempty"`
	JoernAvailable  bool           `json:"joern_available"`
	Model           string         `json:"model,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	StartedAt       *time.Time     `json:"started_at,omitempty"`
	FinishedAt      *time.Time     `json:"finished_at,omitempty"`
	DurationMS      int64          `json:"duration_ms,omitempty"`
	FinalAnswer     string         `json:"final_answer,omitempty"`
	Report          *state.Report  `json:"report,omitempty"`
	ToolStats       map[string]any `json:"tool_stats,omitempty"`

	mu *sync.Mutex `json:"-"`
}

func (a *Audit) update(fn func(*Audit)) {
	if a.mu != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	fn(a)
}

// Snapshot returns a copy safe to serialize while the run is active. The copy
// carries no mutex, so it can be passed by value (JSON, channels, callers).
func (a *Audit) Snapshot() Audit {
	if a.mu != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	cp := *a
	cp.mu = nil
	cp.Notes = append([]string(nil), a.Notes...)
	return cp
}

// runState tracks one running audit inside the service.
type runState struct {
	audit        *Audit
	cancel       context.CancelFunc
	done         chan struct{}
	dir          string
	records      []tools.CallRecord
	recordsReady bool
	mu           sync.Mutex
}

func (r *runState) setRecords(recs []tools.CallRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = recs
	r.recordsReady = true
}

func (r *runState) getRecords() []tools.CallRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.records
}

// Service manages audits: start, query, wait and cancel.
type Service struct {
	cfg          config.Config
	logger       *slog.Logger
	modelFactory ModelFactory

	mu    sync.RWMutex
	runs  map[string]*runState
	order []string

	sem chan struct{}
}

// NewService creates an audit service. mf may be nil in tests that never run
// a real audit; Start fails with a clear error when no model factory exists.
func NewService(cfg config.Config, logger *slog.Logger, mf ModelFactory) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	conc := cfg.MaxConcurrentAudits
	if conc <= 0 {
		conc = 1
	}
	return &Service{
		cfg:          cfg,
		logger:       logger,
		modelFactory: mf,
		runs:         map[string]*runState{},
		sem:          make(chan struct{}, conc),
	}
}

func newAuditID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("audit-%d", time.Now().UnixNano())
	}
	return "audit-" + hex.EncodeToString(b[:])
}

// Start creates and launches a new audit run.
func (s *Service) Start(ctx context.Context, req Request) (Audit, error) {
	if req.Repo == "" {
		return Audit{}, fmt.Errorf("repo is required")
	}
	if s.modelFactory == nil {
		return Audit{}, fmt.Errorf("no model factory configured")
	}
	if err := s.cfg.EnsureDirs(); err != nil {
		return Audit{}, err
	}
	id := newAuditID()
	modelName := s.cfg.LLM.Model
	if req.Model != "" {
		modelName = req.Model
	}
	audit := &Audit{
		ID:         id,
		RepoSource: req.Repo,
		Branch:     req.Branch,
		Status:     StatusQueued,
		Stage:      "queued",
		Model:      modelName,
		CreatedAt:  time.Now(),
		mu:         &sync.Mutex{},
	}
	dir := filepath.Join(s.cfg.WorkspaceDir, "audits", id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Audit{}, fmt.Errorf("create audit dir: %w", err)
	}
	runCtx, cancel := context.WithTimeout(context.Background(), s.cfg.Agent.AuditTimeout)
	rs := &runState{audit: audit, cancel: cancel, done: make(chan struct{}), dir: dir}
	s.mu.Lock()
	s.runs[id] = rs
	s.order = append(s.order, id)
	s.mu.Unlock()
	s.persist(rs)
	go s.run(runCtx, rs, req)
	return audit.Snapshot(), nil
}

// persist writes the audit state to its workspace directory.
func (s *Service) persist(rs *runState) {
	snap := rs.audit.Snapshot()
	dir := rs.dir
	if dir == "" {
		dir = filepath.Join(s.cfg.WorkspaceDir, "audits", snap.ID)
	}
	_ = os.MkdirAll(dir, 0o755)
	if data, err := json.MarshalIndent(snap, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "audit.json"), data, 0o644)
	}
	if snap.Report != nil {
		if data, err := json.MarshalIndent(snap.Report, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "report.json"), data, 0o644)
		}
	}
}

// Get returns a snapshot of an audit.
func (s *Service) Get(id string) (Audit, bool) {
	s.mu.RLock()
	rs, ok := s.runs[id]
	s.mu.RUnlock()
	if !ok {
		return Audit{}, false
	}
	return rs.audit.Snapshot(), true
}

// List returns snapshots of all audits, oldest first.
func (s *Service) List() []Audit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Audit, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.runs[id].audit.Snapshot())
	}
	return out
}

// ToolCalls returns the recorded tool calls of an audit (nil until finished).
func (s *Service) ToolCalls(id string) ([]tools.CallRecord, bool) {
	s.mu.RLock()
	rs, ok := s.runs[id]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return rs.getRecords(), true
}

// Wait blocks until the audit completes or ctx is done.
func (s *Service) Wait(ctx context.Context, id string) (Audit, error) {
	s.mu.RLock()
	rs, ok := s.runs[id]
	s.mu.RUnlock()
	if !ok {
		return Audit{}, fmt.Errorf("audit %q not found", id)
	}
	select {
	case <-rs.done:
		return rs.audit.Snapshot(), nil
	case <-ctx.Done():
		return rs.audit.Snapshot(), ctx.Err()
	}
}

// Cancel requests cancellation of a running audit.
func (s *Service) Cancel(id string) bool {
	s.mu.RLock()
	rs, ok := s.runs[id]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	rs.cancel()
	return true
}
