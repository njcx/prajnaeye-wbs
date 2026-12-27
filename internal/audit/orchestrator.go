package audit

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"trpc.group/trpc-go/trpc-agent-go/agent/llmagent"
	"trpc.group/trpc-go/trpc-agent-go/model"
	"trpc.group/trpc-go/trpc-agent-go/runner"

	"prajnaeye-wbs/internal/joern"
	"prajnaeye-wbs/internal/repo"
	"prajnaeye-wbs/internal/state"
	"prajnaeye-wbs/internal/tools"
)

// run executes one audit end to end. It owns the lifecycle of the Joern
// client, tool executor, agent runner and the final report assembly.
func (s *Service) run(ctx context.Context, rs *runState, req Request) {
	audit := rs.audit
	defer func() {
		rs.cancel()
		close(rs.done)
	}()
	s.logger.Info("audit started", "audit_id", audit.ID, "repo", req.Repo)

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		s.finish(rs, StatusCancelled, "cancelled while queued", nil, nil)
		return
	}

	now := time.Now()
	audit.update(func(a *Audit) {
		a.Status = StatusPreparing
		a.Stage = "preparing repository"
		a.StartedAt = &now
	})
	s.persist(rs)

	// 1. Repository preparation (local directory or git clone).
	repCtx, repCancel := context.WithTimeout(ctx, 5*time.Minute)
	rep, err := repo.Prepare(repCtx, req.Repo, repo.PrepareOptions{
		WorkspaceDir: s.cfg.WorkspaceDir,
		Branch:       req.Branch,
		Timeout:      5 * time.Minute,
	})
	repCancel()
	if err != nil {
		s.finish(rs, StatusFailed, fmt.Sprintf("prepare repository: %v", err), nil, nil)
		return
	}
	audit.update(func(a *Audit) {
		a.RepoName = rep.Name
		a.RepoRoot = rep.Root
		a.RepoFingerprint = rep.Fingerprint
		a.Status = StatusAnalyzing
		a.Stage = "starting Joern analysis"
	})
	s.persist(rs)
	s.logger.Info("repository prepared", "audit_id", audit.ID, "root", rep.Root, "fingerprint", rep.Fingerprint, "cloned", rep.Cloned)

	// 2. Build the LLM client early so misconfiguration fails fast before the
	// expensive CPG build.
	llmCfg := s.cfg.LLM
	if req.Model != "" {
		llmCfg.Model = req.Model
	}
	m, err := s.modelFactory(llmCfg)
	if err != nil {
		s.finish(rs, StatusFailed, "create model: "+err.Error(), nil, nil)
		return
	}

	// 3. Joern CPG evidence. Failure degrades gracefully to text-only tools.
	var (
		jclient   *joern.Client
		evidence  *joern.Evidence
		joernOK   bool
		joernNote string
	)
	if s.cfg.Joern.Enabled() {
		jc, jerr := joern.NewClient(joern.ClientOptions{
			JoernHome:      s.cfg.Joern.Home,
			ServerURL:      s.cfg.Joern.ServerURL,
			Token:          s.cfg.Joern.AuthToken,
			CacheDir:       s.cfg.CacheDir,
			StartupTimeout: s.cfg.Joern.StartupTimeout,
			QueryTimeout:   s.cfg.Joern.QueryTimeout,
			BuildTimeout:   s.cfg.Joern.BuildTimeout,
			WorkDir:        rs.dir,
		})
		if jerr != nil {
			joernNote = jerr.Error()
		} else if cerr := jc.EnsureCPG(ctx, rep.Root, rep.Fingerprint); cerr != nil {
			joernNote = cerr.Error()
			jc.Close()
		} else {
			jclient = jc
			evidence = joern.NewEvidence(jc)
			joernOK = true
			joernNote = "available"
		}
	} else {
		joernNote = "Joern is not configured (set PRAJNAEYE_WBS_JOERN_HOME or PRAJNAEYE_WBS_JOERN_URL)"
	}
	if jclient != nil {
		defer jclient.Close()
	}
	audit.update(func(a *Audit) {
		a.JoernAvailable = joernOK
		if !joernOK {
			a.Notes = append(a.Notes, "Joern analysis unavailable: "+joernNote)
		}
		a.Stage = "running autonomous analysis"
	})
	s.persist(rs)
	s.logger.Info("joern status", "audit_id", audit.ID, "available", joernOK, "note", joernNote)
	// 3. Tool executor with validation, budget, timeout, cache and logging.
	sess := state.NewSession()
	reg, err := tools.RegisterAll()
	if err != nil {
		s.finish(rs, StatusFailed, "register tools: "+err.Error(), sess, nil)
		return
	}
	agentCfg := s.cfg.Agent
	if req.MaxToolCalls > 0 {
		agentCfg.MaxToolCalls = req.MaxToolCalls
	}
	if req.MaxCallsPerTool > 0 {
		agentCfg.MaxCallsPerTool = req.MaxCallsPerTool
	}
	env := &tools.Env{
		Repo: rep, Evidence: evidence, State: sess, AuditID: audit.ID,
		JoernOK: joernOK, MaxItems: agentCfg.MaxResultItems, MaxDepth: agentCfg.MaxCallPathDepth,
	}
	callLog, err := tools.NewCallLog(filepath.Join(rs.dir, "tool_calls.jsonl"))
	if err != nil {
		s.finish(rs, StatusFailed, "open tool log: "+err.Error(), sess, nil)
		return
	}
	defer callLog.Close()
	exec := tools.NewExecutor(reg, env, agentCfg, callLog, s.logger)
	defer func() { rs.setRecords(exec.Records()) }()

	// 5. Agent + runner using the model created above.
	genCfg := model.GenerationConfig{Stream: false}
	if llmCfg.Temperature > 0 {
		temp := llmCfg.Temperature
		genCfg.Temperature = &temp
	}
	if llmCfg.MaxTokens > 0 {
		mt := llmCfg.MaxTokens
		genCfg.MaxTokens = &mt
	}
	ag := llmagent.New("prajnaeye-wbs-auditor",
		llmagent.WithModel(m),
		llmagent.WithDescription("Autonomous white-box security audit agent"),
		llmagent.WithInstruction(systemPrompt),
		llmagent.WithGenerationConfig(genCfg),
		llmagent.WithTools(exec.AgentTools()),
		llmagent.WithMaxLLMCalls(agentCfg.MaxLLMIterations),
		llmagent.WithMaxToolIterations(agentCfg.MaxToolCalls+30),
		llmagent.WithToolIterationLimitFinalization("The tool iteration limit has been reached. Stop calling tools and write a concise final summary of what you verified and any limitations."),
	)
	r := runner.NewRunner("prajnaeye-wbs-audit", ag)
	defer func() {
		if cerr := r.Close(); cerr != nil {
			s.logger.Warn("runner close failed", "audit_id", audit.ID, "error", cerr)
		}
	}()

	taskMsg := buildTaskMessage(audit.ID, rep, joernOK, joernNote, agentCfg.MaxToolCalls, agentCfg.MaxCallsPerTool, rep.Inventory(250))
	eventChan, err := r.Run(ctx, "prajnaeye-wbs", audit.ID, model.NewUserMessage(taskMsg))
	if err != nil {
		s.finishWithExec(rs, StatusFailed, "run agent: "+err.Error(), sess, exec)
		return
	}
	var (
		finalAnswer string
		warnCount   int
	)
	for ev := range eventChan {
		if ev == nil {
			continue
		}
		if ev.Error != nil {
			if warnCount < 10 {
				warnCount++
				msg := fmt.Sprintf("agent event error: %s", ev.Error.Message)
				audit.update(func(a *Audit) { a.Notes = append(a.Notes, msg) })
			}
			s.logger.Warn("agent event error", "audit_id", audit.ID, "error", ev.Error.Message)
			continue
		}
		if ev.Response != nil && len(ev.Choices) > 0 {
			choice := ev.Choices[0]
			text := strings.TrimSpace(choice.Message.Content)
			if text == "" {
				text = strings.TrimSpace(choice.Delta.Content)
			}
			if text != "" {
				finalAnswer = text
			}
		}
	}
	audit.update(func(a *Audit) { a.FinalAnswer = finalAnswer })

	// 5. Finalize status and report.
	switch {
	case ctx.Err() == nil:
		s.finish(rs, StatusCompleted, "", sess, exec)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		s.finish(rs, StatusFailed, fmt.Sprintf("audit timed out after %s; partial results are reported", s.cfg.Agent.AuditTimeout), sess, exec)
	case errors.Is(ctx.Err(), context.Canceled):
		s.finish(rs, StatusCancelled, "audit cancelled by request; partial results are reported", sess, exec)
	default:
		s.finish(rs, StatusFailed, ctx.Err().Error(), sess, exec)
	}
	s.logger.Info("audit finished", "audit_id", audit.ID, "status", string(audit.Snapshot().Status))
}

// finishWithExec is finish with an executor (kept for readability at call sites).
func (s *Service) finishWithExec(rs *runState, status Status, errMsg string, sess *state.Session, exec *tools.Executor) {
	s.finish(rs, status, errMsg, sess, exec)
}

// finish records the terminal audit state, assembles the final report from the
// session's verified findings (falling back to the agent's final message as the
// summary) and persists artifacts.
func (s *Service) finish(rs *runState, status Status, errMsg string, sess *state.Session, exec *tools.Executor) {
	now := time.Now()
	snap := rs.audit.Snapshot()
	var report *state.Report
	if sess != nil {
		if stored := sess.Report(); stored != nil {
			// The agent finalized the report through submit_report.
			report = stored
		} else {
			summary := strings.TrimSpace(snap.FinalAnswer)
			if len(summary) > 2000 {
				summary = summary[:2000] + "..."
			}
			report = sess.BuildReport(snap.ID, snap.RepoName, summary)
		}
	} else {
		report = &state.Report{
			AuditID:     snap.ID,
			Repository:  snap.RepoName,
			Summary:     defaultSummary(status, errMsg),
			Findings:    []state.Finding{},
			GeneratedAt: now,
			Stats:       state.ReportStats{BySeverity: map[string]int{}},
		}
	}
	report.Notes = append(report.Notes, snap.Notes...)
	var toolStats map[string]any
	if exec != nil {
		toolStats = exec.Stats()
		if v, ok := toolStats["tool_calls"].(int); ok {
			report.Stats.ToolCalls = v
		}
		if v, ok := toolStats["tool_errors"].(int); ok {
			report.Stats.ToolErrors = v
		}
		if v, ok := toolStats["cache_hits"].(int); ok {
			report.Stats.CacheHits = v
		}
	}
	started := snap.StartedAt
	rs.audit.update(func(a *Audit) {
		a.Status = status
		a.Error = errMsg
		a.FinishedAt = &now
		if started != nil {
			a.DurationMS = now.Sub(*started).Milliseconds()
		}
		a.Report = report
		a.ToolStats = toolStats
		if a.FinalAnswer == "" {
			a.FinalAnswer = report.Summary
		}
		switch status {
		case StatusCompleted:
			a.Stage = "completed"
		case StatusFailed:
			a.Stage = "failed"
		case StatusCancelled:
			a.Stage = "cancelled"
		}
	})
	s.persist(rs)
}

func defaultSummary(status Status, errMsg string) string {
	if errMsg != "" {
		return fmt.Sprintf("Audit ended with status %s: %s", status, errMsg)
	}
	return fmt.Sprintf("Audit ended with status %s without an agent summary.", status)
}
