package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"trpc.group/trpc-go/trpc-agent-go/model"

	"prajnaeye-wbs/internal/config"
)

// scriptedStep is one model turn: either tool calls or a final text answer.
type scriptedStep struct {
	calls []model.ToolCall
	text  string
}

// scriptedModel is a deterministic stand-in for an LLM: it replays a fixed
// sequence of tool calls and a final answer so the full agent loop (runner,
// tool execution, verification, reporting) can be tested without network LLM.
type scriptedModel struct {
	mu         sync.Mutex
	steps      []scriptedStep
	idx        int
	modelTurns int
	toolNames  []string
}

func call(id, name, args string) model.ToolCall {
	return model.ToolCall{
		ID:   id,
		Type: "function",
		Function: model.FunctionDefinitionParam{
			Name:      name,
			Arguments: []byte(args),
		},
	}
}

func (m *scriptedModel) GenerateContent(ctx context.Context, req *model.Request) (<-chan *model.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.modelTurns++
	if len(m.toolNames) == 0 {
		for name := range req.Tools {
			m.toolNames = append(m.toolNames, name)
		}
	}
	var step scriptedStep
	if m.idx < len(m.steps) {
		step = m.steps[m.idx]
		m.idx++
	} else {
		step = scriptedStep{text: "Audit complete."}
	}
	ch := make(chan *model.Response, 1)
	now := time.Now()
	if len(step.calls) > 0 {
		finish := "tool_calls"
		ch <- &model.Response{
			ID:        fmt.Sprintf("scripted-%d", m.modelTurns),
			Object:    model.ObjectTypeChatCompletion,
			Created:   now.Unix(),
			Model:     "scripted-model",
			Timestamp: now,
			Done:      false,
			Choices: []model.Choice{{
				Index:        0,
				Message:      model.Message{Role: model.RoleAssistant, Content: "planned tool calls", ToolCalls: step.calls},
				FinishReason: &finish,
			}},
		}
	} else {
		finish := "stop"
		ch <- &model.Response{
			ID:        fmt.Sprintf("scripted-%d", m.modelTurns),
			Object:    model.ObjectTypeChatCompletion,
			Created:   now.Unix(),
			Model:     "scripted-model",
			Timestamp: now,
			Done:      true,
			Choices: []model.Choice{{
				Index:        0,
				Message:      model.NewAssistantMessage(step.text),
				FinishReason: &finish,
			}},
		}
	}
	close(ch)
	return ch, nil
}

func (m *scriptedModel) Info() model.Info { return model.Info{Name: "scripted-model"} }

func vulnappRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "vulnapp"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "main.go")); err != nil {
		t.Skip("testdata/vulnapp not available")
	}
	return root
}

func joernHomeForTest() string {
	if h := os.Getenv("PRAJNAEYE_WBS_JOERN_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	for _, c := range []string{filepath.Join(home, "joern-cli"), filepath.Join(home, "joern")} {
		if _, err := os.Stat(filepath.Join(c, "bin", "repl-bridge")); err == nil {
			return c
		}
	}
	return ""
}

func testAuditConfig(t *testing.T, joernHome string) config.Config {
	t.Helper()
	ws := t.TempDir()
	cfg := config.Config{
		WorkspaceDir:        ws,
		CacheDir:            filepath.Join(ws, "cache"),
		MaxConcurrentAudits: 1,
		Joern: config.JoernConfig{
			Home:           joernHome,
			StartupTimeout: 150 * time.Second,
			QueryTimeout:   120 * time.Second,
			BuildTimeout:   5 * time.Minute,
		},
		LLM: config.LLMConfig{Model: "scripted-model", APIKey: "test-key"},
		Agent: config.AgentConfig{
			MaxToolCalls:      60,
			MaxCallsPerTool:   30,
			ToolTimeout:       120 * time.Second,
			AuditTimeout:      10 * time.Minute,
			MaxResultBytes:    200_000,
			MaxResultItems:    100,
			MaxFindings:       50,
			MaxCallPathDepth:  5,
			MaxLLMIterations:  100,
			ToolCacheEnabled:  true,
			ToolCacheMaxItems: 512,
		},
	}
	return cfg
}
func TestAuditEndToEndWithScriptedModel(t *testing.T) {
	joernHome := joernHomeForTest()
	if joernHome == "" {
		t.Skip("joern distribution not found (set PRAJNAEYE_WBS_JOERN_HOME)")
	}
	root := vulnappRoot(t)
	cfg := testAuditConfig(t, joernHome)
	script := &scriptedModel{steps: []scriptedStep{
		{calls: []model.ToolCall{call("c1", "list_files", `{"glob":"**/*.go","limit":50}`)}},
		{calls: []model.ToolCall{call("c2", "search_code", `{"query":"HandleFunc","file_glob":"*.go"}`)}},
		{calls: []model.ToolCall{call("c3", "get_function", `{"name":"GetUser","file":"internal/handler/user.go"}`)}},
		{calls: []model.ToolCall{call("c4", "get_function", `{"name":"GetUserByID","file":"internal/service/user.go"}`)}},
		{calls: []model.ToolCall{call("c5", "get_function", `{"name":"FindUser","file":"internal/store/user.go"}`)}},
		{calls: []model.ToolCall{call("c6", "get_call_path", `{"from":"GetUser","to":"FindUser","from_file":"internal/handler/user.go"}`)}},
		{calls: []model.ToolCall{call("c7", "trace_dataflow", `{"source":{"file":"internal/handler/user.go","line":14,"function":"GetUser","name":"id","kind":"identifier"},"sink":{"file":"internal/store/user.go","line":10,"function":"FindUser","name":"Query","kind":"call"}}`)}},
		{calls: []model.ToolCall{call("c8", "validate_path", `{"source":{"file":"internal/handler/user.go","line":14,"function":"GetUser","name":"id","kind":"identifier"},"sink":{"file":"internal/store/user.go","line":10,"function":"FindUser","name":"Query","kind":"call"},"expected_chain":[{"function":"GetUser","file":"internal/handler/user.go"},{"function":"GetUserByID","file":"internal/service/user.go"},{"function":"FindUser","file":"internal/store/user.go"}]}`)}},
		{calls: []model.ToolCall{call("c9", "inspect_security_control", `{"file":"internal/store/user.go","line":10,"function":"FindUser","candidate_controls":["sanitize","escape","prepare"]}`)}},
		{calls: []model.ToolCall{call("c10", "verify_finding", `{"title":"SQL injection in user lookup via concatenated id parameter","vuln_type":"sql_injection","severity":"high","cwe":"CWE-89","file":"internal/store/user.go","line":10,"function":"FindUser","source":{"file":"internal/handler/user.go","line":14,"function":"GetUser","variable":"id","kind":"identifier"},"sink":{"file":"internal/store/user.go","line":10,"function":"FindUser","variable":"Query","kind":"call"},"call_chain":[{"function":"GetUser","file":"internal/handler/user.go"},{"function":"GetUserByID","file":"internal/service/user.go"},{"function":"FindUser","file":"internal/store/user.go"}],"evidence":["internal/handler/user.go:14 id := r.URL.Query().Get(\"id\") reads the id query parameter","internal/service/user.go:8 concatenates id into the SQL string","internal/store/user.go:10 executes db.Query(query) with the concatenated string","Joern data-flow path connects the id identifier to the db.Query call"],"reasoning":"The id query parameter flows from the HTTP handler through the service into db.Query via string concatenation and is never parameterized or sanitized, so an attacker controls the SQL text."}`)}},
		{calls: []model.ToolCall{call("c11", "submit_report", `{"summary":"Audited the vulnapp service end to end. Confirmed SQL injection in the /user lookup: the id query parameter reaches db.Query via string concatenation. The /user-safe endpoint uses a parameterized query and was not flagged.","notes":["Static analysis only; no runtime verification."]}`)}},
		{text: "Audit finished: 1 verified SQL injection finding."},
	}}
	svc := NewService(cfg, nil, func(llm config.LLMConfig) (model.Model, error) { return script, nil })
	started, err := svc.Start(context.Background(), Request{Repo: root})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	final, err := svc.Wait(ctx, started.ID)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if final.Status != StatusCompleted {
		t.Fatalf("audit status = %s (error=%q, notes=%v)", final.Status, final.Error, final.Notes)
	}
	if !final.JoernAvailable {
		t.Fatalf("expected Joern to be available; notes=%v", final.Notes)
	}
	if final.Report == nil {
		t.Fatalf("audit report is nil")
	}
	rep := final.Report
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 verified finding, got %d (rejected=%d)", len(rep.Findings), len(rep.Rejected))
	}
	f := rep.Findings[0]
	if f.Status != "verified" || f.VulnType != "sql_injection" || f.Severity != "high" {
		t.Errorf("unexpected finding: %+v", f)
	}
	if f.File != "internal/store/user.go" || f.Line != 10 {
		t.Errorf("unexpected finding location: %s:%d", f.File, f.Line)
	}
	if len(f.CallChain) != 3 {
		t.Errorf("expected 3 call-chain hops, got %+v", f.CallChain)
	}
	if f.Source == nil || f.Source.File != "internal/handler/user.go" {
		t.Errorf("source not recorded: %+v", f.Source)
	}
	if len(f.FailedChecks) != 0 {
		t.Errorf("finding has failed checks: %v", f.FailedChecks)
	}
	for _, c := range f.Checks {
		if !c.Passed {
			t.Errorf("check %s failed: %s", c.Name, c.Detail)
		}
	}
	if f.Reasoning == "" || len(f.Evidence) == 0 {
		t.Errorf("missing reasoning/evidence: %+v", f)
	}
	if rep.Stats.ToolCalls < 11 {
		t.Errorf("expected at least 11 tool calls, got %d", rep.Stats.ToolCalls)
	}
	if len(rep.Notes) == 0 || rep.Notes[0] != "Static analysis only; no runtime verification." {
		t.Errorf("report notes not preserved: %v", rep.Notes)
	}
	if final.FinalAnswer != "Audit finished: 1 verified SQL injection finding." {
		t.Errorf("unexpected final answer: %q", final.FinalAnswer)
	}
	if len(script.toolNames) < 19 {
		t.Errorf("expected 19 tools exposed to the model, got %d", len(script.toolNames))
	}
	for _, name := range script.toolNames {
		if name == "shell" || name == "bash" || name == "exec" {
			t.Errorf("forbidden tool exposed: %s", name)
		}
	}
	records, ok := svc.ToolCalls(started.ID)
	if !ok || len(records) < 11 {
		t.Fatalf("tool call records missing: ok=%v len=%d", ok, len(records))
	}
	for _, r := range records {
		if r.Status != "ok" {
			t.Errorf("tool call failed: %s code=%s err=%s", r.Tool, r.ErrorCode, r.Error)
		}
	}
	dir := filepath.Join(cfg.WorkspaceDir, "audits", started.ID)
	for _, name := range []string{"audit.json", "report.json", "tool_calls.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("artifact %s missing: %v", name, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Errorf("report.json is not valid JSON: %v", err)
	}
}
