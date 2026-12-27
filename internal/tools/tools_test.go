package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"prajnaeye-wbs/internal/config"
	"prajnaeye-wbs/internal/repo"
	"prajnaeye-wbs/internal/state"
)

func testConfig() config.AgentConfig {
	return config.AgentConfig{
		MaxToolCalls:      100,
		MaxCallsPerTool:   100,
		ToolTimeout:       2 * time.Second,
		MaxResultBytes:    60_000,
		MaxResultItems:    50,
		MaxCallPathDepth:  5,
		ToolCacheEnabled:  true,
		ToolCacheMaxItems: 256,
	}
}

func newExec(t *testing.T, reg *Registry, env *Env, mutate func(*config.AgentConfig)) (*Executor, *CallLog) {
	t.Helper()
	cfg := testConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	log, err := NewCallLog("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	if env.State == nil {
		env.State = state.NewSession()
	}
	return NewExecutor(reg, env, cfg, log, nil), log
}

func echoSpec(counter *int32, cacheable bool, timeout time.Duration) *Spec {
	return &Spec{
		Name:        "echo",
		Group:       GroupRepository,
		Description: "Echo tool for tests",
		Cacheable:   cacheable,
		Timeout:     timeout,
		InputSchema: Obj([]string{"msg"}, map[string]*toolSchemaT{
			"msg": Str("message to echo"),
			"n":   Int("optional number"),
		}),
		Handler: func(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
			atomic.AddInt32(counter, 1)
			var req struct {
				Msg string `json:"msg"`
				N   int    `json:"n"`
			}
			if err := json.Unmarshal(args, &req); err != nil {
				return nil, err
			}
			return map[string]any{"echo": req.Msg, "n": req.N}, nil
		},
	}
}

func TestRegisterAllTools(t *testing.T) {
	reg, err := RegisterAll()
	if err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	expected := []string{
		"list_files", "read_file", "search_code",
		"find_symbol", "get_function", "find_references",
		"get_callers", "get_callees", "get_call_path",
		"trace_variable", "trace_dataflow", "get_data_dependencies",
		"get_class_context", "get_module_context", "get_imports",
		"validate_path", "inspect_security_control", "verify_finding",
		"submit_report",
	}
	if len(reg.List()) != len(expected) {
		t.Fatalf("registered %d tools, want %d", len(reg.List()), len(expected))
	}
	for _, name := range expected {
		spec, ok := reg.Get(name)
		if !ok {
			t.Errorf("tool %q missing", name)
			continue
		}
		if spec.InputSchema == nil || spec.InputSchema.Type != "object" {
			t.Errorf("tool %q has invalid schema", name)
		}
		if spec.Description == "" {
			t.Errorf("tool %q has no description", name)
		}
	}
	if _, ok := reg.Get("shell"); ok {
		t.Errorf("shell tool must never be registered")
	}
}

func TestExecutorValidationAndUnknownTool(t *testing.T) {
	reg := NewRegistry()
	var n int32
	if err := reg.Register(echoSpec(&n, true, 0)); err != nil {
		t.Fatal(err)
	}
	ex, _ := newExec(t, reg, &Env{}, nil)
	ctx := context.Background()

	if _, err := ex.Execute(ctx, "nope", json.RawMessage(`{}`)); err == nil || AsToolError(err).Code != CodeUnknownTool {
		t.Errorf("unknown tool err = %v", err)
	}
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{}`)); err == nil || AsToolError(err).Code != CodeInvalidArguments {
		t.Errorf("missing required arg err = %v", err)
	}
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg": 5}`)); err == nil || AsToolError(err).Code != CodeInvalidArguments {
		t.Errorf("wrong type err = %v", err)
	}
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"a","bogus":1}`)); err == nil || AsToolError(err).Code != CodeInvalidArguments {
		t.Errorf("unknown property should be rejected, err = %v", err)
	}
	res, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"hello","n":3}`))
	if err != nil {
		t.Fatalf("valid call failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(res.(json.RawMessage), &out); err != nil || out["echo"] != "hello" {
		t.Errorf("unexpected result: %v (%v)", out, err)
	}
	recs := ex.Records()
	if len(recs) != 4 || recs[0].Status != "error" || recs[3].Status != "ok" {
		t.Errorf("unexpected call log: %+v", recs)
	}
}
func TestBudgetEnforcement(t *testing.T) {
	reg := NewRegistry()
	var n int32
	_ = reg.Register(echoSpec(&n, false, 0))
	_ = reg.Register(&Spec{
		Name: "other", Group: GroupRepository, Description: "other",
		InputSchema: Obj(nil, nil),
		Handler: func(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	})
	ex, _ := newExec(t, reg, &Env{}, func(c *config.AgentConfig) {
		c.MaxToolCalls = 2
		c.MaxCallsPerTool = 1
	})
	ctx := context.Background()
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"1"}`)); err != nil {
		t.Fatalf("first call: %v", err)
	}
	_, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"2"}`))
	if err == nil || AsToolError(err).Code != CodeBudgetExceeded {
		t.Fatalf("expected per-tool budget error, got %v", err)
	}
	if _, err = ex.Execute(ctx, "other", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("other tool should still be allowed: %v", err)
	}
	_, err = ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"3"}`))
	if err == nil || AsToolError(err).Code != CodeBudgetExceeded {
		t.Fatalf("expected total budget error, got %v", err)
	}
	stats := ex.Stats()
	if stats["tool_calls"] != 4 {
		t.Errorf("unexpected stats: %+v", stats)
	}
}

func TestCacheHits(t *testing.T) {
	reg := NewRegistry()
	var n int32
	_ = reg.Register(echoSpec(&n, true, 0))
	ex, _ := newExec(t, reg, &Env{}, nil)
	ctx := context.Background()
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"a","n":1}`)); err != nil {
		t.Fatal(err)
	}
	// Argument key order differs: canonical key must still hit the cache.
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"n":1,"msg":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&n) != 1 {
		t.Errorf("handler ran %d times, want 1 (cache miss)", n)
	}
	if ex.Cache().Hits() != 1 {
		t.Errorf("cache hits = %d, want 1", ex.Cache().Hits())
	}
	if _, err := ex.Execute(ctx, "echo", json.RawMessage(`{"msg":"b"}`)); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&n) != 2 {
		t.Errorf("handler ran %d times, want 2", n)
	}
	if len(ex.Records()) != 3 || !ex.Records()[1].CacheHit {
		t.Errorf("expected cache hit in log: %+v", ex.Records())
	}
}

func TestTimeoutPanicAndCancellation(t *testing.T) {
	reg := NewRegistry()
	_ = reg.Register(&Spec{
		Name: "slow", Group: GroupRepository, Description: "slow tool",
		InputSchema: Obj(nil, nil), Timeout: 40 * time.Millisecond,
		Handler: func(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
			select {
			case <-time.After(500 * time.Millisecond):
				return "done", nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	_ = reg.Register(&Spec{
		Name: "boom", Group: GroupRepository, Description: "panicking tool",
		InputSchema: Obj(nil, nil),
		Handler:     func(ctx context.Context, args json.RawMessage, env *Env) (any, error) { panic("boom") },
	})
	_ = reg.Register(&Spec{
		Name: "hang", Group: GroupRepository, Description: "hang tool",
		InputSchema: Obj(nil, nil),
		Handler: func(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
			return nil, ctx.Err()
		},
	})
	ex, _ := newExec(t, reg, &Env{}, nil)
	ctx := context.Background()
	if _, err := ex.Execute(ctx, "slow", nil); err == nil || AsToolError(err).Code != CodeTimeout {
		t.Errorf("expected timeout error, got %v", err)
	}
	if _, err := ex.Execute(ctx, "boom", nil); err == nil || AsToolError(err).Code != CodeExecutionError {
		t.Errorf("expected panic recovery error, got %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ex.Execute(cctx, "hang", nil); err == nil || AsToolError(err).Code != CodeCancelled {
		t.Errorf("expected cancelled error, got %v", err)
	}
}

func TestAgentToolConvertsErrorsToResults(t *testing.T) {
	reg := NewRegistry()
	var n int32
	_ = reg.Register(echoSpec(&n, false, 0))
	ex, _ := newExec(t, reg, &Env{}, nil)
	spec, _ := reg.Get("echo")
	at := NewAgentTool(spec, ex)
	if at.Declaration().Name != "echo" || at.Declaration().InputSchema == nil {
		t.Errorf("bad declaration: %+v", at.Declaration())
	}
	res, err := at.Call(context.Background(), []byte(`{"msg":123}`))
	if err != nil {
		t.Fatalf("agent tool must not return Go error for validation failure: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok || m["ok"] != false {
		t.Fatalf("expected ok=false result, got %+v", res)
	}
	if !at.IsConcurrencySafe() || !at.ToolMetadata().ReadOnly {
		t.Errorf("unexpected metadata")
	}
}
func TestRepositoryToolsThroughExecutor(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "vulnapp"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "main.go")); err != nil {
		t.Skip("testdata/vulnapp not available")
	}
	r, err := repo.Prepare(context.Background(), root, repo.PrepareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := RegisterAll()
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Repo: r, AuditID: "test-audit", JoernOK: false, MaxItems: 100, MaxDepth: 5}
	ex, _ := newExec(t, reg, env, nil)
	ctx := context.Background()

	res, err := ex.Execute(ctx, "list_files", json.RawMessage(`{"glob":"**/*.go"}`))
	if err != nil {
		t.Fatalf("list_files: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), "internal/handler/user.go") {
		t.Errorf("list_files result missing expected file: %s", res)
	}
	res, err = ex.Execute(ctx, "read_file", json.RawMessage(`{"file":"internal/handler/user.go","start_line":13,"end_line":15}`))
	if err != nil {
		t.Fatalf("read_file: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), "service.GetUserByID") {
		t.Errorf("read_file result unexpected: %s", res)
	}
	res, err = ex.Execute(ctx, "search_code", json.RawMessage(`{"query":"db.Query","file_glob":"*.go"}`))
	if err != nil {
		t.Fatalf("search_code: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), "internal/store/user.go") {
		t.Errorf("search_code result unexpected: %s", res)
	}
	res, err = ex.Execute(ctx, "get_imports", json.RawMessage(`{"file":"internal/service/user.go"}`))
	if err != nil {
		t.Fatalf("get_imports: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), "example.com/vulnapp/internal/store") {
		t.Errorf("get_imports result unexpected: %s", res)
	}
	res, err = ex.Execute(ctx, "get_module_context", json.RawMessage(`{"path":"internal/service"}`))
	if err != nil {
		t.Fatalf("get_module_context: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), `"package":"service"`) || !strings.Contains(string(res.(json.RawMessage)), "example.com/vulnapp/internal/store") {
		t.Errorf("module context missing basic facts: %s", res)
	}
	// Joern-backed tools must return a structured joern_unavailable error.
	_, err = ex.Execute(ctx, "find_symbol", json.RawMessage(`{"name":"GetUser"}`))
	if err == nil || AsToolError(err).Code != CodeJoernUnavailable {
		t.Errorf("expected joern_unavailable, got %v", err)
	}
	// Path traversal through the tool must be rejected.
	_, err = ex.Execute(ctx, "read_file", json.RawMessage(`{"file":"../../etc/passwd"}`))
	if err == nil {
		t.Errorf("expected path traversal rejection")
	}
}

func TestVerifyFindingRejectsUnverifiedEvidence(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("..", "..", "testdata", "vulnapp"))
	if _, err := os.Stat(filepath.Join(root, "main.go")); err != nil {
		t.Skip("testdata/vulnapp not available")
	}
	r, err := repo.Prepare(context.Background(), root, repo.PrepareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := RegisterAll()
	if err != nil {
		t.Fatal(err)
	}
	// Without Joern evidence, verification must reject (can't fabricate evidence).
	env := &Env{Repo: r, AuditID: "test-audit", JoernOK: false, MaxItems: 100}
	ex, _ := newExec(t, reg, env, nil)
	args := `{
		"title":"SQL injection in GetUserByID",
		"vuln_type":"sql_injection",
		"severity":"high",
		"file":"internal/store/user.go",
		"line":10,
		"function":"FindUser",
		"source":{"file":"internal/handler/user.go","line":14,"function":"GetUser","variable":"id"},
		"sink":{"file":"internal/store/user.go","line":10,"function":"FindUser","variable":"Query","kind":"call"},
		"call_chain":[{"function":"GetUser"},{"function":"GetUserByID"},{"function":"FindUser"}],
		"evidence":["id flows to db.Query(query)"],
		"reasoning":"The id query parameter is concatenated into SQL and executed without parameterization."
	}`
	res, err := ex.Execute(ctx(), "verify_finding", json.RawMessage(args))
	if err != nil {
		t.Fatalf("verify_finding: %v", err)
	}
	var out verifyFindingResult
	if err := json.Unmarshal(res.(json.RawMessage), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != state.FindingRejected || out.FindingID == "" {
		t.Fatalf("expected rejected finding, got %+v", out)
	}
	hasFailed := false
	for _, f := range out.FailedChecks {
		if f == "cpg_available" || f == "call_chain" {
			hasFailed = true
		}
	}
	if !hasFailed {
		t.Errorf("expected cpg/call_chain failure, got %+v", out.FailedChecks)
	}
	findings := env.State.ListFindings()
	if len(findings) != 1 || findings[0].Status != state.FindingRejected {
		t.Errorf("finding not stored as rejected: %+v", findings)
	}
	// submit_report with an unverified finding id must fail with invalid_arguments.
	_, err = ex.Execute(ctx(), "submit_report", json.RawMessage(`{"summary":"Audit finished with no verified findings at all.","finding_ids":["F-1"]}`))
	if err == nil || AsToolError(err).Code != CodeInvalidArguments {
		t.Errorf("expected invalid_arguments for unverified finding id, got %v", err)
	}
	// A report without finding_ids succeeds and includes zero verified findings.
	res, err = ex.Execute(ctx(), "submit_report", json.RawMessage(`{"summary":"Audit finished; no verified findings were recorded."}`))
	if err != nil {
		t.Fatalf("submit_report: %v", err)
	}
	if !strings.Contains(string(res.(json.RawMessage)), `"ok":true`) {
		t.Errorf("unexpected submit_report result: %s", res)
	}
	if rep := env.State.Report(); rep == nil || len(rep.Findings) != 0 || len(rep.Rejected) != 1 {
		t.Errorf("unexpected stored report: %+v", rep)
	}
}

func ctx() context.Context { return context.Background() }
