package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trpc.group/trpc-go/trpc-agent-go/model"

	"prajnaeye-wbs/internal/audit"
	"prajnaeye-wbs/internal/config"
)

// immediateModel returns a final answer without calling any tool.
type immediateModel struct{}

func (immediateModel) GenerateContent(ctx context.Context, req *model.Request) (<-chan *model.Response, error) {
	ch := make(chan *model.Response, 1)
	finish := "stop"
	now := time.Now()
	ch <- &model.Response{
		ID: "immediate-1", Object: model.ObjectTypeChatCompletion, Created: now.Unix(),
		Model: "immediate-model", Timestamp: now, Done: true,
		Choices: []model.Choice{{
			Index: 0, Message: model.NewAssistantMessage("No issues found in this tiny test repo."), FinishReason: &finish,
		}},
	}
	close(ch)
	return ch, nil
}

func (immediateModel) Info() model.Info { return model.Info{Name: "immediate-model"} }

func newTestServer(t *testing.T) (*Server, config.Config, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	cfg := config.Config{
		ListenAddr:          "127.0.0.1:0",
		WorkspaceDir:        ws,
		CacheDir:            filepath.Join(ws, "cache"),
		MaxConcurrentAudits: 1,
		Joern:               config.JoernConfig{}, // disabled -> text-only, fast
		LLM:                 config.LLMConfig{Model: "immediate-model", APIKey: "k"},
		Agent: config.AgentConfig{
			MaxToolCalls: 10, MaxCallsPerTool: 5, ToolTimeout: 5 * time.Second, AuditTimeout: 30 * time.Second,
			MaxResultBytes: 10000, MaxResultItems: 20, MaxFindings: 10, MaxCallPathDepth: 3, MaxLLMIterations: 10,
			ToolCacheEnabled: true, ToolCacheMaxItems: 16,
		},
	}
	svc := audit.NewService(cfg, nil, func(llm config.LLMConfig) (model.Model, error) { return immediateModel{}, nil })
	return New(cfg, svc, nil), cfg, root
}

func doRequest(t *testing.T, s *Server, method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Engine().ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestHealthAndErrors(t *testing.T) {
	s, _, _ := newTestServer(t)
	w, out := doRequest(t, s, http.MethodGet, "/healthz", nil)
	if w.Code != http.StatusOK || out["status"] != "ok" || out["joern_enabled"] != false {
		t.Fatalf("healthz: %d %v", w.Code, out)
	}
	w, out = doRequest(t, s, http.MethodPost, "/api/v1/audits", map[string]any{})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing repo, got %d %v", w.Code, out)
	}
	w, _ = doRequest(t, s, http.MethodGet, "/api/v1/audits/does-not-exist", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	w, _ = doRequest(t, s, http.MethodGet, "/nope", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for unknown route, got %d", w.Code)
	}
	w, _ = doRequest(t, s, http.MethodPost, "/api/v1/audits/does-not-exist/cancel", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 cancelling unknown audit, got %d", w.Code)
	}
}

func TestAuditAPIRoundTrip(t *testing.T) {
	s, _, root := newTestServer(t)
	w, out := doRequest(t, s, http.MethodPost, "/api/v1/audits", map[string]any{"repo": root})
	if w.Code != http.StatusAccepted {
		t.Fatalf("create audit: %d %v", w.Code, out)
	}
	id, _ := out["audit_id"].(string)
	if id == "" {
		t.Fatalf("missing audit_id: %v", out)
	}
	deadline := time.Now().Add(20 * time.Second)
	var status string
	for time.Now().Before(deadline) {
		w, body := doRequest(t, s, http.MethodGet, "/api/v1/audits/"+id, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("get audit: %d", w.Code)
		}
		status, _ = body["status"].(string)
		if status == string(audit.StatusCompleted) || status == string(audit.StatusFailed) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status != string(audit.StatusCompleted) {
		t.Fatalf("audit did not complete: status=%s", status)
	}
	w, report := doRequest(t, s, http.MethodGet, "/api/v1/audits/"+id+"/report", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get report: %d", w.Code)
	}
	if report["repository"] != filepath.Base(root) {
		t.Errorf("unexpected report repository: %v", report["repository"])
	}
	if report["summary"] == "" {
		t.Errorf("report summary empty")
	}
	w, calls := doRequest(t, s, http.MethodGet, "/api/v1/audits/"+id+"/tool-calls", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("tool-calls: %d", w.Code)
	}
	if calls["count"] == nil {
		t.Errorf("missing tool call count: %v", calls)
	}
	w, list := doRequest(t, s, http.MethodGet, "/api/v1/audits", nil)
	if w.Code != http.StatusOK || list["count"].(float64) != 1 {
		t.Errorf("list audits: %d %v", w.Code, list)
	}
	dir := filepath.Join(s.cfg.WorkspaceDir, "audits", id)
	for _, name := range []string{"audit.json", "report.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing artifact %s: %v", name, err)
		}
	}
	w, _ = doRequest(t, s, http.MethodGet, "/api/v1/audits/nope/report", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
	w, out2 := doRequest(t, s, http.MethodPost, "/api/v1/audits", map[string]any{"repo": root})
	if w.Code != http.StatusAccepted {
		t.Fatalf("second audit start failed: %d %v", w.Code, out2)
	}
	if id2, _ := out2["audit_id"].(string); id2 == "" || id2 == id {
		t.Errorf("second audit id invalid: %v", out2)
	}
}
