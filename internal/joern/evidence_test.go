package joern

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"prajnaeye-wbs/internal/repo"
)

var (
	setupOnce sync.Once
	setupEv   *Evidence
	setupCli  *Client
	setupErr  error
	setupRoot string
	setupSkip string
)

func testJoernHome() string {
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

func evidenceForTest(t *testing.T) (*Evidence, *Client) {
	t.Helper()
	setupOnce.Do(func() {
		home := testJoernHome()
		if home == "" {
			setupSkip = "joern distribution not found (set PRAJNAEYE_WBS_JOERN_HOME)"
			return
		}
		root, err := filepath.Abs(filepath.Join("..", "..", "testdata", "vulnapp"))
		if err != nil {
			setupErr = err
			return
		}
		setupRoot = root
		tmp, err := os.MkdirTemp("", "prajnaeye-wbs-joern-test-*")
		if err != nil {
			setupErr = err
			return
		}
		cli, err := NewClient(ClientOptions{
			JoernHome:      home,
			CacheDir:       filepath.Join(tmp, "cache"),
			WorkDir:        filepath.Join(tmp, "work"),
			StartupTimeout: 150 * time.Second,
			QueryTimeout:   120 * time.Second,
			BuildTimeout:   5 * time.Minute,
		})
		if err != nil {
			setupErr = err
			return
		}
		r := &repo.Repo{Root: root, Name: "vulnapp", Fingerprint: "vulnapp-test-" + filepath.Base(tmp)}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := cli.EnsureCPG(ctx, r.Root, r.Fingerprint); err != nil {
			setupErr = err
			cli.Close()
			return
		}
		setupCli = cli
		setupEv = NewEvidence(cli)
	})
	if setupSkip != "" {
		t.Skip(setupSkip)
	}
	if setupErr != nil {
		t.Fatalf("joern test setup failed: %v", setupErr)
	}
	return setupEv, setupCli
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestEvidenceSymbols(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	syms, err := ev.Symbols(ctx, "GetUser", "function", "", false, 20)
	if err != nil {
		t.Fatalf("Symbols: %v", err)
	}
	names := map[string]Symbol{}
	for _, s := range syms {
		names[s.Name] = s
	}
	for _, want := range []string{"GetUser", "GetUserSafe", "GetUserByID", "GetUserByIDSafe"} {
		if _, ok := names[want]; !ok {
			t.Errorf("expected symbol %q in %v", want, keysOf(names))
		}
	}
	exact, err := ev.Symbols(ctx, "GetUserByID", "function", "", true, 10)
	if err != nil {
		t.Fatalf("Symbols exact: %v", err)
	}
	if len(exact) != 1 || exact[0].Name != "GetUserByID" {
		t.Fatalf("exact lookup got %+v", exact)
	}
	if !strings.HasSuffix(exact[0].File, "internal/service/user.go") {
		t.Errorf("unexpected file %q", exact[0].File)
	}
}

func keysOf(m map[string]Symbol) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestEvidenceGetFunction(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	details, err := ev.GetFunction(ctx, "GetUser", "internal/handler/user.go", 3)
	if err != nil {
		t.Fatalf("GetFunction: %v", err)
	}
	if len(details) != 1 {
		t.Fatalf("expected 1 function, got %d", len(details))
	}
	d := details[0]
	if !strings.HasSuffix(d.Function.File, "internal/handler/user.go") || d.Function.Line <= 0 {
		t.Errorf("unexpected function ref: %+v", d.Function)
	}
	if len(d.Parameters) != 2 {
		t.Errorf("expected 2 parameters, got %+v", d.Parameters)
	}
	foundCall := false
	for _, c := range d.Calls {
		if c.Name == "GetUserByID" {
			foundCall = true
		}
	}
	if !foundCall {
		t.Errorf("expected call GetUserByID in %+v", d.Calls)
	}
}

func TestEvidenceFindReferencesAndNodesAt(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	refs, err := ev.FindReferences(ctx, "id", "internal/handler/user.go", "GetUser", false, 30)
	if err != nil {
		t.Fatalf("FindReferences: %v", err)
	}
	if len(refs) < 2 {
		t.Errorf("expected at least 2 references to id, got %+v", refs)
	}
	nodes, err := ev.NodesAt(ctx, "internal/handler/user.go", 14, "GetUser", 50)
	if err != nil {
		t.Fatalf("NodesAt: %v", err)
	}
	kinds := map[string]bool{}
	for _, n := range nodes {
		kinds[n.Kind] = true
	}
	if !kinds["call"] || !kinds["identifier"] {
		t.Errorf("expected call and identifier nodes at line 14, got %+v", nodes)
	}
}

func TestEvidenceCallersCallees(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	callers, err := ev.Callers(ctx, "GetUserByID", "", 20)
	if err != nil {
		t.Fatalf("Callers: %v", err)
	}
	if len(callers) == 0 {
		t.Fatalf("expected callers of GetUserByID")
	}
	sawCaller := false
	for _, c := range callers {
		if c.Function == "GetUser" && strings.HasSuffix(c.File, "internal/handler/user.go") {
			sawCaller = true
		}
	}
	if !sawCaller {
		t.Errorf("expected GetUser as caller, got %+v", callers)
	}
	callees, err := ev.Callees(ctx, "GetUser", "internal/handler/user.go", 30)
	if err != nil {
		t.Fatalf("Callees: %v", err)
	}
	found := false
	for _, c := range callees {
		if c.Name == "GetUserByID" {
			found = true
			if !c.UserDefined || !strings.HasSuffix(c.File, "internal/service/user.go") {
				t.Errorf("expected user-defined callee in service/user.go, got %+v", c)
			}
		}
	}
	if !found {
		t.Errorf("expected GetUserByID among callees, got %+v", callees)
	}
}

func TestEvidenceCallPath(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	res, err := ev.CallPath(ctx, "GetUser", "DB.Query", "internal/handler/user.go", "", 6, 60)
	if err != nil {
		t.Fatalf("CallPath: %v", err)
	}
	if !res.Found {
		t.Fatalf("expected a call path GetUser -> Query, note=%s", res.Note)
	}
	if len(res.Path) < 2 {
		t.Errorf("expected at least 2 hops, got %+v", res.Path)
	}
	last := res.Path[len(res.Path)-1]
	if !strings.Contains(last.ToFullName, "database/sql.DB.Query") {
		t.Errorf("expected final hop to database/sql DB.Query, got %+v", last)
	}
	none, err := ev.CallPath(ctx, "GetUser", "Ping", "internal/handler/user.go", "", 4, 30)
	if err != nil {
		t.Fatalf("CallPath none: %v", err)
	}
	if none.Found {
		t.Errorf("unexpected path GetUser -> Ping: %+v", none.Path)
	}
}

func TestEvidenceFlows(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	// In-function flow: id identifier (line 14) -> service.GetUserByID call (line 15).
	got, err := ev.Flows(ctx,
		NodeSelect{File: "internal/handler/user.go", Line: 14, Function: "GetUser", Name: "id", Kind: "identifier"},
		NodeSelect{File: "internal/handler/user.go", Line: 15, Function: "GetUser", Name: "GetUserByID", Kind: "call"},
		5)
	if err != nil {
		t.Fatalf("Flows in-function: %v", err)
	}
	if !got.Reachable || len(got.Flows) == 0 {
		t.Fatalf("expected flow id -> GetUserByID, note=%s nodes=%+v", got.Note, got.SourceNodes)
	}
	if len(got.Flows[0].Steps) < 2 {
		t.Errorf("expected at least 2 steps in flow, got %+v", got.Flows[0])
	}
	// Interprocedural flow: handler id -> store db.Query(query).
	cross, err := ev.Flows(ctx,
		NodeSelect{File: "internal/handler/user.go", Line: 14, Function: "GetUser", Name: "id", Kind: "identifier"},
		NodeSelect{File: "internal/store/user.go", Line: 10, Function: "FindUser", Name: "Query", Kind: "call"},
		5)
	if err != nil {
		t.Fatalf("Flows cross-function: %v", err)
	}
	if !cross.Reachable {
		t.Logf("cross-function flow not found (engine limitation): %s", cross.Note)
	} else {
		t.Logf("cross-function flow found with %d path(s), first has %d steps", len(cross.Flows), len(cross.Flows[0].Steps))
	}
	// Clearly unrelated sink should not be reachable.
	unrel, err := ev.Flows(ctx,
		NodeSelect{File: "internal/handler/user.go", Line: 14, Function: "GetUser", Name: "id", Kind: "identifier"},
		NodeSelect{File: "main.go", Line: 18, Function: "main", Name: "ListenAndServe", Kind: "call"},
		5)
	if err != nil {
		t.Fatalf("Flows unrelated: %v", err)
	}
	if unrel.Reachable {
		t.Errorf("unexpected flow to ListenAndServe: %+v", unrel.Flows)
	}
}

func TestEvidenceTraceVariable(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	tr, err := ev.TraceVariable(ctx, "id", "GetUser", "internal/handler/user.go", 5)
	if err != nil {
		t.Fatalf("TraceVariable: %v", err)
	}
	if len(tr.Occurrences) < 2 {
		t.Errorf("expected at least 2 occurrences of id, got %+v", tr.Occurrences)
	}
	sawAssign := false
	for _, a := range tr.Assignments {
		if a.Line == 14 {
			sawAssign = true
		}
	}
	if !sawAssign {
		t.Errorf("expected assignment at line 14, got %+v", tr.Assignments)
	}
	if len(tr.Flows) == 0 {
		t.Errorf("expected flows from id to calls, note=%s", tr.Note)
	}
}

func TestEvidenceDataDependenciesAt(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	deps, err := ev.DataDependenciesAt(ctx, "internal/store/user.go", 10, "FindUser", 5)
	if err != nil {
		t.Fatalf("DataDependenciesAt: %v", err)
	}
	sawQuery := false
	for _, n := range deps.SinkCalls {
		if n.Name == "Query" {
			sawQuery = true
		}
	}
	if !sawQuery {
		t.Errorf("expected Query sink call, got %+v", deps.SinkCalls)
	}
	if len(deps.Flows) == 0 {
		t.Errorf("expected parameter->sink flow, note=%s", deps.Note)
	}
}

func TestEvidenceTypeContextAndDir(t *testing.T) {
	ev, _ := evidenceForTest(t)
	ctx := ctxT(t)
	tc, err := ev.TypeContext(ctx, "main", "")
	if err != nil {
		t.Fatalf("TypeContext: %v", err)
	}
	if tc.Found {
		t.Errorf("pseudo typeDecl should be filtered, got %+v", tc)
	}
	if tc.Note == "" {
		t.Errorf("expected an explanatory note")
	}
	refs, err := ev.FunctionsInDir(ctx, "internal/service", 50)
	if err != nil {
		t.Fatalf("FunctionsInDir: %v", err)
	}
	names := map[string]bool{}
	for _, r := range refs {
		names[r.Name] = true
	}
	if !names["GetUserByID"] || !names["GetUserByIDSafe"] || names["GetUser"] {
		t.Errorf("unexpected functions in internal/service: %+v", names)
	}
}
