package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"prajnaeye-wbs/internal/joern"
	"prajnaeye-wbs/internal/repo"
	"prajnaeye-wbs/internal/state"
)

// RegisterValidationTools registers the vulnerability validation group.
func RegisterValidationTools(reg *Registry) error {
	if err := registerValidatePath(reg); err != nil {
		return err
	}
	if err := registerInspectSecurityControl(reg); err != nil {
		return err
	}
	return registerVerifyFinding(reg)
}

func registerValidatePath(reg *Registry) error {
	sourceSchema := NodeSelectSchema("Source program point: file + 1-based line (+ optional function/name/kind)")
	sourceSchema.Required = []string{"line"}
	sinkSchema := NodeSelectSchema("Sink program point: file + 1-based line (+ optional function/name/kind)")
	sinkSchema.Required = []string{"line"}
	chainStep := Obj([]string{"function"}, map[string]*toolSchemaT{
		"function": Str("Function name at this hop"),
		"file":     Str("Optional file of the function"),
		"line":     Int("Optional line (e.g. the call site in this function)"),
	})
	return reg.Register(&Spec{
		Name:  "validate_path",
		Group: GroupValidation,
		Description: "Validate a source->sink code path with objective evidence: verifies both endpoints exist, runs Joern's data-flow engine (reachableByFlows) between them, and checks each hop of an expected call chain for real call edges. " +
			"Use it before claiming a vulnerability to make sure the endpoints and the chain are real. Read-only, cacheable.",
		Cacheable: true,
		InputSchema: Obj([]string{"source", "sink"}, map[string]*toolSchemaT{
			"source":         sourceSchema,
			"sink":           sinkSchema,
			"expected_chain": Arr("Optional claimed call chain (ordered entry -> sink). Each consecutive pair is verified against the call graph.", chainStep),
			"limit":          Int("Maximum flow paths to return (default 5, max 10)"),
		}),
		Handler: handleValidatePath,
	})
}

func registerInspectSecurityControl(reg *Registry) error {
	return reg.Register(&Spec{
		Name:  "inspect_security_control",
		Group: GroupValidation,
		Description: "Collect objective context around a sink to judge whether a security control exists: source lines around the sink, CPG nodes at the line, parameter sources, earlier calls and guard conditions in the enclosing function, calls along data-flow paths, and optional keyword matches for candidate sanitizers. " +
			"This tool returns facts only — you must reason about whether the control is effective. Read-only, cacheable.",
		Cacheable: true,
		InputSchema: Obj([]string{"file", "line"}, map[string]*toolSchemaT{
			"file":               Str("Repository-relative file containing the sink"),
			"line":               Int("1-based line number of the sink expression"),
			"function":           Str("Optional enclosing function name"),
			"context_lines":      Int("How many source lines before/after the sink to include (default 15, max 60)"),
			"candidate_controls": Arr("Optional keywords for candidate sanitizers/validators to search in the file, e.g. [\"sanitize\",\"escape\",\"validate\",\"authorize\"]", Str("keyword")),
			"limit":              Int("Maximum flow paths to inspect (default 3, max 6)"),
		}),
		Handler: handleInspectSecurityControl,
	})
}
func registerVerifyFinding(reg *Registry) error {
	fsSource := Obj(nil, map[string]*toolSchemaT{
		"file":     Str("Repository-relative file of the source"),
		"line":     Int("1-based line of the source expression"),
		"function": Str("Optional enclosing function of the source"),
		"variable": Str("Optional variable/parameter name at the source"),
		"kind":     Enum("Node kind at the source", "auto", "call", "identifier", "literal", "parameter"),
	})
	fsSink := Obj(nil, map[string]*toolSchemaT{
		"file":     Str("Repository-relative file of the sink"),
		"line":     Int("1-based line of the sink expression"),
		"function": Str("Optional enclosing function of the sink"),
		"variable": Str("Optional variable/callee name at the sink"),
		"kind":     Enum("Node kind at the sink", "auto", "call", "identifier", "literal"),
	})
	chainStep := Obj([]string{"function"}, map[string]*toolSchemaT{
		"function":  Str("Function name at this hop"),
		"file":      Str("Optional file of the function"),
		"line":      Int("Optional call-site line in this function"),
		"call_site": Str("Optional call expression text"),
	})
	return reg.Register(&Spec{
		Name:  "verify_finding",
		Group: GroupValidation,
		Description: "Record and objectively verify a candidate vulnerability. Checks: repository file/line exists, CPG nodes exist at the locations, Joern data-flow reaches the sink from the source, every call-chain hop is backed by a real call edge, evidence and reasoning are present. " +
			"If all checks pass the finding becomes verified and appears in the final report; otherwise it is recorded as rejected with the failed checks so you can correct it and call verify_finding again. Use it only after validate_path/trace_dataflow confirmed the path.",
		Mutating: true,
		InputSchema: Obj([]string{"title", "vuln_type", "severity", "file", "line", "function", "source", "sink", "call_chain", "evidence", "reasoning"}, map[string]*toolSchemaT{
			"id":                Str("Optional existing finding id (e.g. F-1) to update a rejected finding"),
			"title":             Str("Short finding title"),
			"vuln_type":         Str("Vulnerability class in your own words, e.g. sql_injection, path_traversal, command_injection, broken_access_control"),
			"severity":          Enum("Severity", "critical", "high", "medium", "low", "info"),
			"cwe":               Str("Optional CWE identifier, e.g. CWE-89"),
			"file":              Str("Repository-relative file of the sink"),
			"line":              Int("1-based line of the sink"),
			"function":          Str("Function containing the sink"),
			"source":            fsSource,
			"sink":              fsSink,
			"call_chain":        Arr("Ordered call chain from entry point to sink. Every hop is verified against the call graph; a single-step chain is allowed when the sink is in the entry function itself.", chainStep),
			"evidence":          Arr("Concrete evidence statements citing what tools returned (flow steps, call sites, absence of sanitizers, etc.)", Str("evidence item")),
			"reasoning":         Str("Why the evidence means the vulnerability is real and reachable, and why existing controls are insufficient"),
			"dataflow_required": Bool("Require Joern data-flow from source to sink (default true). Set false only for non-taint findings such as broken access control, and explain in reasoning."),
		}),
		Handler: handleVerifyFinding,
	})
}

type endpointEvidence struct {
	File         string           `json:"file"`
	Line         int              `json:"line"`
	Function     string           `json:"function,omitempty"`
	Code         string           `json:"code"`
	TotalLines   int              `json:"total_lines"`
	CPGNodes     []joern.NodeInfo `json:"cpg_nodes,omitempty"`
	SelectedKind string           `json:"selected_node_kind,omitempty"`
}

type chainHopCheck struct {
	From         string          `json:"from"`
	To           string          `json:"to"`
	Status       string          `json:"status"` // direct_call | indirect_path | not_verified | missing_function
	Detail       string          `json:"detail"`
	CallSite     string          `json:"call_site,omitempty"`
	Line         int             `json:"line,omitempty"`
	Intermediate []joern.PathHop `json:"intermediate_hops,omitempty"`
}

type validatePathResult struct {
	Source          endpointEvidence `json:"source"`
	Sink            endpointEvidence `json:"sink"`
	Reachable       bool             `json:"reachable"`
	FlowCount       int              `json:"flow_count"`
	Flows           []joern.Flow     `json:"flows,omitempty"`
	Chain           []chainHopCheck  `json:"chain_validation,omitempty"`
	ChainStatus     string           `json:"chain_status"` // verified | incomplete | not_provided
	Verdict         string           `json:"verdict"`      // dataflow_confirmed | dataflow_not_found
	EvidenceSummary []string         `json:"evidence_summary"`
	Note            string           `json:"note,omitempty"`
}

type chainStepIn struct {
	Function string `json:"function"`
	File     string `json:"file"`
	Line     int    `json:"line"`
}

func handleValidatePath(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		Source        joern.NodeSelect `json:"source"`
		Sink          joern.NodeSelect `json:"sink"`
		ExpectedChain []chainStepIn    `json:"expected_chain"`
		Limit         int              `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if req.Source.Line <= 0 || req.Sink.Line <= 0 {
		return nil, badArg("source.line and sink.line must be positive 1-based line numbers")
	}
	if req.Source.File == "" || req.Sink.File == "" {
		return nil, badArg("source.file and sink.file are required for validate_path")
	}
	srcCode, srcTotal, err := env.Repo.LineAt(req.Source.File, req.Source.Line)
	if err != nil {
		return nil, notFound("source location invalid: %v", err)
	}
	sinkCode, sinkTotal, err := env.Repo.LineAt(req.Sink.File, req.Sink.Line)
	if err != nil {
		return nil, notFound("sink location invalid: %v", err)
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 5, 10)
	flows, ferr := ev.Flows(ctx, req.Source, req.Sink, limit)
	if ferr != nil {
		return nil, joernFailed(ferr)
	}
	res := validatePathResult{
		Source:      endpointEvidence{File: normRel(req.Source.File), Line: req.Source.Line, Function: req.Source.Function, Code: srcCode, TotalLines: srcTotal},
		Sink:        endpointEvidence{File: normRel(req.Sink.File), Line: req.Sink.Line, Function: req.Sink.Function, Code: sinkCode, TotalLines: sinkTotal},
		Reachable:   flows.Reachable,
		Flows:       flows.Flows,
		FlowCount:   len(flows.Flows),
		ChainStatus: "not_provided",
		Verdict:     "dataflow_not_found",
		Note:        flows.Note,
	}
	res.Source.CPGNodes = flows.SourceNodes
	res.Sink.CPGNodes = flows.SinkNodes
	res.Source.SelectedKind = flows.SourceKind
	res.Sink.SelectedKind = flows.SinkKind
	if flows.Reachable {
		res.Verdict = "dataflow_confirmed"
	}
	res.EvidenceSummary = append(res.EvidenceSummary,
		fmt.Sprintf("Joern data-flow %s:%d (%s) -> %s:%d (%s): %d path(s) found; source node kind=%s, sink node kind=%s",
			normRel(req.Source.File), req.Source.Line, truncCode(srcCode), normRel(req.Sink.File), req.Sink.Line, truncCode(sinkCode),
			res.FlowCount, flows.SourceKind, flows.SinkKind))
	if len(flows.Flows) > 0 {
		res.EvidenceSummary = append(res.EvidenceSummary, "flow[0]: "+summarizeFlow(flows.Flows[0]))
	}
	if len(req.ExpectedChain) > 0 {
		checks, steps, cerr := verifyChain(ctx, ev, toChainSteps(req.ExpectedChain))
		if cerr != nil {
			return nil, joernFailed(cerr)
		}
		res.Chain = checks
		res.ChainStatus = "verified"
		for _, c := range checks {
			if c.Status != "direct_call" {
				res.ChainStatus = "incomplete"
				break
			}
		}
		res.EvidenceSummary = append(res.EvidenceSummary, fmt.Sprintf("call chain (%d hops): %s", len(steps), chainSummary(checks, steps)))
	}
	if res.Verdict == "dataflow_not_found" && res.ChainStatus == "verified" {
		res.Note = appendNote(res.Note, "the call chain is real but Joern found no data-flow path between the selected nodes; check the endpoints/variable selectors and judge with source context")
	}
	return res, nil
}
func toChainSteps(in []chainStepIn) []state.CallChainStep {
	out := make([]state.CallChainStep, 0, len(in))
	for _, s := range in {
		out = append(out, state.CallChainStep{Function: s.Function, File: s.File, Line: s.Line})
	}
	return out
}

// verifyChain checks every hop of a claimed call chain against the CPG.
func verifyChain(ctx context.Context, ev *joern.Evidence, steps []state.CallChainStep) ([]chainHopCheck, []state.CallChainStep, error) {
	checks := make([]chainHopCheck, 0, len(steps))
	enriched := make([]state.CallChainStep, len(steps))
	copy(enriched, steps)
	if len(steps) == 0 {
		return checks, enriched, nil
	}
	refs := make([]*joern.FunctionRef, len(steps))
	for i, s := range steps {
		found, err := ev.FindFunctions(ctx, s.Function, s.File, 5)
		if err != nil {
			return checks, enriched, err
		}
		if len(found) == 0 {
			checks = append(checks, chainHopCheck{From: s.Function, Status: "missing_function", Detail: fmt.Sprintf("function %q was not found in the CPG (file=%q)", s.Function, s.File)})
			continue
		}
		refs[i] = &found[0]
		if enriched[i].File == "" {
			enriched[i].File = found[0].File
		}
		if enriched[i].Line == 0 {
			enriched[i].Line = found[0].Line
		}
	}
	if len(steps) == 1 && refs[0] != nil {
		checks = append(checks, chainHopCheck{From: refs[0].Name, To: refs[0].Name, Status: "direct_call",
			Detail: fmt.Sprintf("single-step chain: function %s exists in the CPG (%s:%d)", refs[0].Name, refs[0].File, refs[0].Line)})
	}
	for i := 0; i+1 < len(steps); i++ {
		next := steps[i+1]
		if refs[i] == nil || refs[i+1] == nil {
			checks = append(checks, chainHopCheck{From: steps[i].Function, To: next.Function, Status: "not_verified", Detail: "one of the functions is not present in the CPG; resolve the function names first"})
			continue
		}
		callees, err := ev.Callees(ctx, refs[i].FullName, refs[i].File, 80)
		if err != nil {
			return checks, enriched, err
		}
		matched := false
		for _, cal := range callees {
			if calleeMatches(next.Function, next.File, cal.Name, cal.FullName, cal.File) {
				matched = true
				checks = append(checks, chainHopCheck{From: refs[i].Name, To: next.Function, Status: "direct_call", CallSite: cal.Code, Line: cal.Line,
					Detail: fmt.Sprintf("confirmed call edge: %s calls %s at line %d (%s)", refs[i].Name, next.Function, cal.Line, cal.Code)})
				if enriched[i].Line == 0 || enriched[i].CallSite == "" {
					enriched[i].Line = cal.Line
					enriched[i].CallSite = cal.Code
				}
				break
			}
		}
		if matched {
			continue
		}
		path, perr := ev.CallPath(ctx, refs[i].FullName, next.Function, refs[i].File, next.File, 2, 25)
		if perr != nil {
			return checks, enriched, perr
		}
		if path.Found && len(path.Path) > 0 {
			checks = append(checks, chainHopCheck{From: refs[i].Name, To: next.Function, Status: "indirect_path",
				Detail:       fmt.Sprintf("no direct call edge; Joern found a path with %d hop(s) - include the intermediate functions in call_chain", len(path.Path)),
				Intermediate: path.Path})
		} else {
			checks = append(checks, chainHopCheck{From: refs[i].Name, To: next.Function, Status: "not_verified",
				Detail: "no direct call edge and no path within depth 2 was found in the call graph; this chain hop is unsupported by evidence"})
		}
	}
	return checks, enriched, nil
}

func calleeMatches(wantName, wantFile, calName, calFullName, calFile string) bool {
	if calName != wantName && calFullName != wantName && !strings.HasSuffix(calFullName, "."+wantName) {
		return false
	}
	if wf := normRel(wantFile); wf != "" {
		return calFile == wf || strings.HasSuffix(calFile, "/"+wf)
	}
	return true
}

func normRel(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return p
}

func truncCode(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func summarizeFlow(f joern.Flow) string {
	if len(f.Steps) == 0 {
		return "(empty flow)"
	}
	parts := make([]string, 0, len(f.Steps))
	for i, st := range f.Steps {
		if i >= 4 && i < len(f.Steps)-2 {
			if i == 4 {
				parts = append(parts, "...")
			}
			continue
		}
		parts = append(parts, fmt.Sprintf("%s@%d", truncCode(st.Code), st.Line))
	}
	return strings.Join(parts, " -> ")
}

func chainSummary(checks []chainHopCheck, steps []state.CallChainStep) string {
	okCount := 0
	for _, c := range checks {
		if c.Status == "direct_call" {
			okCount++
		}
	}
	names := make([]string, 0, len(steps))
	for _, s := range steps {
		names = append(names, s.Function)
	}
	return fmt.Sprintf("%d/%d hops verified as direct calls: %s", okCount, len(checks), strings.Join(names, " -> "))
}

var _ = repo.Match{}

type controlMatchGroup struct {
	Keyword string       `json:"keyword"`
	Matches []repo.Match `json:"matches"`
	Count   int          `json:"count"`
}

type inspectSecurityControlResult struct {
	File                string              `json:"file"`
	Line                int                 `json:"line"`
	CodeAtLine          string              `json:"code_at_line"`
	EnclosingFunction   string              `json:"enclosing_function,omitempty"`
	CodeContext         string              `json:"code_context"`
	CPGNodes            []joern.NodeInfo    `json:"cpg_nodes,omitempty"`
	SinkCalls           []joern.NodeInfo    `json:"sink_calls,omitempty"`
	ParameterSources    []joern.NodeInfo    `json:"parameter_sources,omitempty"`
	GuardsBeforeSink    []joern.ControlRef  `json:"guard_conditions_before_sink,omitempty"`
	CallsBeforeSink     []joern.CallRef     `json:"calls_before_sink,omitempty"`
	FlowsToSink         []joern.Flow        `json:"flows_to_sink,omitempty"`
	CallsOnDataflowPath []joern.FlowStep    `json:"calls_on_dataflow_path,omitempty"`
	CandidateControls   []controlMatchGroup `json:"candidate_controls,omitempty"`
	Note                string              `json:"note"`
}

func handleInspectSecurityControl(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req struct {
		File              string   `json:"file"`
		Line              int      `json:"line"`
		Function          string   `json:"function"`
		ContextLines      int      `json:"context_lines"`
		CandidateControls []string `json:"candidate_controls"`
		Limit             int      `json:"limit"`
	}
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.File) == "" || req.Line <= 0 {
		return nil, badArg("file and a positive line are required")
	}
	codeAtLine, total, err := env.Repo.LineAt(req.File, req.Line)
	if err != nil {
		return nil, notFound("invalid location: %v", err)
	}
	ctxLines := req.ContextLines
	if ctxLines <= 0 {
		ctxLines = 15
	}
	if ctxLines > 60 {
		ctxLines = 60
	}
	start := req.Line - ctxLines
	if start < 1 {
		start = 1
	}
	end := req.Line + ctxLines
	if end > total {
		end = total
	}
	fc, rerr := env.Repo.ReadFile(req.File, start, end)
	if rerr != nil {
		return nil, notFound("cannot read context: %v", rerr)
	}
	if len(req.CandidateControls) > 10 {
		return nil, badArg("candidate_controls accepts at most 10 keywords")
	}
	for _, kw := range req.CandidateControls {
		if len(kw) == 0 || len(kw) > 64 {
			return nil, badArg("each candidate control keyword must be 1-64 characters")
		}
	}
	ev, err := env.evidence()
	if err != nil {
		return nil, err
	}
	limit := env.itemLimit(req.Limit, 3, 6)
	res := inspectSecurityControlResult{
		File: normRel(req.File), Line: req.Line, CodeAtLine: codeAtLine,
		EnclosingFunction: req.Function, CodeContext: fc.Content,
		Note: "Facts only: these lists show what the code does around the sink. You must judge whether any control is actually effective and complete.",
	}
	nodes, nerr := ev.NodesAt(ctx, req.File, req.Line, req.Function, 100)
	if nerr != nil {
		return nil, joernFailed(nerr)
	}
	res.CPGNodes = nodes
	if res.EnclosingFunction == "" {
		for _, n := range nodes {
			if n.Function != "" {
				res.EnclosingFunction = n.Function
				break
			}
		}
	}
	deps, derr := ev.DataDependenciesAt(ctx, req.File, req.Line, res.EnclosingFunction, limit)
	if derr != nil {
		return nil, joernFailed(derr)
	}
	res.SinkCalls = deps.SinkCalls
	res.ParameterSources = deps.ParamSources
	res.FlowsToSink = deps.Flows
	res.CallsBeforeSink = deps.ContextCalls
	seen := map[string]bool{}
	for _, f := range deps.Flows {
		for _, st := range f.Steps {
			if st.Kind != "CALL" {
				continue
			}
			key := fmt.Sprintf("%s|%d", st.Code, st.Line)
			if seen[key] {
				continue
			}
			seen[key] = true
			res.CallsOnDataflowPath = append(res.CallsOnDataflowPath, st)
			if len(res.CallsOnDataflowPath) >= 30 {
				break
			}
		}
		if len(res.CallsOnDataflowPath) >= 30 {
			break
		}
	}
	if res.EnclosingFunction != "" {
		if details, gerr := ev.GetFunction(ctx, res.EnclosingFunction, req.File, 2); gerr == nil && len(details) > 0 {
			for _, cs := range details[0].Controls {
				if cs.Line > 0 && cs.Line < req.Line {
					res.GuardsBeforeSink = append(res.GuardsBeforeSink, cs)
				}
			}
		}
	}
	for _, kw := range req.CandidateControls {
		matches, _, serr := env.Repo.Search(repo.SearchOptions{
			Query: regexpQuote(kw), IsRegex: true, Path: dirOf(req.File),
			FileGlob: baseName(req.File), MaxResults: 10,
		})
		if serr != nil {
			continue
		}
		res.CandidateControls = append(res.CandidateControls, controlMatchGroup{Keyword: kw, Matches: matches, Count: len(matches)})
	}
	return res, nil
}

type verifyFindingArgs struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	VulnType string `json:"vuln_type"`
	Severity string `json:"severity"`
	CWE      string `json:"cwe"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Source   *struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Function string `json:"function"`
		Variable string `json:"variable"`
		Kind     string `json:"kind"`
	} `json:"source"`
	Sink *struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Function string `json:"function"`
		Variable string `json:"variable"`
		Kind     string `json:"kind"`
	} `json:"sink"`
	CallChain        []state.CallChainStep `json:"call_chain"`
	Evidence         []string              `json:"evidence"`
	Reasoning        string                `json:"reasoning"`
	DataflowRequired *bool                 `json:"dataflow_required"`
}

type verifyFindingResult struct {
	FindingID         string                `json:"finding_id"`
	Status            string                `json:"status"`
	Checks            []state.CheckResult   `json:"checks"`
	FailedChecks      []string              `json:"failed_checks,omitempty"`
	VerifiedCallChain []state.CallChainStep `json:"call_chain"`
	Flows             []joern.Flow          `json:"flows,omitempty"`
	NextStep          string                `json:"next_step"`
	Message           string                `json:"message"`
}

const envMaxFindings = 50

func handleVerifyFinding(ctx context.Context, args json.RawMessage, env *Env) (any, error) {
	var req verifyFindingArgs
	if err := decodeArgs(args, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Title) == "" || strings.TrimSpace(req.VulnType) == "" {
		return nil, badArg("title and vuln_type are required")
	}
	if strings.TrimSpace(req.File) == "" || req.Line <= 0 {
		return nil, badArg("file and a positive line are required")
	}
	if len(env.State.ListFindings()) >= envMaxFindings {
		return nil, toolErr(CodeBudgetExceeded, fmt.Sprintf("finding limit reached (%d)", envMaxFindings), "Reuse an existing finding id or finalize with submit_report.")
	}
	// Sink defaults to the finding location.
	sinkFile, sinkLine, sinkFunc, sinkVar, sinkKind := req.File, req.Line, req.Function, "", ""
	if req.Sink != nil {
		if req.Sink.File != "" {
			sinkFile = req.Sink.File
		}
		if req.Sink.Line > 0 {
			sinkLine = req.Sink.Line
		}
		if req.Sink.Function != "" {
			sinkFunc = req.Sink.Function
		}
		sinkVar, sinkKind = req.Sink.Variable, req.Sink.Kind
	}
	sinkSel := joern.NodeSelect{File: sinkFile, Line: sinkLine, Function: sinkFunc, Name: sinkVar, Kind: sinkKind}
	srcSel := joern.NodeSelect{}
	hasSource := req.Source != nil && req.Source.File != "" && req.Source.Line > 0
	if req.Source != nil {
		srcSel = joern.NodeSelect{File: req.Source.File, Line: req.Source.Line, Function: req.Source.Function, Name: req.Source.Variable, Kind: req.Source.Kind}
	}
	dataflowRequired := req.DataflowRequired == nil || *req.DataflowRequired

	checks := make([]state.CheckResult, 0, 8)
	failed := make([]string, 0, 4)
	addCheck := func(name string, passed bool, detail string) {
		checks = append(checks, state.CheckResult{Name: name, Passed: passed, Detail: detail})
		if !passed {
			failed = append(failed, name)
		}
	}

	sinkCode, _, locErr := env.Repo.LineAt(sinkFile, sinkLine)
	if locErr != nil {
		addCheck("repo_location", false, fmt.Sprintf("sink location %s:%d is invalid: %v", sinkFile, sinkLine, locErr))
	} else {
		addCheck("repo_location", true, fmt.Sprintf("%s:%d exists: %s", normRel(sinkFile), sinkLine, truncCode(sinkCode)))
	}
	addCheck("severity_valid", state.ValidSeverity(req.Severity), fmt.Sprintf("severity=%q", req.Severity))
	evidence := make([]string, 0, len(req.Evidence))
	for _, e := range req.Evidence {
		if strings.TrimSpace(e) != "" {
			evidence = append(evidence, strings.TrimSpace(e))
		}
	}
	addCheck("evidence_present", len(evidence) >= 1, fmt.Sprintf("%d evidence item(s) provided", len(evidence)))
	addCheck("reasoning_present", len(strings.TrimSpace(req.Reasoning)) >= 20, fmt.Sprintf("reasoning length=%d characters (minimum 20)", len(strings.TrimSpace(req.Reasoning))))

	var flows []joern.Flow
	verifiedChain := req.CallChain
	ev, jerr := env.evidence()
	if jerr != nil {
		addCheck("cpg_available", false, jerr.Error())
	} else {
		addCheck("cpg_available", true, "Joern CPG is loaded for this repository")
		if locErr == nil {
			if sinkNodes, nerr := ev.NodesAt(ctx, sinkSel.File, sinkSel.Line, sinkSel.Function, 100); nerr != nil {
				addCheck("sink_node_exists", false, "Joern query failed: "+nerr.Error())
			} else {
				addCheck("sink_node_exists", len(sinkNodes) > 0, fmt.Sprintf("%d CPG node(s) at sink line %s:%d", len(sinkNodes), normRel(sinkSel.File), sinkSel.Line))
			}
		}
		flows, verifiedChain = verifyDataflowAndChainForFinding(ctx, ev, req, sinkSel, srcSel, hasSource, dataflowRequired, addCheck, flows, verifiedChain)
	}
	status := state.FindingVerified
	if len(failed) > 0 {
		status = state.FindingRejected
	}
	finding := state.Finding{
		ID: req.ID, Title: strings.TrimSpace(req.Title), VulnType: strings.ToLower(strings.TrimSpace(req.VulnType)),
		Severity: strings.ToLower(strings.TrimSpace(req.Severity)), CWE: strings.TrimSpace(req.CWE),
		Status: status, File: normRel(sinkFile), Line: sinkLine, Function: sinkFunc,
		CallChain: verifiedChain, Evidence: evidence, Reasoning: strings.TrimSpace(req.Reasoning),
		Checks: checks, FailedChecks: failed,
	}
	if locErr == nil {
		finding.Sink = &state.SourceSink{File: normRel(sinkFile), Line: sinkLine, Function: sinkFunc, Variable: sinkVar, Code: sinkCode}
	}
	if req.Source != nil && req.Source.File != "" && req.Source.Line > 0 {
		if srcCode, _, serr := env.Repo.LineAt(req.Source.File, req.Source.Line); serr == nil {
			finding.Source = &state.SourceSink{File: normRel(req.Source.File), Line: req.Source.Line, Function: req.Source.Function, Variable: req.Source.Variable, Code: srcCode}
		}
	}
	if status == state.FindingVerified {
		finding.VerificationNote = fmt.Sprintf("verified: %d/%d checks passed", len(checks), len(checks))
	} else {
		finding.VerificationNote = fmt.Sprintf("rejected: %d/%d checks failed (%s)", len(failed), len(checks), strings.Join(failed, ", "))
	}
	saved, created := env.State.UpsertFinding(finding)
	out := verifyFindingResult{
		FindingID: saved.ID, Status: saved.Status, Checks: checks, FailedChecks: failed,
		VerifiedCallChain: saved.CallChain, Flows: flows,
	}
	if status == state.FindingVerified {
		out.Message = fmt.Sprintf("Finding %s verified and stored (%d checks passed). It will appear in the final report.", saved.ID, len(checks))
		out.NextStep = "Continue auditing other candidates, or call submit_report when finished."
	} else {
		createdMsg := ""
		if created {
			createdMsg = " (new record)"
		}
		out.Message = fmt.Sprintf("Finding %s recorded as rejected%s: failed checks: %s", saved.ID, createdMsg, strings.Join(failed, ", "))
		out.NextStep = "Fix the failed checks (provide valid source/sink, a call_chain whose consecutive hops are real direct calls, or the missing evidence) and call verify_finding again with id=" + saved.ID + "."
	}
	return out, nil
}

// verifyDataflowAndChainForFinding runs the data-flow and call-chain checks of
// verify_finding and reports results through addCheck.
func verifyDataflowAndChainForFinding(ctx context.Context, ev *joern.Evidence, req verifyFindingArgs, sinkSel, srcSel joern.NodeSelect, hasSource, dataflowRequired bool, addCheck func(string, bool, string), flows []joern.Flow, verifiedChain []state.CallChainStep) ([]joern.Flow, []state.CallChainStep) {
	if dataflowRequired {
		if !hasSource {
			addCheck("dataflow_source_sink", false, "source.file and source.line are required when dataflow_required=true; supply the tainted input location or set dataflow_required=false for non-taint findings")
		} else {
			srcNodes, serr := ev.NodesAt(ctx, srcSel.File, srcSel.Line, srcSel.Function, 100)
			if serr != nil {
				addCheck("source_node_exists", false, "Joern query failed: "+serr.Error())
				addCheck("dataflow_source_sink", false, "not evaluated because source lookup failed")
			} else {
				addCheck("source_node_exists", len(srcNodes) > 0, fmt.Sprintf("%d CPG node(s) at source line %s:%d", len(srcNodes), normRel(srcSel.File), srcSel.Line))
				fr, ferr := ev.Flows(ctx, srcSel, sinkSel, 5)
				if ferr != nil {
					addCheck("dataflow_source_sink", false, "Joern flow query failed: "+ferr.Error())
				} else {
					flows = fr.Flows
					detail := fmt.Sprintf("Joern found %d flow path(s) from %s:%d to %s:%d", len(fr.Flows), normRel(srcSel.File), srcSel.Line, normRel(sinkSel.File), sinkSel.Line)
					if !fr.Reachable {
						detail = fmt.Sprintf("Joern found no flow path from %s:%d to %s:%d (%s)", normRel(srcSel.File), srcSel.Line, normRel(sinkSel.File), sinkSel.Line, fr.Note)
					}
					addCheck("dataflow_source_sink", fr.Reachable, detail)
				}
			}
		}
	} else {
		addCheck("dataflow_source_sink", true, "dataflow check not required (dataflow_required=false); the reasoning must justify this")
	}
	if len(req.CallChain) == 0 {
		addCheck("call_chain", false, "call_chain must contain at least the function that contains the sink (ordered entry -> sink)")
		return flows, verifiedChain
	}
	chainChecks, enriched, cerr := verifyChain(ctx, ev, req.CallChain)
	if cerr != nil {
		addCheck("call_chain", false, "call-chain verification failed to run: "+cerr.Error())
		return flows, verifiedChain
	}
	verifiedChain = enriched
	allDirect := len(chainChecks) > 0
	parts := make([]string, 0, len(chainChecks))
	for _, c := range chainChecks {
		if c.Status != "direct_call" {
			allDirect = false
		}
		if c.To != "" {
			parts = append(parts, fmt.Sprintf("%s->%s: %s", c.From, c.To, c.Status))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %s", c.From, c.Status))
		}
	}
	addCheck("call_chain", allDirect, strings.Join(parts, "; "))
	return flows, verifiedChain
}
