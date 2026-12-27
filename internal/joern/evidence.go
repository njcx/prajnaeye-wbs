package joern

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Evidence exposes objective code facts extracted from Joern's CPG. Every
// method returns structured evidence (nodes, edges, flow paths) and never
// interprets findings; reasoning is left to the agent.
type Evidence struct {
	Client *Client

	mu          sync.Mutex
	calleeCache map[string][]CalleeInfo
}

// NewEvidence wraps a Joern client with evidence helpers.
func NewEvidence(c *Client) *Evidence {
	return &Evidence{Client: c, calleeCache: map[string][]CalleeInfo{}}
}

// FunctionRef identifies a function/method in the CPG.
type FunctionRef struct {
	Name      string `json:"name"`
	FullName  string `json:"full_name"`
	Signature string `json:"signature,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// Symbol is a named code symbol found by find_symbol.
type Symbol struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	FullName  string `json:"full_name,omitempty"`
	Signature string `json:"signature,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Type      string `json:"type,omitempty"`
	Code      string `json:"code,omitempty"`
}

// Param describes a function parameter.
type Param struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Line  int    `json:"line,omitempty"`
	Index int    `json:"index"`
}

// Local describes a local variable declaration.
type Local struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Line int    `json:"line,omitempty"`
}

// CallRef describes a call expression inside a function.
type CallRef struct {
	Name       string `json:"name"`
	FullName   string `json:"full_name"`
	Code       string `json:"code"`
	Line       int    `json:"line"`
	CalleeFile string `json:"callee_file,omitempty"`
}

// ControlRef describes a control structure (if/loop/switch).
type ControlRef struct {
	Type string `json:"type"`
	Code string `json:"code"`
	Line int    `json:"line"`
}

// FunctionDetail is the deep context of a function.
type FunctionDetail struct {
	Function   FunctionRef  `json:"function"`
	Parameters []Param      `json:"parameters,omitempty"`
	Locals     []Local      `json:"locals,omitempty"`
	Calls      []CallRef    `json:"calls,omitempty"`
	Controls   []ControlRef `json:"controls,omitempty"`
}

// Reference is a usage of a symbol.
type Reference struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Code     string `json:"code"`
	File     string `json:"file"`
	Function string `json:"function"`
	Line     int    `json:"line"`
}

// CallerInfo describes a caller of a function or a call site.
type CallerInfo struct {
	Function string `json:"function"`
	FullName string `json:"full_name"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Via      string `json:"via"` // call_graph | call_site
	Code     string `json:"code,omitempty"`
}

// CalleeInfo describes a call made from a function.
type CalleeInfo struct {
	Name           string `json:"name"`
	FullName       string `json:"full_name"`
	File           string `json:"file,omitempty"`
	Line           int    `json:"line"`
	Code           string `json:"code"`
	CallerFile     string `json:"caller_file,omitempty"`
	CallerName     string `json:"caller_function,omitempty"`
	UserDefined    bool   `json:"user_defined"`
	ResolvedCallee bool   `json:"resolved_callee"`
}

// NodeInfo is a generic CPG node located at a source position.
type NodeInfo struct {
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	Code     string `json:"code"`
	File     string `json:"file"`
	Function string `json:"function,omitempty"`
	Line     int    `json:"line"`
}

// FlowStep is one program point on a data-flow path.
type FlowStep struct {
	Kind     string `json:"kind"`
	Code     string `json:"code"`
	File     string `json:"file,omitempty"`
	Function string `json:"function,omitempty"`
	Line     int    `json:"line"`
}

// Flow is a data-flow path from a source to a sink.
type Flow struct {
	Steps []FlowStep `json:"steps"`
}

// MemberInfo describes a type member/field.
type MemberInfo struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
	Code string `json:"code,omitempty"`
}

// TypeContext is the CPG view of a class/struct.
type TypeContext struct {
	Found    bool          `json:"found"`
	Name     string        `json:"name"`
	FullName string        `json:"full_name,omitempty"`
	File     string        `json:"file,omitempty"`
	Line     int           `json:"line,omitempty"`
	Members  []MemberInfo  `json:"members,omitempty"`
	Methods  []FunctionRef `json:"methods,omitempty"`
	Note     string        `json:"note,omitempty"`
}

// NodeSelect addresses a program point or expression in the CPG.
type NodeSelect struct {
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Function string `json:"function,omitempty"`
	Name     string `json:"name,omitempty"`
	Code     string `json:"code,omitempty"`
	// Kind is one of: auto, call, identifier, literal, parameter.
	Kind string `json:"kind,omitempty"`
}

// VariableTrace is the result of trace_variable.
type VariableTrace struct {
	Variable    string        `json:"variable"`
	Functions   []FunctionRef `json:"functions"`
	Occurrences []NodeInfo    `json:"occurrences"`
	Assignments []NodeInfo    `json:"assignments"`
	Flows       []Flow        `json:"flows"`
	Note        string        `json:"note,omitempty"`
}

// Dependencies is the result of get_data_dependencies.
type Dependencies struct {
	Nodes        []NodeInfo `json:"nodes"`
	SinkCalls    []NodeInfo `json:"sink_calls"`
	ParamSources []NodeInfo `json:"parameter_sources"`
	Flows        []Flow     `json:"flows"`
	ContextCalls []CallRef  `json:"context_calls"`
	Note         string     `json:"note,omitempty"`
}

// PathHop is one edge of a call path.
type PathHop struct {
	From         string `json:"from"`
	FromFullName string `json:"from_full_name"`
	FromFile     string `json:"from_file,omitempty"`
	To           string `json:"to"`
	ToFullName   string `json:"to_full_name"`
	ToFile       string `json:"to_file,omitempty"`
	CallSite     string `json:"call_site,omitempty"`
	Line         int    `json:"line,omitempty"`
}

// CallPathResult is the result of get_call_path.
type CallPathResult struct {
	Found     bool      `json:"found"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Path      []PathHop `json:"path,omitempty"`
	Explored  int       `json:"explored_functions"`
	Truncated bool      `json:"truncated,omitempty"`
	Note      string    `json:"note,omitempty"`
}

func normFile(f string) string {
	f = strings.TrimSpace(strings.ReplaceAll(f, "\\", "/"))
	f = strings.TrimPrefix(f, "./")
	f = strings.TrimPrefix(f, "/")
	return f
}

// fileCond builds a Scala condition checking a node's filename against file.
func fileCond(v, file string) string {
	f := normFile(file)
	if f == "" {
		return "true"
	}
	return fmt.Sprintf("(%s.filename == %s || %s.filename.endsWith(%s))", v, ScalaStr(f), v, ScalaStr("/"+f))
}

// nameCond matches short name, exact full name or dotted full-name suffix.
func nameCond(v, name string) string {
	if name == "" {
		return "true"
	}
	n := ScalaStr(name)
	return fmt.Sprintf("(%s.name == %s || %s.fullName == %s || %s.fullName.endsWith(%s))", v, n, v, n, v, ScalaStr("."+name))
}

func methodTraversal(name, file string, limit int) string {
	conds := make([]string, 0, 2)
	if file != "" {
		conds = append(conds, fileCond("m", file))
	}
	if name != "" {
		conds = append(conds, nameCond("m", name))
	}
	t := "cpg.method"
	if len(conds) > 0 {
		t += ".filter(m => " + strings.Join(conds, " && ") + ")"
	}
	if limit > 0 {
		t += fmt.Sprintf(".take(%d)", limit)
	}
	return t
}

const methodObjScala = `WB.obj("name" -> WB.str(m.name), "full_name" -> WB.str(m.fullName), "signature" -> WB.str(m.signature), "file" -> WB.str(m.filename), "line" -> m.lineNumber.getOrElse(0).toString, "end_line" -> m.lineNumberEnd.getOrElse(0).toString)`

// isPseudoMethod filters synthetic file-level containers produced by frontends.
func isPseudoMethod(name string) bool {
	if strings.ContainsAny(name, ":/") || strings.HasPrefix(name, "<") || strings.HasSuffix(name, "<clinit>") || strings.HasSuffix(name, "<meta>") {
		return true
	}
	return false
}

func isUserFile(f string) bool {
	f = strings.TrimSpace(f)
	return f != "" && f != "<empty>" && f != "<unknown>"
}

func sortFunctionRefs(refs []FunctionRef) {
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].File != refs[j].File {
			return refs[i].File < refs[j].File
		}
		return refs[i].Line < refs[j].Line
	})
}

// Symbols searches functions, types and members by (case-insensitive) name.
// kind is one of: any, function, type, field. exact selects exact matching.
func (e *Evidence) Symbols(ctx context.Context, query, kind, file string, exact bool, limit int) ([]Symbol, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "any"
	}
	match := MatchExpr(query, exact, true)
	var out []Symbol
	var errs []string
	addErr := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if kind == "function" || kind == "method" || kind == "any" {
		fileClause := ""
		if f := normFile(file); f != "" {
			fileClause = ".filter(m => " + fileCond("m", f) + ")"
		}
		body := fmt.Sprintf(`val ms = cpg.method.name(%s)%s.take(%d); WB.arr(ms.l.filter(m => !m.name.contains(":") && !m.name.contains("/") && !m.name.startsWith("<")).map(m => %s))`,
			match, fileClause, limit, methodObjScala)
		var refs []FunctionRef
		if err := e.Client.Query(ctx, body, &refs); err == nil {
			for _, r := range refs {
				out = append(out, Symbol{Kind: "function", Name: r.Name, FullName: r.FullName, Signature: r.Signature, File: r.File, Line: r.Line})
			}
		} else {
			addErr(err)
		}
	}
	if kind == "type" || kind == "class" || kind == "struct" || kind == "interface" || kind == "any" {
		fileClause := ""
		if f := normFile(file); f != "" {
			fileClause = ".filter(t => " + fileCond("t", f) + ")"
		}
		body := fmt.Sprintf(`val ts = cpg.typeDecl.name(%s)%s.take(%d); WB.arr(ts.l.map(t => WB.obj("name" -> WB.str(t.name), "full_name" -> WB.str(t.fullName), "file" -> WB.str(t.filename), "line" -> t.lineNumber.getOrElse(0).toString, "code" -> WB.str(t.code))))`,
			match, fileClause, limit)
		var types []struct {
			Name     string `json:"name"`
			FullName string `json:"full_name"`
			File     string `json:"file"`
			Line     int    `json:"line"`
			Code     string `json:"code"`
		}
		if err := e.Client.Query(ctx, body, &types); err == nil {
			for _, t := range types {
				if t.File == "/" || t.Name == "" {
					continue
				}
				out = append(out, Symbol{Kind: "type", Name: t.Name, FullName: t.FullName, File: t.File, Line: t.Line, Code: t.Code})
			}
		} else {
			addErr(err)
		}
	}
	if kind == "field" || kind == "member" || kind == "any" {
		body := fmt.Sprintf(`WB.arr(cpg.member.name(%s).take(%d).l.map(m => WB.obj("name" -> WB.str(m.name), "type" -> WB.str(m.typeFullName), "code" -> WB.str(m.code))))`, match, limit)
		var members []Symbol
		if err := e.Client.Query(ctx, body, &members); err == nil {
			for _, m := range members {
				m.Kind = "field"
				out = append(out, m)
			}
		} else {
			addErr(err)
		}
	}
	if kind != "function" && kind != "method" && kind != "type" && kind != "class" && kind != "struct" && kind != "interface" && kind != "field" && kind != "member" && kind != "any" {
		return nil, fmt.Errorf("unsupported symbol kind %q (use any, function, type or field)", kind)
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("symbol lookup failed: %s", strings.Join(errs, "; "))
	}
	return out, nil
}

// GetFunction returns function metadata with parameters, locals, calls and
// control structures for the first few matching functions.
func (e *Evidence) GetFunction(ctx context.Context, name, file string, limit int) ([]FunctionDetail, error) {
	if name == "" {
		return nil, fmt.Errorf("function name is required")
	}
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	var refs []FunctionRef
	if err := e.Client.Query(ctx, "WB.arr("+methodTraversal(name, file, limit*2)+".l.map(m => "+methodObjScala+"))", &refs); err != nil {
		return nil, err
	}
	filtered := make([]FunctionRef, 0, len(refs))
	for _, r := range refs {
		if isPseudoMethod(r.Name) {
			continue
		}
		filtered = append(filtered, r)
		if len(filtered) >= limit {
			break
		}
	}
	if len(filtered) == 0 {
		return nil, nil
	}
	details := make([]FunctionDetail, 0, len(filtered))
	for _, ref := range filtered {
		detail := FunctionDetail{Function: ref}
		body := fmt.Sprintf(`val m = cpg.method.filter(x => x.fullName == %s).take(1);
WB.arr(m.l.map(mm => WB.obj(
  "parameters" -> WB.arr(mm.parameter.l.map(p => WB.obj("name" -> WB.str(p.name), "type" -> WB.str(p.typeFullName), "index" -> p.index.toString, "line" -> p.lineNumber.getOrElse(0).toString))),
  "locals" -> WB.arr(mm.local.l.map(l => WB.obj("name" -> WB.str(l.name), "type" -> WB.str(l.typeFullName), "line" -> l.lineNumber.getOrElse(0).toString))),
  "calls" -> WB.arr(mm.ast.isCall.filter(c => !c.name.startsWith("<operator>")).take(80).l.map(c => WB.obj("name" -> WB.str(c.name), "full_name" -> WB.str(c.methodFullName), "code" -> WB.str(c.code), "line" -> c.lineNumber.getOrElse(0).toString))),
  "controls" -> WB.arr(mm.controlStructure.l.map(cs => WB.obj("type" -> WB.str(cs.controlStructureType), "code" -> WB.str(cs.code), "line" -> cs.lineNumber.getOrElse(0).toString)))
)))`, ScalaStr(ref.FullName))
		var raw []struct {
			Parameters []Param      `json:"parameters"`
			Locals     []Local      `json:"locals"`
			Calls      []CallRef    `json:"calls"`
			Controls   []ControlRef `json:"controls"`
		}
		if err := e.Client.Query(ctx, body, &raw); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			detail.Parameters = raw[0].Parameters
			detail.Locals = raw[0].Locals
			detail.Calls = raw[0].Calls
			detail.Controls = raw[0].Controls
		}
		details = append(details, detail)
	}
	return details, nil
}

// FindReferences locates identifiers, calls and (optionally) string literals
// matching name, optionally restricted to a file and/or enclosing function.
func (e *Evidence) FindReferences(ctx context.Context, name, file, function string, includeStrings bool, limit int) ([]Reference, error) {
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	conds := make([]string, 0, 2)
	if file != "" {
		conds = append(conds, fileCond("m", file))
	}
	if function != "" {
		conds = append(conds, nameCond("m", function))
	}
	ms := "cpg.method"
	if len(conds) > 0 {
		ms += ".filter(m => " + strings.Join(conds, " && ") + ")"
	}
	ms += ".take(300)"
	n := ScalaStr(name)
	lits := "Iterable.empty[String]"
	if includeStrings {
		lits = fmt.Sprintf(`ms.ast.isLiteral.filter(l => l.code.contains(%s)).map(l => WB.obj("kind" -> WB.str("literal"), "code" -> WB.str(l.code), "line" -> l.lineNumber.getOrElse(0).toString, "file" -> WB.str(l.method.filename), "function" -> WB.str(l.method.name)))`, n)
	}
	body := fmt.Sprintf(`val ms = %s;
val ids = ms.ast.isIdentifier.filter(i => i.name == %s).map(i => WB.obj("kind" -> WB.str("identifier"), "code" -> WB.str(i.code), "line" -> i.lineNumber.getOrElse(0).toString, "file" -> WB.str(i.method.filename), "function" -> WB.str(i.method.name)));
val calls = ms.ast.isCall.filter(c => c.name == %s).map(c => WB.obj("kind" -> WB.str("call"), "code" -> WB.str(c.code), "line" -> c.lineNumber.getOrElse(0).toString, "file" -> WB.str(c.method.filename), "function" -> WB.str(c.method.name)));
val lits = %s;
WB.arr((ids ++ calls ++ lits).take(%d).toList)`, ms, n, n, lits, limit)
	var refs []Reference
	if err := e.Client.Query(ctx, body, &refs); err != nil {
		return nil, err
	}
	if refs == nil {
		refs = []Reference{}
	}
	return refs, nil
}

// Callers returns both call-graph resolved callers and syntactic call sites
// for the target function.
func (e *Evidence) Callers(ctx context.Context, function, file string, limit int) ([]CallerInfo, error) {
	if function == "" {
		return nil, fmt.Errorf("function name is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	conds := []string{nameCond("m", function)}
	if file != "" {
		conds = append(conds, fileCond("m", file))
	}
	n := ScalaStr(function)
	body := fmt.Sprintf(`val targets = cpg.method.filter(m => %s);
val resolved = targets.caller.l.distinct.take(%d).map(m => WB.obj("function" -> WB.str(m.name), "full_name" -> WB.str(m.fullName), "file" -> WB.str(m.filename), "line" -> m.lineNumber.getOrElse(0).toString, "via" -> WB.str("call_graph"), "code" -> WB.str("")));
val sites = cpg.call.filter(c => c.name == %s || c.methodFullName == %s || c.methodFullName.endsWith(%s) || c.callee.exists(cal => cal.name == %s || cal.fullName == %s)).filter(c => !c.method.name.contains(":")).take(%d).l.map(c => WB.obj("function" -> WB.str(c.method.name), "full_name" -> WB.str(c.method.fullName), "file" -> WB.str(c.method.filename), "line" -> c.lineNumber.getOrElse(0).toString, "via" -> WB.str("call_site"), "code" -> WB.str(c.code)));
WB.arr((sites ++ resolved).toList)`,
		strings.Join(conds, " && "), limit, n, n, ScalaStr("."+function), n, n, limit)
	var out []CallerInfo
	if err := e.Client.Query(ctx, body, &out); err != nil {
		return nil, err
	}
	// Deduplicate: prefer call_site entries (they carry the call expression).
	type key struct {
		fn, file string
		line     int
	}
	seen := map[key]int{}
	deduped := make([]CallerInfo, 0, len(out))
	for _, c := range out {
		if isPseudoMethod(c.Function) {
			continue
		}
		k := key{c.FullName, c.File, c.Line}
		if idx, ok := seen[k]; ok {
			if deduped[idx].Via != "call_site" && c.Via == "call_site" {
				deduped[idx] = c
			}
			continue
		}
		seen[k] = len(deduped)
		deduped = append(deduped, c)
	}
	if len(deduped) > limit {
		deduped = deduped[:limit]
	}
	if deduped == nil {
		deduped = []CallerInfo{}
	}
	return deduped, nil
}

// Callees lists the outgoing calls of a function with callee resolution info.
func (e *Evidence) Callees(ctx context.Context, function, file string, limit int) ([]CalleeInfo, error) {
	if function == "" {
		return nil, fmt.Errorf("function name is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	conds := []string{nameCond("m", function)}
	if file != "" {
		conds = append(conds, fileCond("m", file))
	}
	body := fmt.Sprintf(`val ms = cpg.method.filter(m => %s).take(50);
val sites = ms.ast.isCall.filter(c => !c.name.startsWith("<operator>")).take(%d).l;
WB.arr(sites.map(c => { val cal = c.callee.l; val cfn = cal.headOption.map(_.fullName).getOrElse(""); val cfile = cal.headOption.map(_.filename).getOrElse(""); WB.obj("name" -> WB.str(c.name), "full_name" -> WB.str(if (cfn != "" && cfn != "<empty>") cfn else c.methodFullName), "file" -> WB.str(cfile), "line" -> c.lineNumber.getOrElse(0).toString, "code" -> WB.str(c.code), "caller_file" -> WB.str(c.method.filename), "caller_function" -> WB.str(c.method.name), "resolved_callee" -> (if (cfile != "<empty>" && cfile != "") "true" else "false")) }))`,
		strings.Join(conds, " && "), limit)
	var out []CalleeInfo
	if err := e.Client.Query(ctx, body, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].UserDefined = isUserFile(out[i].File)
	}
	if out == nil {
		out = []CalleeInfo{}
	}
	return out, nil
}

// FindFunctions resolves function references by name (short or full) and
// optional file. Synthetic frontend containers are filtered out.
func (e *Evidence) FindFunctions(ctx context.Context, name, file string, limit int) ([]FunctionRef, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	var refs []FunctionRef
	if err := e.Client.Query(ctx, "WB.arr("+methodTraversal(name, file, limit*2)+".l.map(m => "+methodObjScala+"))", &refs); err != nil {
		return nil, err
	}
	out := make([]FunctionRef, 0, len(refs))
	for _, r := range refs {
		if isPseudoMethod(r.Name) {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	sortFunctionRefs(out)
	return out, nil
}

// FunctionsContaining lists functions whose full name contains substr (as a
// literal). Useful for locating methods of a type (e.g. ".UserService.") or
// namespaced helpers.
func (e *Evidence) FunctionsContaining(ctx context.Context, substr string, limit int) ([]FunctionRef, error) {
	if substr == "" {
		return nil, fmt.Errorf("substring is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	body := fmt.Sprintf(`WB.arr(cpg.method.filter(m => (m.fullName.contains(%s) || m.name.contains(%s)) && !m.fullName.contains(":") && !m.fullName.contains("/")).take(%d).l.map(m => %s))`,
		ScalaStr(substr), ScalaStr(substr), limit, methodObjScala)
	var refs []FunctionRef
	if err := e.Client.Query(ctx, body, &refs); err != nil {
		return nil, err
	}
	out := make([]FunctionRef, 0, len(refs))
	for _, r := range refs {
		if !isPseudoMethod(r.Name) {
			out = append(out, r)
		}
	}
	sortFunctionRefs(out)
	return out, nil
}

// FunctionsInDir lists functions whose source file lives directly under dir.
// An empty dir or "." selects top-level files of the repository.
func (e *Evidence) FunctionsInDir(ctx context.Context, dir string, limit int) ([]FunctionRef, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	d := normFile(dir)
	filter := `!m.name.contains(":") && !m.name.contains("/") && !m.name.startsWith("<") && !m.filename.contains("/")`
	if d != "" && d != "." {
		filter = fmt.Sprintf(`!m.name.contains(":") && !m.name.contains("/") && !m.name.startsWith("<") && m.filename.startsWith(%s)`, ScalaStr(d+"/"))
	}
	body := fmt.Sprintf(`WB.arr(cpg.method.filter(m => %s).take(%d).l.map(m => %s))`, filter, limit, methodObjScala)
	var refs []FunctionRef
	if err := e.Client.Query(ctx, body, &refs); err != nil {
		return nil, err
	}
	out := make([]FunctionRef, 0, len(refs))
	for _, r := range refs {
		if !isPseudoMethod(r.Name) {
			out = append(out, r)
		}
	}
	sortFunctionRefs(out)
	return out, nil
}

// calleesCached returns (and memoizes) the outgoing calls of a function ref.
func (e *Evidence) calleesCached(ctx context.Context, ref FunctionRef) ([]CalleeInfo, error) {
	key := ref.FullName + "|" + ref.File
	e.mu.Lock()
	if c, ok := e.calleeCache[key]; ok {
		e.mu.Unlock()
		return c, nil
	}
	e.mu.Unlock()
	c, err := e.Callees(ctx, ref.FullName, ref.File, 80)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.calleeCache[key] = c
	e.mu.Unlock()
	return c, nil
}

func calleeMatchesTarget(callee CalleeInfo, to, toFile string) bool {
	if callee.Name != to && callee.FullName != to && !strings.HasSuffix(callee.FullName, "."+to) {
		return false
	}
	if f := normFile(toFile); f != "" {
		return callee.File == f || strings.HasSuffix(callee.File, "/"+f)
	}
	return true
}

// CallPath searches the call graph breadth-first for a path from the function
// "from" to the callee "to". Only user-defined (in-repo) callees are expanded.
func (e *Evidence) CallPath(ctx context.Context, from, to, fromFile, toFile string, maxDepth, maxNodes int) (*CallPathResult, error) {
	res := &CallPathResult{From: from, To: to}
	if from == "" || to == "" {
		return nil, fmt.Errorf("from and to function names are required")
	}
	starts, err := e.FindFunctions(ctx, from, fromFile, 10)
	if err != nil {
		return nil, err
	}
	if len(starts) == 0 {
		res.Note = fmt.Sprintf("start function %q was not found in the CPG", from)
		return res, nil
	}
	if maxDepth <= 0 || maxDepth > 8 {
		maxDepth = 5
	}
	if maxNodes <= 0 || maxNodes > 200 {
		maxNodes = 80
	}
	type bfsNode struct {
		ref    FunctionRef
		depth  int
		parent int
		hop    PathHop // edge from parent to this node (zero for roots)
	}
	nodes := make([]bfsNode, 0, 64)
	queue := make([]int, 0, 64)
	visited := map[string]bool{}
	for _, s := range starts {
		key := s.FullName + "|" + s.File
		if visited[key] {
			continue
		}
		visited[key] = true
		nodes = append(nodes, bfsNode{ref: s, depth: 0, parent: -1})
		queue = append(queue, len(nodes)-1)
	}
	explored := 0
	for head := 0; head < len(queue); head++ {
		curIdx := queue[head]
		cur := nodes[curIdx]
		if cur.depth >= maxDepth {
			continue
		}
		if explored >= maxNodes {
			res.Truncated = true
			break
		}
		explored++
		callees, cerr := e.calleesCached(ctx, cur.ref)
		if cerr != nil {
			return nil, cerr
		}
		for _, cal := range callees {
			hop := PathHop{
				From: cur.ref.Name, FromFullName: cur.ref.FullName, FromFile: cur.ref.File,
				To: cal.Name, ToFullName: cal.FullName, ToFile: cal.File,
				CallSite: cal.Code, Line: cal.Line,
			}
			if calleeMatchesTarget(cal, to, toFile) {
				path := []PathHop{hop}
				for idx := curIdx; idx >= 0 && nodes[idx].parent >= 0; idx = nodes[idx].parent {
					path = append([]PathHop{nodes[idx].hop}, path...)
				}
				res.Found = true
				res.Path = path
				res.Explored = explored
				return res, nil
			}
			if !cal.UserDefined || cal.FullName == "" || cal.File == "" {
				continue
			}
			key := cal.FullName + "|" + cal.File
			if visited[key] {
				continue
			}
			if len(nodes) >= maxNodes*4 {
				res.Truncated = true
				continue
			}
			visited[key] = true
			nodes = append(nodes, bfsNode{
				ref:    FunctionRef{Name: cal.Name, FullName: cal.FullName, File: cal.File, Line: cal.Line},
				depth:  cur.depth + 1,
				parent: curIdx,
				hop:    hop,
			})
			queue = append(queue, len(nodes)-1)
		}
	}
	res.Explored = explored
	if !res.Found && res.Note == "" {
		res.Note = fmt.Sprintf("no call path from %q to %q within depth %d (explored %d functions); unresolved dynamic calls can cause false negatives", from, to, maxDepth, explored)
	}
	return res, nil
}

// FlowsResult is the evidence returned by a data-flow query.
type FlowsResult struct {
	Source      NodeSelect `json:"source"`
	Sink        NodeSelect `json:"sink"`
	SourceKind  string     `json:"source_kind,omitempty"`
	SinkKind    string     `json:"sink_kind,omitempty"`
	SourceNodes []NodeInfo `json:"source_nodes"`
	SinkNodes   []NodeInfo `json:"sink_nodes"`
	Flows       []Flow     `json:"flows"`
	Reachable   bool       `json:"reachable"`
	Note        string     `json:"note,omitempty"`
}

const flowMapperScala = `f => WB.arr(f.elements.l.take(80).map(e => { val c = e.asInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.CfgNode]; WB.obj("kind" -> WB.str(e.label), "code" -> WB.str(e.code), "line" -> e.lineNumber.getOrElse(0).toString, "file" -> WB.str(c.method.filename), "function" -> WB.str(c.method.name)) }))`

// NodesAt returns all CPG nodes (calls, identifiers, literals, parameters) on
// a source line, optionally restricted to a file and/or enclosing function.
func (e *Evidence) NodesAt(ctx context.Context, file string, line int, function string, limit int) ([]NodeInfo, error) {
	if line <= 0 {
		return nil, fmt.Errorf("line must be a positive 1-based line number")
	}
	if file == "" && function == "" {
		return nil, fmt.Errorf("file or function is required to locate nodes")
	}
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	conds := make([]string, 0, 2)
	if file != "" {
		conds = append(conds, fileCond("m", file))
	}
	if function != "" {
		conds = append(conds, nameCond("m", function))
	}
	ms := "cpg.method.filter(m => " + strings.Join(conds, " && ") + ").l"
	body := fmt.Sprintf(`val ms = %s;
val calls = ms.ast.isCall.filter(c => c.lineNumber.contains(%d)).map(c => WB.obj("kind" -> WB.str("call"), "name" -> WB.str(c.name), "code" -> WB.str(c.code), "file" -> WB.str(c.method.filename), "function" -> WB.str(c.method.name), "line" -> c.lineNumber.getOrElse(0).toString));
val ids = ms.ast.isIdentifier.filter(i => i.lineNumber.contains(%d)).map(i => WB.obj("kind" -> WB.str("identifier"), "name" -> WB.str(i.name), "code" -> WB.str(i.code), "file" -> WB.str(i.method.filename), "function" -> WB.str(i.method.name), "line" -> i.lineNumber.getOrElse(0).toString));
val lits = ms.ast.isLiteral.filter(l => l.lineNumber.contains(%d)).map(l => WB.obj("kind" -> WB.str("literal"), "name" -> WB.str(""), "code" -> WB.str(l.code), "file" -> WB.str(l.method.filename), "function" -> WB.str(l.method.name), "line" -> l.lineNumber.getOrElse(0).toString));
val params = ms.parameter.filter(p => p.lineNumber.contains(%d)).map(p => WB.obj("kind" -> WB.str("parameter"), "name" -> WB.str(p.name), "code" -> WB.str(p.code), "file" -> WB.str(""), "function" -> WB.str(""), "line" -> p.lineNumber.getOrElse(0).toString));
WB.arr((calls ++ ids ++ lits ++ params).take(%d).toList)`, ms, line, line, line, line, limit)
	var nodes []NodeInfo
	if err := e.Client.Query(ctx, body, &nodes); err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []NodeInfo{}
	}
	return nodes, nil
}

// hasNodeMatch reports whether a node matches a selector's name/code filters.
func hasNodeMatch(n NodeInfo, sel NodeSelect) bool {
	if sel.Name != "" && n.Name != sel.Name {
		return false
	}
	if sel.Code != "" {
		if n.Code != sel.Code && !strings.Contains(n.Code, sel.Code) {
			return false
		}
	}
	return true
}

// chooseNode picks a typed node matching the selector. allowParameter must be
// false for flow sinks because Joern's flow engine needs expressions.
func chooseNode(nodes []NodeInfo, sel NodeSelect, allowParameter bool) (kind string, ok bool) {
	byKind := func(k string) (NodeInfo, bool) {
		for _, n := range nodes {
			if n.Kind == k && hasNodeMatch(n, sel) {
				return n, true
			}
		}
		return NodeInfo{}, false
	}
	want := strings.ToLower(strings.TrimSpace(sel.Kind))
	switch want {
	case "call", "identifier", "literal":
		_, ok = byKind(want)
		return want, ok
	case "parameter":
		if !allowParameter {
			return "", false
		}
		_, ok = byKind("parameter")
		return "parameter", ok
	}
	preferred := []string{"call", "identifier", "literal"}
	for _, k := range preferred {
		for _, n := range nodes {
			if n.Kind != k || !hasNodeMatch(n, sel) {
				continue
			}
			if k == "call" && strings.HasPrefix(n.Name, "<operator>") {
				continue
			}
			return k, true
		}
	}
	for _, k := range preferred {
		if _, ok := byKind(k); ok {
			return k, true
		}
	}
	if allowParameter {
		if _, ok := byKind("parameter"); ok {
			return "parameter", true
		}
	}
	return "", false
}

// nodeSetExpr renders a Scala traversal selecting typed nodes at the location
// described by sel, scoped by the traversal expression msVar.
func nodeSetExpr(msVar, kind string, sel NodeSelect, allowNameFilter bool) string {
	line := sel.Line
	switch kind {
	case "call":
		filters := fmt.Sprintf("c.lineNumber.contains(%d)", line)
		if allowNameFilter && sel.Name != "" {
			filters += fmt.Sprintf(" && c.name == %s", ScalaStr(sel.Name))
		}
		if sel.Code != "" {
			filters += fmt.Sprintf(" && c.code.contains(%s)", ScalaStr(sel.Code))
		}
		return fmt.Sprintf("%s.ast.isCall.filter(c => %s)", msVar, filters)
	case "identifier":
		filters := fmt.Sprintf("i.lineNumber.contains(%d)", line)
		if allowNameFilter && sel.Name != "" {
			filters += fmt.Sprintf(" && i.name == %s", ScalaStr(sel.Name))
		}
		if sel.Code != "" {
			filters += fmt.Sprintf(" && i.code.contains(%s)", ScalaStr(sel.Code))
		}
		return fmt.Sprintf("%s.ast.isIdentifier.filter(i => %s)", msVar, filters)
	case "literal":
		filters := fmt.Sprintf("l.lineNumber.contains(%d)", line)
		if sel.Code != "" {
			filters += fmt.Sprintf(" && l.code.contains(%s)", ScalaStr(sel.Code))
		}
		if allowNameFilter && sel.Name != "" {
			filters += fmt.Sprintf(" && l.code.contains(%s)", ScalaStr(sel.Name))
		}
		return fmt.Sprintf("%s.ast.isLiteral.filter(l => %s)", msVar, filters)
	case "parameter":
		if allowNameFilter && sel.Name != "" {
			return fmt.Sprintf("%s.parameter.filter(p => p.name == %s)", msVar, ScalaStr(sel.Name))
		}
		return fmt.Sprintf("%s.parameter.filter(p => p.lineNumber.contains(%d))", msVar, line)
	}
	return ""
}

func methodScopeExpr(sel NodeSelect) string {
	conds := make([]string, 0, 2)
	if sel.File != "" {
		conds = append(conds, fileCond("m", sel.File))
	}
	if sel.Function != "" {
		conds = append(conds, nameCond("m", sel.Function))
	}
	if len(conds) == 0 {
		return "cpg.method"
	}
	return "cpg.method.filter(m => " + strings.Join(conds, " && ") + ")"
}

// Flows runs Joern's data-flow engine (reachableByFlows) from src to sink.
func (e *Evidence) Flows(ctx context.Context, src, sink NodeSelect, limit int) (*FlowsResult, error) {
	if src.Line <= 0 || sink.Line <= 0 {
		return nil, fmt.Errorf("source.line and sink.line (1-based) are required")
	}
	if limit <= 0 || limit > 30 {
		limit = 8
	}
	res := &FlowsResult{Source: src, Sink: sink, SourceNodes: []NodeInfo{}, SinkNodes: []NodeInfo{}, Flows: []Flow{}}
	srcNodes, err := e.NodesAt(ctx, src.File, src.Line, src.Function, 100)
	if err != nil {
		return nil, err
	}
	sinkNodes, err := e.NodesAt(ctx, sink.File, sink.Line, sink.Function, 100)
	if err != nil {
		return nil, err
	}
	res.SourceNodes = srcNodes
	res.SinkNodes = sinkNodes
	srcKind, srcOK := chooseNode(srcNodes, src, true)
	sinkKind, sinkOK := chooseNode(sinkNodes, sink, false)
	if !srcOK {
		res.Note = fmt.Sprintf("no CPG node matches source at %s:%d (function=%s, name=%s, kind=%s)", src.File, src.Line, src.Function, src.Name, src.Kind)
		return res, nil
	}
	if !sinkOK {
		res.Note = fmt.Sprintf("no expression CPG node matches sink at %s:%d (function=%s, name=%s, kind=%s)", sink.File, sink.Line, sink.Function, sink.Name, sink.Kind)
		return res, nil
	}
	res.SourceKind = srcKind
	res.SinkKind = sinkKind
	body := fmt.Sprintf(`val msSrc = %s.l;
val msSink = %s.l;
val srcs = %s;
val sinks = %s;
val flows = sinks.reachableByFlows(srcs).l.take(%d);
WB.arr(flows.map(%s))`,
		methodScopeExpr(src), methodScopeExpr(sink),
		nodeSetExpr("msSrc", srcKind, src, true), nodeSetExpr("msSink", sinkKind, sink, true),
		limit, flowMapperScala)
	var raw [][]FlowStep
	if err := e.Client.Query(ctx, body, &raw); err != nil {
		return nil, err
	}
	for _, steps := range raw {
		res.Flows = append(res.Flows, Flow{Steps: steps})
	}
	res.Reachable = len(res.Flows) > 0
	if !res.Reachable {
		res.Note = "Joern data-flow engine found no path between the selected nodes; unresolved dynamic dispatch or missing models can cause false negatives, judge with source context"
	}
	return res, nil
}

// TraceVariable tracks a local/parameter: its occurrences, assignments and
// data-flow paths from the variable to calls within the function scope.
func (e *Evidence) TraceVariable(ctx context.Context, variable, function, file string, limit int) (*VariableTrace, error) {
	if variable == "" {
		return nil, fmt.Errorf("variable name is required")
	}
	if limit <= 0 || limit > 30 {
		limit = 8
	}
	res := &VariableTrace{Variable: variable, Functions: []FunctionRef{}, Occurrences: []NodeInfo{}, Assignments: []NodeInfo{}, Flows: []Flow{}}
	refs, err := e.FindFunctions(ctx, function, file, 10)
	if err != nil {
		return nil, err
	}
	res.Functions = refs
	if function == "" && file == "" {
		res.Note = "function or file scope is required for trace_variable"
		return res, nil
	}
	ms := methodScopeExpr(NodeSelect{File: file, Function: function}) + ".take(30).l"
	body := fmt.Sprintf(`val ms = %s;
val v = %s;
val occ = ms.ast.isIdentifier.filter(i => i.name == v).take(%d).l.map(i => WB.obj("kind" -> WB.str("identifier"), "name" -> WB.str(i.name), "code" -> WB.str(i.code), "file" -> WB.str(i.method.filename), "function" -> WB.str(i.method.name), "line" -> i.lineNumber.getOrElse(0).toString));
val assigns = ms.ast.isCall.filter(c => c.name == "<operator>.assignment").take(300).l.filter(c => { val lhs = c.argument.l.headOption.map(_.code).getOrElse(""); lhs == v || lhs.startsWith("var " + v) || lhs.endsWith(" " + v) }).map(c => WB.obj("kind" -> WB.str("assignment"), "name" -> WB.str(v), "code" -> WB.str(c.code), "file" -> WB.str(c.method.filename), "function" -> WB.str(c.method.name), "line" -> c.lineNumber.getOrElse(0).toString));
val calls = ms.ast.isCall.filter(c => !c.name.startsWith("<operator>"));
val ids = ms.ast.isIdentifier.filter(i => i.name == v);
val flows = calls.reachableByFlows(ids).l.take(%d);
WB.obj("occurrences" -> WB.arr(occ), "assignments" -> WB.arr(assigns), "flows" -> WB.arr(flows.map(%s)))`,
		ms, ScalaStr(variable), limit, limit, flowMapperScala)
	var raw struct {
		Occurrences []NodeInfo   `json:"occurrences"`
		Assignments []NodeInfo   `json:"assignments"`
		Flows       [][]FlowStep `json:"flows"`
	}
	if err := e.Client.Query(ctx, body, &raw); err != nil {
		return nil, err
	}
	res.Occurrences = raw.Occurrences
	res.Assignments = raw.Assignments
	for _, steps := range raw.Flows {
		res.Flows = append(res.Flows, Flow{Steps: steps})
	}
	if len(res.Flows) == 0 {
		res.Note = "Joern found no data-flow path from identifiers of this variable to calls in scope"
	}
	return res, nil
}

// DataDependenciesAt returns the data dependencies of the expressions on a
// source line: sink calls, parameter sources, flows from parameters to sinks
// and earlier calls in the same function as context.
func (e *Evidence) DataDependenciesAt(ctx context.Context, file string, line int, function string, limit int) (*Dependencies, error) {
	if line <= 0 {
		return nil, fmt.Errorf("line must be positive")
	}
	if file == "" && function == "" {
		return nil, fmt.Errorf("file or function is required")
	}
	if limit <= 0 || limit > 30 {
		limit = 5
	}
	res := &Dependencies{Nodes: []NodeInfo{}, SinkCalls: []NodeInfo{}, ParamSources: []NodeInfo{}, Flows: []Flow{}, ContextCalls: []CallRef{}}
	nodes, err := e.NodesAt(ctx, file, line, function, 100)
	if err != nil {
		return nil, err
	}
	res.Nodes = nodes
	ms := methodScopeExpr(NodeSelect{File: file, Function: function}) + ".take(30).l"
	sinkFilter := fmt.Sprintf(`ms.ast.isCall.filter(c => c.lineNumber.contains(%d) && !c.name.startsWith("<operator>"))`, line)
	body := fmt.Sprintf(`val ms = %s;
val sinksForFlows = %s.take(%d);
val flows = sinksForFlows.reachableByFlows(ms.parameter.take(60)).l.take(%d);
val ctxCalls = ms.ast.isCall.filter(c => !c.name.startsWith("<operator>")).take(120).l.filter(c => c.lineNumber.exists(l => l < %d)).map(c => WB.obj("name" -> WB.str(c.name), "full_name" -> WB.str(c.methodFullName), "code" -> WB.str(c.code), "line" -> c.lineNumber.getOrElse(0).toString, "callee_file" -> WB.str("")));
val sinkNodes = %s.take(%d).l.map(c => WB.obj("kind" -> WB.str("call"), "name" -> WB.str(c.name), "code" -> WB.str(c.code), "file" -> WB.str(c.method.filename), "function" -> WB.str(c.method.name), "line" -> c.lineNumber.getOrElse(0).toString));
val paramNodes = ms.parameter.take(60).l.map(p => WB.obj("kind" -> WB.str("parameter"), "name" -> WB.str(p.name), "code" -> WB.str(p.code), "file" -> WB.str(""), "function" -> WB.str(""), "line" -> p.lineNumber.getOrElse(0).toString));
WB.obj("sink_calls" -> WB.arr(sinkNodes), "parameter_sources" -> WB.arr(paramNodes), "flows" -> WB.arr(flows.map(%s)), "context_calls" -> WB.arr(ctxCalls))`,
		ms, sinkFilter, limit, limit, line, sinkFilter, limit, flowMapperScala)
	var raw struct {
		SinkCalls    []NodeInfo   `json:"sink_calls"`
		ParamSources []NodeInfo   `json:"parameter_sources"`
		Flows        [][]FlowStep `json:"flows"`
		ContextCalls []CallRef    `json:"context_calls"`
	}
	if err := e.Client.Query(ctx, body, &raw); err != nil {
		return nil, err
	}
	res.SinkCalls = raw.SinkCalls
	res.ParamSources = raw.ParamSources
	res.ContextCalls = raw.ContextCalls
	for _, steps := range raw.Flows {
		res.Flows = append(res.Flows, Flow{Steps: steps})
	}
	if len(res.SinkCalls) == 0 {
		res.Note = "no non-operator call found at that line; pass an explicit line containing a call expression"
	} else if len(res.Flows) == 0 {
		res.Note = "no data-flow path from method parameters to the sink call was found; the value may come from a field, global or a callee return value"
	}
	return res, nil
}

// TypeContext returns the CPG view of a class/struct type if the language
// frontend created a type declaration node for it.
func (e *Evidence) TypeContext(ctx context.Context, name, file string) (*TypeContext, error) {
	if name == "" {
		return nil, fmt.Errorf("type name is required")
	}
	conds := fmt.Sprintf("(t.name == %s || t.fullName == %s)", ScalaStr(name), ScalaStr(name))
	if f := normFile(file); f != "" {
		conds += " && " + fileCond("t", f)
	}
	body := fmt.Sprintf(`val ts = cpg.typeDecl.filter(t => %s).take(5);
WB.arr(ts.l.map(t => WB.obj("name" -> WB.str(t.name), "full_name" -> WB.str(t.fullName), "file" -> WB.str(t.filename), "line" -> t.lineNumber.getOrElse(0).toString, "members" -> WB.arr(t.member.l.map(mm => WB.obj("name" -> WB.str(mm.name), "type" -> WB.str(mm.typeFullName), "code" -> WB.str(mm.code)))), "methods" -> WB.arr(t.method.l.take(60).l.map(m => %s)))))`, conds, methodObjScala)
	var raw []struct {
		Name     string        `json:"name"`
		FullName string        `json:"full_name"`
		File     string        `json:"file"`
		Line     int           `json:"line"`
		Members  []MemberInfo  `json:"members"`
		Methods  []FunctionRef `json:"methods"`
	}
	if err := e.Client.Query(ctx, body, &raw); err != nil {
		return nil, err
	}
	for _, t := range raw {
		if t.Name == "" || t.File == "/" || strings.Contains(t.File, ":") {
			continue
		}
		out := &TypeContext{Found: true, Name: t.Name, FullName: t.FullName, File: t.File, Line: t.Line, Members: t.Members}
		for _, m := range t.Methods {
			if !isPseudoMethod(m.Name) {
				out.Methods = append(out.Methods, m)
			}
		}
		return out, nil
	}
	return &TypeContext{Found: false, Name: name, Note: "no user-defined type declaration found in the CPG; the language frontend may not model this type (use repository text search for its declaration)"}, nil
}
