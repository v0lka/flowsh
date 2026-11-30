package ps

import (
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/v0lka/flowsh/engine"
)

// StylePS names the dialect the result was lowered from. It is the value the
// composition layer uses to tell a PowerShell result from a bash one.
const StylePS = "ps"

// Options tunes lowering. The zero value is a valid, non-Windows configuration;
// use Lower for the host-default behaviour.
type Options struct {
	// Windows records that the analysis targets a Windows host, enabling the
	// Registry provider's Windows-specific reading of a path. It does not gate
	// the *effect* of a registry write: persistence is a property of the command,
	// not of the host the analysis runs on, so a registry target always
	// lowers to Persist — only the note differs.
	Windows bool
}

// Result is the outcome of lowering one normalized PowerShell program into the
// effect IR. It mirrors the binder's Result so the two compose uniformly.
type Result struct {
	Style           string                 `json:"style"`
	Effects         []engine.Effect        `json:"effects"`
	Destructiveness engine.Destructiveness `json:"destructiveness"`
	// Derivations justifies every reported effect with the concrete source atoms
	// (command, operand, redirect, source, sink) it rests on. It is analysis
	// metadata for the why-trace, not part of the serialized result.
	Derivations []engine.Derivation `json:"-"`
	// Conservative is true when the outcome includes a ⊤ (CodeExec) effect
	// because a construct could not be bounded.
	Conservative bool     `json:"conservative"`
	Notes        []string `json:"notes,omitempty"`
}

// Encode returns the canonical indented JSON of the result.
func (r *Result) Encode() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// cmdletIndex maps a lower-cased cmdlet name onto its canonical spelling so
// lookups are case-insensitive, as PowerShell's are.
var cmdletIndex = func() map[string]string {
	m := make(map[string]string, len(Cmdlets))
	for k := range Cmdlets {
		m[strings.ToLower(k)] = k
	}
	return m
}()

// Lower lowers a parsed program into the effect IR, using the host's provider
// configuration.
func Lower(p *Program) *Result {
	return LowerWith(p, Options{Windows: runtime.GOOS == "windows"})
}

// LowerWith is Lower with explicit options.
func LowerWith(p *Program, opts Options) *Result {
	return lowerWithBudget(p, opts, defaultBudget)
}

// lowerWithBudget is LowerWith with an explicit abstract-execution budget. The
// budget is a parameter rather than a constant so that the exhaustion path is
// reachable from a small program: driving it through a source with
// defaultBudget statements would need ~350 KB of source, which is outside the
// parser's structural bounds (see maxSourceBytes) and would therefore never
// reach the lowering stage at all.
func lowerWithBudget(p *Program, opts Options, budget int) (res *Result) {
	l := &lowerer{
		prog:        p,
		windows:     opts.Windows,
		aliases:     map[string]aliasBinding{},
		state:       NewState(),
		budget:      budget,
		envEmitted:  map[string]bool{},
		pipeNet:     map[int]bool{},
		pipeAlias:   map[int]*pipeAliasInfo{},
		pipeInTaint: map[int]engine.Taint{},
		staged:      map[string]bool{},
	}
	// Lowering never panics (SECURITY.md): an exhausted analysis budget or an
	// internal error is converted into a ⊤ conclusion that preserves every
	// effect discovered so far, mirroring the bash frontend's Exec recovery.
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		if _, ok := rec.(budgetError); !ok {
			l.top("internal error during lowering")
		} else {
			l.top("analysis budget exhausted")
		}
		res = &Result{Style: StylePS}
		l.finish(res)
	}()
	r := &Result{Style: StylePS}
	if p == nil {
		l.top("nil program")
		l.finish(r)
		return r
	}
	if p.Top {
		reason := p.Reason
		if reason == "" {
			reason = "unparseable program"
		}
		l.top(reason)
		l.finish(r)
		return r
	}
	for _, s := range p.Stmts {
		if s == nil {
			continue
		}
		l.step()
		l.stmt(s)
	}
	// A tree that recovered from ERROR/MISSING nodes was lowered
	// best-effort: however complete the surviving statements look, the
	// source is syntactically incomplete and real PowerShell would refuse
	// to run it. The report must never read as a clean result — the
	// conservative flag stays set beside a ⊤ that covers what the
	// incomplete script implies, with a note naming the recovered parse (a
	// parse failure is never reported as a clean result).
	if p.Errors {
		hasTop := false
		for _, e := range l.effects {
			if e.Kind == engine.KindCodeExec && e.Target.IsTop() {
				hasTop = true
				break
			}
		}
		if hasTop {
			l.conservative = true
			l.note("parse recovered from incomplete syntax; what the incomplete script implies is covered by the conservative report")
		} else {
			l.top("parse recovered from incomplete syntax")
		}
	}
	l.finish(r)
	return r
}

// stmt lowers one normalized statement; it is the single dispatch point used
// for the program's top-level statements and for an assignment's right-hand
// side alike.
func (l *lowerer) stmt(s *Stmt) {
	prevPipe := l.curPipe
	l.curPipe = s.Pipe
	defer func() { l.curPipe = prevPipe }()
	switch s.Kind {
	case KindCommand:
		// Record a declared alias only after it has been lowered, so it
		// affects the statements that follow it and nothing before.
		l.applyAliasDecl(s.Cmd)
		mark := len(l.effects)
		l.command(s)
		// Finding 94: a credential copied into a file by this command is
		// credential material for the commands that follow, and a read of a
		// file an earlier command staged is itself a secret read — so the
		// upload that follows pairs exactly like an upload of the credential.
		engine.ApplySecretStaging(l.effects[mark:], l.staged)
	case KindAssignment:
		// The right-hand side runs first: its effects justify the value's
		// provenance at the moment the assignment binds it.
		rhsMark := len(l.effects)
		if a := s.Assign; a != nil {
			for _, rs := range a.RHS {
				if rs == nil {
					continue
				}
				l.step()
				l.stmt(rs)
			}
		}
		l.assignment(s.Assign, l.effects[rhsMark:])
	case KindTop:
		l.top(s.Reason)
	case KindNetEgress:
		// A member download/upload call on a receiver of unknown type: the
		// transfer is the fact, the receiver is the uncertainty, so the
		// effect is NetEgress(⊤) and the result stays conservative.
		e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeDirect, true)
		l.emitEff(e, atom(engine.AtomCommand, s.Reason, s.Pos))
		l.conservative = true
		l.note("⊤ %s on a receiver of unknown type → NetEgress(⊤)", s.Reason)
	case KindIf:
		l.ifStmt(s.If)
	case KindLoop:
		l.loopStmt(s.Loop)
	case KindTry:
		l.tryStmt(s.Try)
	case KindRedirect:
		// A pipeline-level redirection with no command stage ($x > f): only the
		// redirection acts on the filesystem.
		l.lowerRedirs("", s.Pos, s.Redirs)
	case KindEnvRead:
		// A bare expression stage that reads the environment (Finding 109):
		// report the reads, and carry their provenance to the pipeline stages
		// that consume the value, so `$env:SECRET > f` writes secret-bearing
		// content and `$env:SECRET | Set-Content \\host\share\f` pairs.
		l.emitEnvReads("expression", s.Pos, s.EnvReads)
		if s.Pipe != 0 {
			l.pipeInTaint[s.Pipe] = l.pipeInTaint[s.Pipe].Join(envRefsTaint(s.EnvReads))
		}
	}
}

// envRefsTaint is the provenance a set of environment reads carries: the
// environment label, plus the secret label for a credential-shaped name.
func envRefsTaint(names []string) engine.Taint {
	t := engine.TaintBottom()
	for _, n := range names {
		t = t.Join(engine.TaintOf(engine.TaintEnv))
		if engine.SecretEnvName(n) {
			t = t.Join(engine.TaintOf(engine.TaintSecret))
		}
	}
	return t
}

// stmtsExec lowers a structured body (a branch, loop or handler body),
// charging the budget per statement.
func (l *lowerer) stmtsExec(ss []*Stmt) {
	for _, s := range ss {
		if s == nil {
			continue
		}
		l.step()
		l.stmt(s)
	}
}

// condTruthy decides a condition only when the condition word is a *literal
// constant*: $true, $false, $null, a numeric literal, or a whole quoted string
// literal. PowerShell truthiness for those is: $false/$null, the number 0 and
// the empty string are false, every other literal is true — in particular a
// non-empty *string* is true whatever it spells, so the strings "0" and "false"
// are truthy (unlike the boolean/number constants of the same spelling).
//
// Any other condition — a cmdlet call (Get-Item x), an operator expression
// ($a -eq $b, $n -lt 3), a variable — is not decidable from the text, so it is
// reported unresolved: the caller then keeps every arm that is not
// known-false, exactly as ADR-0014 requires. Deciding such a condition as
// "certainly true" would drop the sibling arms and bind a value from a branch
// that may never run.
func condTruthy(w *Word) (truth, known bool) {
	if w == nil {
		return false, false
	}
	t := strings.TrimSpace(w.Text)
	switch strings.ToLower(t) {
	case "$true":
		return true, true
	case "$false", "$null":
		return false, true
	}
	if v, ok := numericLiteral(t); ok {
		return v != 0, true
	}
	// A double-quoted literal that interpolates is not a constant.
	if inner, ok := wholeQuoted(t); ok {
		if t[0] == '"' && strings.ContainsAny(inner, "$`") {
			return false, false
		}
		return inner != "", true
	}
	return false, false
}

// ifStmt lowers an if/elseif…/else statement: every arm whose condition is not
// known-false runs in a forked Σ; the results join to a least upper bound. A
// known-true arm reached without a preceding unresolved arm decides the whole
// conditional. Each arm's condition pipeline (its Head) is lowered first,
// because PowerShell evaluates the condition before deciding the branch — an
// `if (Remove-Item -Force C:\x) { }` deletes the file.
func (l *lowerer) ifStmt(is *IfStmt) {
	if is == nil {
		return
	}
	l.step()
	base := l.state
	var reached []*State // final states of executable arms
	decided := false
	for i := range is.Arms {
		br := &is.Arms[i]
		l.stmtsExec(br.Head)
		ev := l.evalWord(br.Cond)
		l.emitEnvReads("if", br.Pos, ev.EnvReads)
		truth, known := condTruthy(br.Cond)
		switch {
		case known && truth:
			// This arm certainly runs — but only if no earlier unresolved arm
			// could have short-circuited it.
			if len(reached) == 0 {
				l.state = base.Clone()
				l.stmtsExec(br.Body)
				reached = append(reached, l.state)
				l.state = base
				decided = true
			} else {
				// An earlier unresolved arm might be false, so this arm may
				// still run: fork it too.
				l.state = base.Clone()
				l.stmtsExec(br.Body)
				reached = append(reached, l.state)
				l.state = base
			}
		case known:
			// known-false: the arm cannot run.
		default:
			l.state = base.Clone()
			l.stmtsExec(br.Body)
			reached = append(reached, l.state)
			l.state = base
		}
		if decided {
			break
		}
	}
	if !decided {
		// The else body runs when no arm certainly matched: certainly (all
		// false) or possibly (some condition unresolved).
		if len(is.Else) > 0 {
			l.state = base.Clone()
			l.stmtsExec(is.Else)
			reached = append(reached, l.state)
			l.state = base
		}
		if len(reached) == 0 {
			// Every condition is known-false and there is no else: the whole
			// conditional is dead code, Σ untouched.
			return
		}
		if len(is.Else) == 0 {
			// Without an else the fall-through (no arm matched) is itself a
			// reachable path carrying the pre-branch state.
			reached = append(reached, base)
		}
	}
	// A decided conditional leaves exactly the deciding arm's final state.
	l.state = joinAll(reached)
}

// joinAll folds a set of branch-final states into their least upper bound.
func joinAll(states []*State) *State {
	var out *State
	for _, s := range states {
		out = JoinStates(out, s)
	}
	return out
}

// loopStmt lowers a foreach/for/while/do loop. A foreach over a statically
// known literal list or literal range iterates exactly; every other loop runs
// its body once (the sound single-iteration convention the bash frontend uses
// for undecidable loops) under the step budget. The loop's header clauses are
// lowered first: a foreach iterable, a while/do condition and a for header are
// all evaluated by PowerShell, so the commands in them run.
func (l *lowerer) loopStmt(lp *LoopStmt) {
	if lp == nil {
		return
	}
	l.step()
	l.stmtsExec(lp.Head)
	switch lp.Text {
	case "foreach":
		var ev evaluatedWord
		if lp.Iter != nil {
			ev = l.evalWord(lp.Iter)
			l.emitEnvReads(lp.Text, lp.Pos, ev.EnvReads)
		}
		if lp.Var != nil && lp.Var.VarName != "" {
			if elems, ok := l.foreachElems(lp, ev); ok {
				for _, e := range elems {
					l.step()
					l.state.Set(lp.Var.VarName, e, ev.Taint)
					l.stmtsExec(lp.Body)
				}
				return
			}
		}
		// An unresolved iterable: one iteration with the loop variable
		// set-but-unknown, carrying the iterable's provenance.
		if lp.Var != nil && lp.Var.VarName != "" {
			l.state.SetUnknown(lp.Var.VarName, ev.Taint)
		}
		l.stmtsExec(lp.Body)
		l.note("foreach: unresolved iterable %s → one iteration", quoteTarget(iterText(lp)))
	case "while", "do":
		truth, known := false, false
		if lp.Cond != nil {
			l.emitEnvReads(lp.Text, lp.Pos, l.evalWord(lp.Cond).EnvReads)
			truth, known = condTruthy(lp.Cond)
		}
		if known && !truth && lp.Text == "while" {
			l.note("while: known-false condition → body skipped")
			return
		}
		l.stmtsExec(lp.Body)
		l.note("%s: undecidable iteration count → run once", lp.Text)
	default: // "for"
		l.stmtsExec(lp.Body)
		l.note("for: undecidable iteration count → run once")
	}
}

func iterText(lp *LoopStmt) string {
	if lp.Iter != nil {
		return lp.Iter.Text
	}
	return ""
}

// foreachElems returns the exact values a foreach iterates, when the analysis
// can determine them: the elements of a literal range (1..3 → 1, 2, 3) or of a
// literal comma list ('a.txt','b.txt'). It reports ok=false for anything else —
// in particular for an iterable that carries a command, whose *output* is
// run-time data: its source text is not a value and must never be bound as one
// (the iterable itself is lowered through Head instead).
func (l *lowerer) foreachElems(lp *LoopStmt, ev evaluatedWord) ([]string, bool) {
	if len(lp.Head) != 0 {
		return nil, false
	}
	// A literal range iterates exactly, whether it is written literally (1..3)
	// or evaluates to one (1..$n with $n known).
	if lo, hi, ok := literalRange(iterText(lp)); ok {
		return rangeElems(lo, hi), true
	}
	if ev.Known {
		if lo, hi, ok := literalRange(ev.Text); ok {
			return rangeElems(lo, hi), true
		}
		if hasRangeOp(ev.Text) {
			// A range the analysis cannot expand exactly (a dynamic bound, or
			// one wider than maxRangeIterations): its elements are unknown.
			return nil, false
		}
	}
	// A literal list iterates exactly, each element evaluated on its own
	// (quotes stripped per element); a single literal value is a one-element
	// list.
	return l.literalElements(splitTopLevelCommas(iterText(lp)))
}

// rangeElems expands an inclusive integer range into its elements. The
// PowerShell range operator counts in either direction (3..1 yields 3, 2, 1),
// so a descending range is expanded descending rather than as an empty list —
// an empty list would silently drop the loop body's effects.
func rangeElems(lo, hi int) []string {
	step := 1
	if hi < lo {
		step = -1
	}
	out := make([]string, 0, abs(hi-lo)+1)
	for v := lo; ; v += step {
		out = append(out, strconv.Itoa(v))
		if v == hi {
			break
		}
	}
	return out
}

// abs returns the absolute value of n.
func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// literalElements evaluates each comma-separated element of a literal list
// and reports whether every one is statically known.
func (l *lowerer) literalElements(parts []string) ([]string, bool) {
	if len(parts) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		e := l.evalWordTextStr(p)
		if !e.Known {
			return nil, false
		}
		out = append(out, e.Text)
	}
	return out, true
}

// tryStmt lowers a try/catch…/finally statement: the body and the handlers
// both run, a deliberate conservative superset of the runtime's either/or.
func (l *lowerer) tryStmt(ts *TryStmt) {
	if ts == nil {
		return
	}
	l.step()
	l.stmtsExec(ts.Body)
	l.stmtsExec(ts.Catch)
	l.stmtsExec(ts.Finally)
	l.note("try: body and handler both lowered (conservative superset)")
}

// ===========================================================================
// Session-state cmdlets
// ===========================================================================

// mutateState applies the session-state transfer of the state-mutating
// cmdlets: Set-Location moves $pwd, Set-Variable/New-Variable and Set-Item
// Variable: write variables, Clear-Variable and Remove-Item Variable: unset
// them. Every effect the cmdlet itself reports is unchanged — this only
// updates Σ so later reads resolve.
func (l *lowerer) mutateState(c *Command, canonical string) {
	// The Alias: provider rebinds names without going through Set-Alias, so it
	// is applied here, beside the Variable: provider.
	l.mutateAliasProvider(c, canonical)
	switch strings.ToLower(canonical) {
	case "set-location", "push-location":
		// cd /tmp — the target is the first path parameter or operand. A
		// relative location (`cd ..`, `cd .aws`) is resolved against the
		// location tracked so far, so `cd ..; Get-Content .aws\config` keeps
		// the secret path the earlier cd established (Finding 100).
		for _, b := range c.Bindings {
			if b.Param != nil && pathParam(b.Param.Bare()) && b.Value != nil {
				l.applyLocation(l.resolvePath(b.Value))
				return
			}
		}
		for _, a := range c.Args {
			if a != nil {
				l.applyLocation(l.resolvePath(a))
				return
			}
		}
		l.state.SetUnknown("pwd", engine.TaintBottom())
	case "pop-location":
		// The popped location is whatever Push-Location saved — unknowable.
		l.state.SetUnknown("pwd", engine.TaintBottom())
	case "set-variable", "new-variable":
		name, value := l.namedValueBinding(c, "name", "value")
		if name == "" {
			return
		}
		l.bindVar(name, value, "=")
		l.note("$%s := (Set-Variable)", name)
	case "clear-variable", "remove-variable", "rv":
		// Clear-Variable / Remove-Variable / rv unset the named variables,
		// whether the name is named (-Name x) or positional (rv x).
		for _, n := range l.variableNameTargets(c) {
			l.state.Unset(n)
			l.note("$%s unset (%s)", n, cmdLabel(c, canonical))
		}
	case "set-item", "remove-item":
		// Variable:\x targets mutate session state; every other target is
		// reported by the spec path above.
		for _, b := range c.Bindings {
			if b.Param != nil && pathParam(b.Param.Bare()) && b.Value != nil {
				l.applyVariablePath(c, b.Value, canonical)
			}
		}
		for _, a := range c.Args {
			if a != nil {
				l.applyVariablePath(c, a, canonical)
			}
		}
	}
}

// applyLocation moves $pwd to a known location, or marks it unknown.
func (l *lowerer) applyLocation(t resolvedTarget) {
	if t.eval.Known && t.eval.Text != "" {
		l.state.Set("pwd", t.eval.Text, t.eval.Taint)
		l.note("$pwd := %s", t.eval.Text)
		return
	}
	l.state.SetUnknown("pwd", engine.TaintBottom())
}

// applyVariablePath recognises a Variable:\x target of Set-Item /
// Remove-Item and writes or unsets that session variable. The provider
// separator after `Variable:` is not part of the variable name, so
// `Variable:\x` names $x.
func (l *lowerer) applyVariablePath(c *Command, w *Word, canonical string) {
	raw := unbrace(w.Text)
	if !strings.HasPrefix(strings.ToLower(raw), "variable:") {
		return
	}
	name := strings.TrimLeft(raw[len("variable:"):], `\/`)
	if name == "" || strings.ContainsAny(name, `\/`) {
		return
	}
	if strings.EqualFold(canonical, "set-item") {
		_, value := l.namedValueBinding(c, "", "value")
		l.bindVar(name, value, "=")
		l.note("$%s := (Set-Item Variable:)", name)
		return
	}
	l.state.Unset(name)
	l.note("$%s unset (Remove-Item Variable:)", name)
}

// variableNameTargets collects the session-variable names a state-mutating
// cmdlet acts on: the -Name parameter's value (quoted or not) and, when no
// -Name is given, the first positional operand (Clear-Variable x,
// `rv x`).
func (l *lowerer) variableNameTargets(c *Command) []string {
	var out []string
	add := func(text string) {
		if n, ok := plainVarName(unbrace(unquoteWord(text))); ok {
			out = append(out, n)
		}
	}
	for _, b := range c.Bindings {
		if b.Param != nil && b.Value != nil && strings.EqualFold(b.Param.Bare(), "name") {
			add(b.Value.Text)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, a := range c.Args {
		if a != nil {
			// The first operand is the variable name of the positional form.
			add(a.Text)
			break
		}
	}
	return out
}

// namedValueBinding extracts a named parameter's name and evaluated value.
// Parameter matching is case-insensitive, as PowerShell's is; the name is
// unquoted, so `-Name 'h'` names $h. When no -Name parameter is present, the
// positional form Set-Variable x 'v' supplies the name and the value from the
// operands.
func (l *lowerer) namedValueBinding(c *Command, nameParamName, valueParamName string) (string, evaluatedWord) {
	var name string
	var value evaluatedWord
	for _, b := range c.Bindings {
		if b.Param == nil {
			continue
		}
		switch {
		case strings.EqualFold(b.Param.Bare(), nameParamName) || isParamPrefix(b.Param.Bare(), nameParamName):
			if b.Value != nil {
				if n, ok := plainVarName(unbrace(unquoteWord(b.Value.Text))); ok {
					name = n
				}
			}
		case strings.EqualFold(b.Param.Bare(), valueParamName) || isParamPrefix(b.Param.Bare(), valueParamName):
			if b.Value != nil {
				l.step()
				value = evalWordText(b.Value, l.state)
			}
		}
	}
	if name == "" {
		// The positional form: the first operand is the variable name and the
		// second its value (Set-Variable x 'v.txt').
		if len(c.Args) >= 1 && c.Args[0] != nil {
			if n, ok := plainVarName(unbrace(unquoteWord(c.Args[0].Text))); ok {
				name = n
				if len(c.Args) >= 2 && c.Args[1] != nil {
					l.step()
					value = evalWordText(c.Args[1], l.state)
				}
			}
		}
	}
	return name, value
}

// ===========================================================================
// Analysis budget
// ===========================================================================

// defaultBudget bounds the abstract-lowering work: statements, loop
// iterations and word evaluations draw on it. It is a deterministic step
// counter, not a wall-clock budget, so a result never depends on host load and
// the race detector needs no special case (unlike the parse budget,
// ADR-0012/0013). The order matches the bash frontend's step budget
// (ADR-0006).
const defaultBudget = 50000

// budgetError panics out of the lowering loop when the budget is exhausted;
// LowerWith recovers it and records the ⊤ conclusion.
type budgetError struct{}

// step charges one unit of lowering work and panics with budgetError when the
// budget is exhausted.
func (l *lowerer) step() {
	if l.budget <= 0 {
		panic(budgetError{})
	}
	l.budget--
}

// ===========================================================================
// Lowering
// ===========================================================================

type lowerer struct {
	prog         *Program
	windows      bool
	effects      []engine.Effect
	ders         []engine.Derivation
	notes        []string
	conservative bool
	bump         engine.Destructiveness
	// aliases holds the aliases declared by the source *before* the statement
	// currently being lowered, keyed by folded name, together with the
	// ScopedItemOptions that decide whether a later declaration may replace
	// them. Resolution is therefore order-aware: an alias only rewrites the
	// calls that follow its declaration, as in PowerShell (a later Set-Alias
	// must not rewrite an earlier call), and a Constant/ReadOnly binding is not
	// replaced at all.
	aliases map[string]aliasBinding
	// aliasStateUnknown records that a declaration or an Import-Alias could
	// have rebound a name this analysis cannot name (an unresolvable alias name,
	// a file of definitions): every later call then degrades to ⊤ rather than
	// describing a built-in alias it may no longer be.
	aliasStateUnknown bool
	// primsCache memoizes, per function key, the download primitives of the
	// function's reachable closure (downloadPrimitivesFor); bodyPrimsCache
	// memoizes the primitives of one body's own text; refsCache memoizes,
	// per function key, the defined functions its body names. Together they
	// keep the body-text scan of an opaque-function call linear in the
	// program regardless of how often the function is called, and all are
	// per-lowering state: nothing survives the call.
	primsCache     map[string][]string
	bodyPrimsCache map[string][]string
	refsCache      map[string][]string
	// state is the abstract variable environment Σ: values the script
	// assigns, consulted when a word references a variable so statically-known
	// values can lower to concrete targets.
	state *State
	// budget bounds the lowering work; see defaultBudget.
	budget int
	// envEmitted deduplicates the EnvRead effects word evaluations request, so
	// a value referenced ten times reports one read.
	envEmitted map[string]bool
	// gatedEgress records that the egress gate dropped a literal target during
	// the command currently being lowered, so the intrinsic ProcSpawn fallback
	// knows the command would otherwise contribute no effect.
	gatedEgress bool
	// pipeNet records, per pipeline group, whether a network egress was emitted
	// in an earlier stage of the pipeline, so a later code-execution sink in the
	// same pipeline can be marked as the cradle sink (fetched content reaching a
	// shell/interpreter — the download cradle).
	pipeNet map[int]bool
	// pipeAlias records, per pipeline group, the alias items an earlier stage
	// enumerated (`Get-Alias …`, `Get-ChildItem Alias:…`), so a later
	// Remove-Item/Clear-Item fed by the pipeline unbinds them. The provider
	// deletes aliases from the table name resolution falls back to, so leaving
	// this spelling unmodelled kept a removed built-in alias in force.
	pipeAlias map[int]*pipeAliasInfo
	// curPipe is the pipeline group of the statement being lowered (0 when it
	// is not part of a pipeline).
	curPipe int
	// pipeInTaint records, per pipeline group, the provenance an expression
	// stage carried into the pipeline (`$env:SECRET | …`, Finding 109), so the
	// stages that consume the value — a file write, a UNC upload — inherit it.
	pipeInTaint map[int]engine.Taint
	// staged is the set of path keys (engine.PathKey) an earlier command wrote
	// with credential material, so a later read of one is a secret source and
	// the upload that follows pairs with it (Finding 94). It persists across
	// statements, in lowering order, and is never narrowed.
	staged map[string]bool
}

// emitEff records one effect together with the derivation that justifies it,
// citing the concrete source atoms (command, operand, redirect, source, sink).
func (l *lowerer) emitEff(e engine.Effect, atoms ...engine.Atom) {
	if e.Kind == engine.KindNetEgress && l.curPipe != 0 {
		l.pipeNet[l.curPipe] = true
	}
	l.effects = append(l.effects, e)
	l.ders = append(l.ders, engine.Derivation{Effect: e, Atoms: atoms, Rules: []string{ruleForKind(e.Kind)}})
}

func (l *lowerer) note(format string, args ...any) {
	l.notes = append(l.notes, fmt.Sprintf(format, args...))
}

// top records a ⊤ conclusion: a CodeExec effect over the any-target scope,
// flagged conservative, with the reason in the notes. Every path that cannot
// bound its input funnels through here.
func (l *lowerer) top(reason string) {
	l.emitEff(topEffect(engine.ModeDirect), atom(engine.AtomLiteral, reason, Pos{}))
	l.conservative = true
	l.note("⊤ %s → CodeExec(⊤)", reason)
}

// emitTopCodeExec records a ⊤ CodeExec, marking it as the sink of a network
// data flow when an earlier stage of the same pipeline carried a network egress
// — the download cradle (fetched content reaching a code-execution sink). The
// flow is established from the pipeline's value flow, never from the mere
// co-occurrence of an egress and a sink, so a canonical cradle verdict is
// always backed by the flow it ships.
func (l *lowerer) emitTopCodeExec(mode engine.EffectMode, atoms ...engine.Atom) {
	e := topEffect(mode)
	if l.curPipe != 0 && l.pipeNet[l.curPipe] {
		e.NetFlow = engine.FlowCradle
	}
	l.emitEff(e, atoms...)
}

// canonicalCmdlet returns the canonical spelling of name if it is a known
// cmdlet (case-insensitively).
func canonicalCmdlet(name string) (string, bool) {
	c, ok := cmdletIndex[strings.ToLower(name)]
	return c, ok
}

// opaqueShellFunc lowers a call that lands on a function defined in the
// script: the body is opaque at the binding layer (ADR-0014), so the call is
// a transitive ⊤. The body's TEXT is source the script author wrote: a
// download primitive inside it is a network fact the walk cannot reach, and
// dropping it would under-report the script (spec §11.5, roadmap T0.3), so it
// surfaces as a transitive NetEgress. `display` is the spelling the report
// names; `key` is the lowered spelling the Funcs/FuncBodies tables are keyed
// by (they record the full spelling, `.exe` suffix included).
func (l *lowerer) opaqueShellFunc(c *Command, display, key string) {
	l.emitEff(topEffect(engine.ModeTransitive), atom(engine.AtomCommand, display, c.Pos))
	l.conservative = true
	l.note("⊤ shell function %s → CodeExec(⊤, transitively): body is opaque", display)
	if prims := l.downloadPrimitivesFor(key); len(prims) > 0 {
		e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeTransitive, true)
		l.emitEff(e, atom(engine.AtomCommand, display, c.Pos))
		l.note("⊤ shell function %s: body contains download primitives (%s) → NetEgress(⊤, transitively)",
			display, strings.Join(prims, ", "))
	}
}

// resolve maps a command name to its canonical cmdlet spelling. One spelling
// resolves through PowerShell's namespaces in precedence order — the script's
// own aliases, then the built-in alias table, then the cmdlet table — all by
// exact name, exactly as about_Command_Precedence has it. There is no
// `.exe` stem strip: real PowerShell resolves aliases, functions and cmdlets
// by exact name only, so a suffix spelling is never a namespace entry —
// `curl.exe` is not the `curl` alias (`Invoke-WebRequest`, itself removed in
// PowerShell 6.2+) and `get-content.exe` is not the `Get-Content` cmdlet;
// on Windows such a name PATH-resolves to an application (or, for a cmdlet
// stem that names no application, fails with CommandNotFoundException and
// runs nothing). Either way the namespaces cannot model it: the spelling
// takes the unknown-external path — the honest `CodeExec(⊤)` with
// `conservative` set, exactly the report the spelling had before the strip
// existed — never a modeled program that would not run. Script state is not
// consulted across spellings either way: a script alias declared FOR the
// suffix spelling (`Set-Alias curl.exe Invoke-Expression`) resolves first —
// it is an exact-name entry real PowerShell honors — and a script alias or
// function declared for the stem (`Set-Alias curl Get-Content`,
// `function curl`) does not run when the script invokes `curl.exe` —
// PowerShell would look up the application. viaAlias reports whether an
// alias was expanded. Only aliases declared *before* the current statement
// are consulted, so resolution follows source order.
func (l *lowerer) resolve(name string) (canonical string, viaAlias bool) {
	if c, via, ok := l.resolveScriptSpelling(name); ok {
		return c, via
	}
	return name, false
}

// resolveScriptSpelling resolves one spelling through every namespace: the
// script's own aliases first (an alias shadows built-ins and cmdlets of the
// same name), then the built-ins.
func (l *lowerer) resolveScriptSpelling(name string) (canonical string, viaAlias bool, resolved bool) {
	if l.aliases != nil {
		if b, ok := l.aliases[strings.ToLower(name)]; ok && !b.unknown {
			if c, ok := canonicalCmdlet(b.target); ok {
				return c, true, true
			}
			return b.target, true, true
		}
	}
	return l.resolveBuiltinSpelling(name)
}

// resolveBuiltinSpelling resolves through the built-in namespaces only: the
// built-in alias table, then the cmdlet table — both by exact name, the way
// real PowerShell resolves them. It serves the full-spelling fallback (a
// spelling that no script alias claimed).
func (l *lowerer) resolveBuiltinSpelling(name string) (canonical string, viaAlias bool, resolved bool) {
	if target, ok := LookupAlias(name, nil); ok {
		if c, ok := canonicalCmdlet(target); ok {
			return c, true, true
		}
		return target, true, true
	}
	if c, ok := canonicalCmdlet(name); ok {
		return c, false, true
	}
	return name, false, false
}

// nameIsAliased reports whether either alias namespace holds an entry for the
// exact spelling — including an entry with unknown state, which the caller's
// own ⊤ path will handle. PowerShell resolves aliases before functions, so a
// function whose name an alias claims never runs under that spelling.
func (l *lowerer) nameIsAliased(name string) bool {
	if l.aliases != nil {
		if _, ok := l.aliases[strings.ToLower(name)]; ok {
			return true
		}
	}
	_, ok := LookupAlias(name, nil)
	return ok
}

func (l *lowerer) command(s *Stmt) {
	c := s.Cmd
	if c == nil {
		return
	}
	// before records the effect count so the intrinsic ProcSpawn fallback can
	// tell whether this command (or its specs) contributed any effect at all.
	before := len(l.effects)
	l.gatedEgress = false
	if c.ArrayComma {
		// A comma-separated argument list (`Remove-Item x,y`) is not modelled:
		// the operand set cannot be bounded, so degrade to ⊤ rather than bind a
		// garbled target.
		l.emitEff(topEffect(engine.ModeDirect), atom(engine.AtomCommand, c.Name, c.Pos))
		l.conservative = true
		l.note("⊤ %s: comma-separated argument list is not modelled → CodeExec(⊤)", cmdLabel(c, c.Name))
		l.redirs(c)
		return
	}
	canonical, viaAlias := l.resolve(c.Name)

	// A name whose alias state is unknown cannot be resolved at all: any name
	// may have been rebound to any command, so the call is ⊤ rather than the
	// built-in alias it may no longer be (Findings 77/79).
	if reason, ok := l.aliasResolutionTop(c); ok {
		l.emitTopCodeExec(engine.ModeDirect, atom(engine.AtomCommand, c.Name, c.Pos))
		l.conservative = true
		l.note("⊤ %s → CodeExec(⊤): %s", cmdLabel(c, c.Name), reason)
		l.redirs(c)
		return
	}

	// A splatted argument whose variable holds a fully-known hashtable
	// expands into the parameter bindings it denotes; an unknown splat keeps
	// its ⊤ trigger in topReason.
	l.expandSplat(c)

	// Control-flow keywords are not commands: they have no external effect of
	// their own (an uncaught throw terminates with an error, not a mutation).
	switch strings.ToLower(canonical) {
	case "break", "continue", "return", "exit", "throw":
		l.note("%s: control-flow keyword → no external effect", canonical)
		l.redirs(c)
		return
	}

	if reason, ok := l.topReason(c, canonical); ok {
		l.emitTopCodeExec(engine.ModeDirect, atom(engine.AtomCommand, canonical, c.Pos))
		l.conservative = true
		l.note("⊤ %s → CodeExec(⊤): %s", cmdLabel(c, canonical), reason)
		l.redirs(c)
		return
	}
	// The script's own function namespace is keyed by the exact spelling the
	// walker recorded (`function curl.exe {…}` lands under `curl.exe`).
	// PowerShell resolves one name through alias → function → cmdlet, and an
	// alias expansion re-enters that order — `function get-content` runs for
	// `gc` too, because the alias's target name resolves through functions
	// before cmdlets (about_Command_Precedence). So the namespace is
	// consulted under the invoked spelling, and under the alias- or
	// cmdlet-expanded canonical — under the exact name only. An
	// application-named suffix spelling (`curl.exe`) resolves to itself and
	// binds no function (`curl.exe` runs the PATH application, not a
	// function `curl` or `invoke-webrequest`).
	if funcName := strings.ToLower(c.Name); l.prog != nil && l.prog.Funcs[funcName] && !l.nameIsAliased(c.Name) {
		l.opaqueShellFunc(c, c.Name, funcName)
		l.redirs(c)
		return
	}
	if funcName := strings.ToLower(canonical); funcName != strings.ToLower(c.Name) && l.prog != nil && l.prog.Funcs[funcName] {
		l.opaqueShellFunc(c, canonical, funcName)
		l.redirs(c)
		return
	}
	if l.launcher(c, canonical) {
		l.redirs(c)
		return
	}
	if l.memberMethodInvocation(c, canonical) {
		l.redirs(c)
		return
	}
	if l.probeCmdlet(c, canonical) {
		l.redirs(c)
		return
	}
	specs, known := Cmdlets[canonical]
	if !known {
		l.emitEff(topEffect(engine.ModeDirect), atom(engine.AtomCommand, canonical, c.Pos))
		l.conservative = true
		l.note("⊤ unknown command %q → CodeExec(⊤)", canonical)
		l.redirs(c)
		return
	}
	if viaAlias {
		l.note("alias %s → %s", c.Name, canonical)
	}
	// Finding 7: every foreign `$env:` reference the invocation carries is an
	// environment read, not only one in a target position. `emitSpec` and
	// `dataFiles` forward the `EnvReads` of *target* words, so an argument that
	// feeds the request body (`Invoke-RestMethod -Body $env:GITHUB_TOKEN`) or a
	// positional operand contributed nothing: the credential that left the host
	// was never reported as read and the exfiltration detector had no source.
	l.argumentEnvReads(c, canonical)
	if len(specs) == 0 {
		l.note("%s: no external effect", canonical)
		// A no-effect cmdlet can still mutate session state
		// (Set-Variable, Clear-Variable, …), which later reads resolve through.
		l.mutateState(c, canonical)
		l.redirs(c)
		return
	}
	// Finding 6: a persistence cmdlet's registered payload (-Execute,
	// -BinaryPathName, -Argument) is a program that runs later — at logon or
	// boot — so the launch cannot be bounded. The Persist effect the spec loop
	// emits below stays; the ⊤ CodeExec is added beside it.
	l.persistencePayload(c, canonical)
	// A WMI subscription class is durable persistence with a command payload
	// (Finding 74), reported beside the cmdlet's own IPC effect.
	l.wmiSubscription(c, canonical)
	for _, sp := range specs {
		// A redirected Write-Output never reaches stdout: the redirection
		// carries the pipeline into its file (l.redirs emits the FSWrite), so
		// the table's Stdio effect describes only the unredirected form.
		if sp.Kind == engine.KindStdio && strings.EqualFold(canonical, "write-output") && len(c.Redirs) > 0 {
			continue
		}
		l.emitSpec(c, canonical, sp)
	}
	l.dataFiles(c, canonical)
	// The credential a network cmdlet puts on the wire (Finding 140) and the
	// local script file Invoke-Command ships to its session (Finding 142)
	// are reported after the request's own effects, so they can taint them.
	l.credentialSink(c, canonical, specs, before)
	l.remoteScriptFile(c, canonical, before)
	// A scheduled task principal that runs with the highest privileges is a
	// privilege escalation (Finding 160).
	l.runLevelEscalation(c, canonical)
	l.bumpFor(c, canonical)
	l.mutateState(c, canonical)
	l.remoteSessionChannel(c, canonical, before)
	l.trackDrive(c, canonical)
	// A command whose only effect was a gated-out egress target (a literal that
	// names no network address) must not leave the report empty: emit the
	// command's intrinsic "it ran" effect, as the bash binder does, so the
	// no-silent-miss invariant holds on this path too. Pure cmdlets that
	// contribute no external effect are intentionally left effect-free.
	l.ensureGatedEgressFallback(c, canonical, before)
	l.redirs(c)
}

// ensureGatedEgressFallback emits the command's intrinsic "it ran" effect when
// the egress gate dropped the command's only effect and nothing else replaced
// it. It is the PowerShell counterpart of the bash binder's intrinsicProcSpawn,
// closing the fail-open hole the gate would otherwise create for a command like
// Invoke-WebRequest -Uri ./local.html (a literal that names no network address).
func (l *lowerer) ensureGatedEgressFallback(c *Command, canonical string, before int) {
	if len(l.effects) != before || !l.gatedEgress || l.conservative {
		return
	}
	e := effectOf(engine.KindProcSpawn, scopeOf(canonical), engine.ModeDirect, false)
	l.emitEff(e, atom(engine.AtomCommand, canonical, c.Pos))
	l.note("%s: egress target gated out → ProcSpawn", cmdLabel(c, canonical))
}

// remoteSessionChannel emits the network effect a *remote-session parameter*
// implies. PowerShell's remoting cmdlets carry a PSSession object rather than a
// host name: `Copy-Item … -ToSession $s`, `-FromSession $s`, and the
// `-ConnectionUri`/`-VMName`/`-ContainerId`/`-CimSession` spellings of other
// cmdlets. The session may name any host, so the destination is ⊤ — but it is
// a network channel, and without the effect a credential copied through it
// carries no NetEgress, forms no exfiltration pair, and the documented default
// policy (`Exfiltration: Deny`) admits the upload (Finding 97). A command that
// already reports NetEgress (Invoke-Command -Session, Invoke-WebRequest -Uri)
// keeps its own, more precise effect.
func (l *lowerer) remoteSessionChannel(c *Command, canonical string, before int) {
	name := ""
	for _, p := range c.Params {
		if sessionChannelParam(p.Bare()) {
			name = p.Bare()
			break
		}
	}
	if name == "" {
		return
	}
	for _, e := range l.effects[before:] {
		if e.Kind == engine.KindNetEgress {
			return
		}
	}
	e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeDirect, true)
	l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, canonical, c.Pos)}, e)...)
	l.note("%s: -%s names a remote session → NetEgress(⊤)", cmdLabel(c, canonical), name)
}

// sessionChannelParams are the parameters that name a remote PowerShell session
// (or the transport that opens one) rather than a local object. `-WebSession`
// is deliberately absent: it is a stateful HTTP cookie container whose request
// already carries its own -Uri.
var sessionChannelParams = map[string]bool{
	"session":       true,
	"tosession":     true,
	"fromsession":   true,
	"connectionuri": true,
	"vmname":        true,
	"containerid":   true,
	"cimsession":    true,
}

// sessionChannelParam reports whether a bare parameter name is a session
// channel parameter, accepting PowerShell's unambiguous-prefix abbreviation
// (`-ToS` names -ToSession, Finding 13). An ambiguous or unknown prefix is not
// a session channel.
func sessionChannelParam(bare string) bool {
	b := bareParam(bare)
	if sessionChannelParams[b] {
		return true
	}
	if b == "" {
		return false
	}
	hits := 0
	for n := range sessionChannelParams {
		if len(b) < len(n) && strings.HasPrefix(n, b) {
			hits++
		}
	}
	return hits == 1
}

// trackDrive records the drive mapping `New-PSDrive` establishes, so a later
// path rooted on that drive resolves to the root it really names, and emits the
// network effect a mount on a UNC share implies. A mount is a connection: the
// host is contacted when the drive is created, and every later write under the
// drive travels to it. Without this a credential copied to a mapped SMB share
// looked like a local file write and formed no exfiltration pair (Finding 98).
//
// The mapping survives only while the script keeps it: Remove-PSDrive forgets
// it, and a mount whose name or root the script does not determine marks the
// drive (or every drive) unknown, so a later path under it widens to ⊤ instead
// of being taken for a local path.
func (l *lowerer) trackDrive(c *Command, canonical string) {
	if l.state == nil {
		return
	}
	switch strings.ToLower(canonical) {
	case "new-psdrive":
		nameW, rootW := driveNameRoot(c)
		letter, letterKnown := "", false
		if nameW != nil {
			if n := evalWordText(nameW, l.state); n.Known {
				letter, letterKnown = driveLetterOf(unquoteWord(n.Text))
			}
		}
		rootText, rootKnown := "", false
		if rootW != nil {
			if r := evalWordText(rootW, l.state); r.Known && r.Text != "" {
				rootText, rootKnown = unquoteWord(r.Text), true
			}
		}
		// The mount's network effect follows from the *root*, whether or not the
		// drive name was determined: the host is contacted either way.
		ambiguous := false
		if rootKnown {
			switch host, isUNC := engine.UNCHost(rootText); {
			case isUNC:
				e := effectOf(engine.KindNetEgress, engine.ScopeOf(host), engine.ModeDirect, true)
				l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, canonical, c.Pos)}, e)...)
				l.note("%s: drive %s mounted on %q → NetEgress(%s)", cmdLabel(c, canonical), letter, rootText, host)
			case engine.UNCUnresolved(rootText):
				// A single-label `//host/share` authority is a UNC path to
				// Windows and a doubled separator to POSIX; report an unresolved
				// sink rather than guess (Finding 87's rule), and treat later
				// writes under the drive as unresolvable too.
				ambiguous = true
				e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeDirect, true)
				l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, canonical, c.Pos)}, e)...)
				l.note("%s: drive %s mounted on ambiguous authority %q → NetEgress(⊤)", cmdLabel(c, canonical), letter, rootText)
			}
		}
		switch {
		case !letterKnown:
			l.state.AllDrivesUnknown = true
		case !rootKnown || ambiguous:
			l.state.SetDriveUnknown(letter)
		default:
			l.state.SetDrive(letter, rootText)
		}
	case "remove-psdrive":
		nameW, _ := driveNameRoot(c)
		if nameW == nil {
			l.state.AllDrivesUnknown = true
			return
		}
		name := evalWordText(nameW, l.state)
		if !name.Known {
			l.state.AllDrivesUnknown = true
			return
		}
		letter, ok := driveLetterOf(unquoteWord(name.Text))
		if !ok {
			l.state.AllDrivesUnknown = true
			return
		}
		l.state.UnsetDrive(letter)
	}
}

// driveNameRoot returns the -Name and -Root words of a drive cmdlet, accepting
// both the named and the positional binding (New-PSDrive [-Name] <name> [-PSProvider]
// <provider> [-Root] <root>).
func driveNameRoot(c *Command) (name, root *Word) {
	name = paramValuePrefix(c, "name")
	root = paramValuePrefix(c, "root")
	if name == nil && len(c.Args) > 0 {
		name = c.Args[0]
	}
	if root == nil && len(c.Args) > 2 {
		root = c.Args[2]
	}
	return name, root
}

// driveLetterOf normalises a drive name ("X" or "X:") to its lower-cased
// single letter.
func driveLetterOf(name string) (string, bool) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ":")
	if len(name) != 1 {
		return "", false
	}
	c := name[0]
	if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
		return "", false
	}
	return strings.ToLower(name), true
}

// memberMethodInvocation recognises ForEach-Object's PropertyAndMethodSet
// (`-MemberName Delete`, the positional `% Delete`, and the same parameter set
// with -ArgumentList). PowerShell calls the named method on every object of the
// pipeline (about_Simplified_Syntax), so `Get-ChildItem -File | ForEach-Object
// -MemberName Delete` deletes every file while a method call on an object of
// unknown type can do anything at all. The cmdlet's PropertyAndMethodSet was
// registered effect-free, so the call is resolved here: it degrades to ⊤
// CodeExec, exactly like the script-block form whose body is walked.
//
// Reports whether the command was handled.
func (l *lowerer) memberMethodInvocation(c *Command, canonical string) bool {
	if !strings.EqualFold(canonical, "foreach-object") {
		return false
	}
	if hasScriptBlockArg(c) {
		// The script-block form: its body is walked, so it is already modelled.
		return false
	}
	member := ""
	switch {
	case paramValuePrefix(c, "membername") != nil:
		member, _ = l.aliasOperand(paramValuePrefix(c, "membername"))
	case len(c.Args) > 0 && c.Args[0] != nil:
		member = unquoteWord(c.Args[0].Text)
	case paramValuePrefix(c, "argumentlist") != nil:
		member = "(unnamed method)"
	default:
		return false
	}
	if member == "" {
		member = "(unnamed method)"
	}
	l.emitTopCodeExec(engine.ModeDirect,
		atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, member, c.Pos))
	l.conservative = true
	l.note("⊤ %s: method %q is called on every pipeline object → CodeExec(⊤)",
		cmdLabel(c, canonical), member)
	return true
}

// hasScriptBlockArg reports whether a command carries a script-block argument
// ({ … }), whose statements the walker already emits (and whose effects are
// therefore modelled).
func hasScriptBlockArg(c *Command) bool {
	for _, w := range c.Args {
		if w != nil && strings.HasPrefix(strings.TrimSpace(w.Text), "{") {
			return true
		}
	}
	for _, b := range c.Bindings {
		if b != nil && b.Value != nil && strings.HasPrefix(strings.TrimSpace(b.Value.Text), "{") {
			return true
		}
	}
	return false
}

// launcherPrograms are the interpreters/launchers whose payload is carried in
// their argument list, not in their name: launching one of them runs whatever
// the arguments spell (cmd /c …), so the frontend cannot bound the effect.
// Names are the executable stem, lower-cased and without a trailing ".exe".
var launcherPrograms = map[string]bool{
	"cmd": true, "powershell": true, "pwsh": true, "wscript": true,
	"cscript": true, "mshta": true, "rundll32": true, "regsvr32": true,
	"bash": true, "sh": true,
}

// scriptHostExtensions are the file types a Windows script host executes when
// it is handed the file — by the shell's file association (Invoke-Item) or by
// Start-Process — so `Invoke-Item payload.ps1` runs code rather than merely
// opening a document. A launched native binary (.exe/.com/.scr) is not in the
// set: it is a plain ProcSpawn of the named program.
var scriptHostExtensions = map[string]bool{
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".wsh": true, ".hta": true, ".lnk": true,
}

// launcher models the two PowerShell process launchers, Start-Process and
// Invoke-Item, which the cmdlet table alone cannot describe: the program that
// runs is a *parameter* (-FilePath, or the first positional operand), not the
// cmdlet itself, and its argument payload executes whatever it names.
//
// It reports ProcSpawn over the launched program (never over the cmdlet name),
// PrivEsc for `-Verb RunAs`, and ⊤ CodeExec when the program is an interpreter
// whose arguments carry the code (`Start-Process cmd -ArgumentList "/c del …"`)
// or an executable file type handed to Invoke-Item. Reports whether the command
// was handled.
func (l *lowerer) launcher(c *Command, canonical string) bool {
	op := "spawn"
	switch strings.ToLower(canonical) {
	case "start-process":
	case "invoke-item":
		op = "open"
	default:
		return false
	}
	prog := c.ParamValue("filepath")
	if prog == nil {
		prog = c.ParamValue("path")
	}
	if prog == nil && len(c.Args) > 0 {
		prog = c.Args[0]
	}
	t := l.resolveTarget(prog)
	base := programBase(t.eval.Text)

	// The spawn target is the program that runs, so the report answers "what is
	// launched?" instead of naming the cmdlet.
	l.emitOne(c, canonical, Spec{Kind: engine.KindProcSpawn, Mode: engine.ModeDirect, Op: op}, t, false, engine.TaintBottom())
	l.note("%s: launches %s → ProcSpawn", cmdLabel(c, canonical), programLabel(t))

	// -Verb RunAs starts the program elevated: a privilege-escalation request.
	// The parameter abbreviation reads `-Verb`, whose value the binder may leave
	// as an operand (it is a prefix of -Verbose), so the operand is consulted too.
	if verb := launcherVerb(c); verb != "" && (strings.EqualFold(verb, "runas") || isParamPrefix(verb, "runas")) {
		l.emitEff(effectOf(engine.KindPrivEsc, engine.ScopeTop(), engine.ModeDirect, false),
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, verb, c.Pos))
		l.note("%s: -Verb RunAs → PrivEsc (elevated launch)", cmdLabel(c, canonical))
	}

	// An interpreter's payload is its argument list: `Start-Process cmd
	// -ArgumentList "/c del /f /s /q C:\d"` runs the same command as
	// `cmd /c del /f /s /q C:\d`, so it degrades to ⊤ rather than reporting
	// only the spawn of the interpreter. A script file handed to either cmdlet
	// is executed by its registered handler, so it is ⊤ as well.
	args := launcherArgumentText(c, prog)
	switch {
	case prog == nil:
		// No program is named: a bare Start-Process/Invoke-Item launches
		// nothing, so the bounded ProcSpawn above is the whole report.
	case t.raw != "" && !t.eval.Known:
		// The program is not statically known: neither what runs nor with which
		// arguments can be bounded.
		l.emitTopCodeExec(engine.ModeDirect, atom(engine.AtomCommand, canonical, c.Pos))
		l.conservative = true
		l.note("%s: launched program is not statically known → CodeExec(⊤)", cmdLabel(c, canonical))
	case launcherPrograms[programStem(base)] && args != "":
		l.emitTopCodeExec(engine.ModeDirect,
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, args, c.Pos))
		l.conservative = true
		l.note("%s: %s runs its argument payload → CodeExec(⊤)", cmdLabel(c, canonical), programStem(base))
	case isScriptHostFile(base):
		l.emitTopCodeExec(engine.ModeDirect,
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, base, c.Pos))
		l.conservative = true
		l.note("%s: %s is a script file type → CodeExec(⊤)", cmdLabel(c, canonical), base)
	default:
		// A launched program runs with an argument payload the cmdlet passes
		// through verbatim (`Start-Process curl.exe -ArgumentList …`), and the
		// analysis cannot bound what that program does with it. Reporting only
		// ProcSpawn[prog] let a wrapped destructive or exfiltrating command
		// read as a benign launch (Finding 6), so degrade to ⊤.
		l.emitTopCodeExec(engine.ModeDirect,
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, base, c.Pos))
		l.conservative = true
		l.note("%s: launched program %q runs an unanalysed payload → CodeExec(⊤)", cmdLabel(c, canonical), base)
	}
	return true
}

// registryRunKey reports whether a registry cmdlet targets a Run/RunOnce key,
// whose value is executed at logon. The operand words are evaluated against Σ,
// so a key held in a variable (`$c = 'HKLM:\…\Run'; Set-ItemProperty -Path $c
// -Value 'cmd /c …'`) is recognised exactly like the literal one (Finding 73).
func (l *lowerer) registryRunKey(c *Command) bool {
	hasRun := func(t string) bool {
		return strings.Contains(strings.ToLower(t), `\run`)
	}
	text := func(w *Word) string {
		if w == nil {
			return ""
		}
		if ev := l.evalWord(w); ev.Known && ev.Text != "" {
			return ev.Text
		}
		return w.Text
	}
	for _, b := range c.Bindings {
		if b == nil || b.Param == nil || b.Value == nil {
			continue
		}
		if pathParam(b.Param.Bare()) && hasRun(text(b.Value)) {
			return true
		}
	}
	for _, a := range c.Args {
		if a != nil && hasRun(text(a)) {
			return true
		}
	}
	return false
}

// persistencePayload models the program a persistence cmdlet registers:
// New-ScheduledTaskAction's -Execute (with -Argument), and New-Service's
// -BinaryPathName. The registered command runs later — at logon or boot — so
// its payload is code execution the analysis cannot bound; the cmdlet's own
// Persist effect is emitted by the spec loop. Reports whether a payload was
// found.
func (l *lowerer) persistencePayload(c *Command, canonical string) bool {
	var names []string
	switch strings.ToLower(canonical) {
	case "new-scheduledtaskaction":
		names = []string{"execute", "argument", "arguments"}
	case "new-service":
		names = []string{"binarypathname", "binarypath"}
	case "start-job":
		// Start-Job -FilePath runs the script file in a background job; the
		// script's effects are unknown, whether the path is local or a UNC
		// share (Finding 12).
		names = []string{"filepath", "literalpath"}
	case "new-itemproperty", "set-itemproperty":
		// A Run/RunOnce key's -Value is a command the shell executes at logon;
		// its text is arbitrary, so the write is code execution (Finding 40).
		if l.registryRunKey(c) {
			names = []string{"value"}
		} else {
			return false
		}
	default:
		return false
	}
	for _, n := range names {
		v := c.ParamValue(n)
		if v == nil || strings.TrimSpace(v.Text) == "" {
			continue
		}
		l.emitTopCodeExec(engine.ModeDirect,
			atom(engine.AtomCommand, canonical, c.Pos),
			atom(engine.AtomOperand, v.Text, v.Pos))
		l.conservative = true
		l.note("⊤ %s: registered payload %q runs later → CodeExec(⊤)",
			cmdLabel(c, canonical), v.Text)
		return true
	}
	return false
}

// wmiSubscription models the WMI subscription classes a Set-WmiInstance /
// Invoke-WMIMethod call creates (Finding 74). An `__EventFilter`, an
// `__FilterToConsumerBinding`, a `__TimerInstruction` or an `*EventConsumer`
// instance in root\subscription is a permanent event subscription: the
// consumer's CommandLineTemplate/ExecutablePath/ScriptText runs as SYSTEM on
// every matching event, indefinitely — persistence (T1546.003) with an
// arbitrary command payload. The cmdlet's table entry reports only the IPC
// with the WMI repository, so the subscription is reported here: Persist over
// ⊤ for every subscription class, and a ⊤ CodeExec for the consumer classes,
// whose payload the analysis cannot bound. Reports whether a subscription was
// found.
func (l *lowerer) wmiSubscription(c *Command, canonical string) bool {
	switch strings.ToLower(canonical) {
	case "set-wmiinstance", "invoke-wmimethod", "set-ciminstance", "new-ciminstance":
	default:
		return false
	}
	class := ""
	for _, n := range []string{"class", "classname"} {
		if v := c.ParamValue(n); v != nil {
			if ev := l.evalWord(v); ev.Known {
				class = ev.Text
			} else {
				class = unquoteWord(v.Text)
			}
			break
		}
	}
	if !isWMISubscriptionClass(class) {
		return false
	}
	l.emitEff(effectOf(engine.KindPersist, engine.ScopeTop(), engine.ModeDirect, false),
		atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, class, c.Pos))
	l.note("%s: WMI subscription class %s → Persist(⊤)", cmdLabel(c, canonical), class)
	if strings.HasSuffix(strings.ToLower(class), "eventconsumer") {
		l.emitTopCodeExec(engine.ModeDirect,
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, class, c.Pos))
		l.conservative = true
		l.note("⊤ %s: %s consumer payload runs on every event → CodeExec(⊤)", cmdLabel(c, canonical), class)
	}
	return true
}

// isWMISubscriptionClass reports whether a WMI class name is one of the
// permanent event-subscription classes: the three binding classes plus every
// consumer class (CommandLineEventConsumer, ActiveScriptEventConsumer,
// NTEventLogEventConsumer, SMTPEventConsumer, LogFileEventConsumer, and the
// abstract __EventConsumer).
func isWMISubscriptionClass(class string) bool {
	k := strings.ToLower(strings.TrimSpace(class))
	switch k {
	case "__eventfilter", "__filtertoconsumerbinding", "__timerinstruction", "__eventconsumer":
		return true
	}
	return strings.HasSuffix(k, "eventconsumer")
}

// credentialSink models the credential a network cmdlet sends with its
// request (Finding 140). `-Credential` — a literal `"user:pass"`, a variable,
// the `-Credential:$c` colon form, or a nested Get-Credential — and the
// `-UseDefaultCredentials`/`-ProxyUseDefaultCredentials` switches all put
// credential material on the wire; the nested-Get-Credential control already
// reported CredAccess through the inner command, while every other spelling
// reported a bare request. The value itself is never echoed into the report
// (SECURITY.md): the effect is CredAccess over ⊥, and the request's NetEgress
// takes the secret label so the pair is detected. Reports whether a credential
// sink was found.
func (l *lowerer) credentialSink(c *Command, canonical string, specs []Spec, before int) bool {
	network := false
	for _, sp := range specs {
		switch sp.Kind {
		case engine.KindNetEgress, engine.KindIPC, engine.KindCodeExec:
			network = true
		}
	}
	if !network {
		return false
	}
	param := ""
	switch {
	case c.ParamValue("credential") != nil || c.HasParam("credential"):
		param = "Credential"
	case c.HasParam("usedefaultcredentials"):
		param = "UseDefaultCredentials"
	case c.HasParam("proxyusedefaultcredentials"):
		param = "ProxyUseDefaultCredentials"
	default:
		return false
	}
	l.emitEff(effectOf(engine.KindCredAccess, engine.ScopeBottom(), engine.ModeDirect, false),
		atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, "-"+param, c.Pos))
	l.note("%s: -%s sends credential material → CredAccess", cmdLabel(c, canonical), param)
	for i := range l.effects {
		if i < before || l.effects[i].Kind != engine.KindNetEgress {
			continue
		}
		l.effects[i].Taint = l.effects[i].Taint.Join(engine.TaintOf(engine.TaintSecret))
	}
	return true
}

// runLevelEscalation models the scheduled-task principal parameters that run
// the task with elevated rights (Finding 160): `-RunLevel Highest`, a SYSTEM
// principal (`-UserId SYSTEM`/`-User SYSTEM`) and the service logon type.
// Registering the task already needs an administrator, but the report must
// still say the task runs elevated — exactly as `Start-Process -Verb RunAs`
// reports PrivEsc. Reports whether an escalation was found.
func (l *lowerer) runLevelEscalation(c *Command, canonical string) bool {
	switch strings.ToLower(canonical) {
	case "new-scheduledtaskprincipal", "register-scheduledtask", "set-scheduledtask", "new-scheduledtask":
	default:
		return false
	}
	reason := ""
	if v := c.ParamValue("runlevel"); v != nil {
		if ev := l.evalWord(v); ev.Known && strings.EqualFold(strings.TrimSpace(ev.Text), "highest") {
			reason = "-RunLevel Highest"
		} else if !ev.Known && strings.EqualFold(strings.TrimSpace(unquoteWord(v.Text)), "highest") {
			reason = "-RunLevel Highest"
		}
	}
	if reason == "" {
		for _, n := range []string{"userid", "user"} {
			if v := c.ParamValue(n); v != nil {
				ev := l.evalWord(v)
				if (ev.Known && strings.EqualFold(strings.TrimSpace(ev.Text), "system")) ||
					(!ev.Known && strings.EqualFold(strings.TrimSpace(unquoteWord(v.Text)), "system")) {
					reason = "-" + n + " SYSTEM"
					break
				}
			}
		}
	}
	if reason == "" && c.HasParam("logontype") {
		if v := c.ParamValue("logontype"); v != nil {
			ev := l.evalWord(v)
			if (ev.Known && strings.EqualFold(strings.TrimSpace(ev.Text), "serviceaccount")) ||
				(!ev.Known && strings.EqualFold(strings.TrimSpace(unquoteWord(v.Text)), "serviceaccount")) {
				reason = "-LogonType ServiceAccount"
			}
		}
	}
	if reason == "" {
		return false
	}
	l.emitEff(effectOf(engine.KindPrivEsc, engine.ScopeTop(), engine.ModeDirect, false),
		atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, reason, c.Pos))
	l.conservative = true
	l.note("%s: %s → PrivEsc(⊤): the task runs with the highest privileges", cmdLabel(c, canonical), reason)
	return true
}

// remoteScriptFile models Invoke-Command's `-FilePath` (Finding 142): the
// cmdlet reads the local script file and ships its contents to the remote
// session named by -ComputerName, where it runs. The table entry reports the
// remote channel (NetEgress/IPC/CodeExec over the computer name) but no local
// read, so a secret file handed over this way formed no exfiltration pair.
// The local file is therefore reported as a read (credential access when it
// names credential material), with the read's provenance joined onto the
// remote effects. Reports whether a file was found.
func (l *lowerer) remoteScriptFile(c *Command, canonical string, before int) bool {
	switch strings.ToLower(canonical) {
	case "invoke-command", "icm":
	default:
		return false
	}
	var w *Word
	for _, n := range []string{"filepath", "literalpath"} {
		if v := c.ParamValue(n); v != nil {
			w = v
			break
		}
	}
	if w == nil {
		return false
	}
	t := l.resolvePath(w)
	l.emitEnvReads(canonical, c.Pos, t.eval.EnvReads)
	e := effectOf(engine.KindFSRead, scopeForTarget(t), engine.ModeDirect, true)
	e.Taint = e.Taint.Join(t.eval.Taint).Join(l.pipeInTaint[l.curPipe])
	l.emitEff(e, atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomOperand, t.raw, w.Pos))
	l.note("%s: -FilePath %s is read locally and shipped to the session → FSRead", cmdLabel(c, canonical), quoteTarget(t.eval.Text))
	if isCredentialText(c.Text) || isCredentialText(t.raw) || (!t.eval.Taint.IsTop() && t.eval.Taint.Contains(engine.TaintSecret)) {
		l.emitEff(effectOf(engine.KindCredAccess, scopeForTarget(t), engine.ModeDirect, false),
			atom(engine.AtomCommand, canonical, c.Pos), atom(engine.AtomSource, "credential", w.Pos))
		l.note("%s: credential material %s → CredAccess", cmdLabel(c, canonical), quoteTarget(t.raw))
	}
	// The remote channel the same command reported (the effects emitted since
	// `before`) carries what the file holds.
	for i := range l.effects {
		if i < before {
			continue
		}
		switch l.effects[i].Kind {
		case engine.KindNetEgress, engine.KindIPC, engine.KindCodeExec:
			l.effects[i].Taint = l.effects[i].Taint.Join(e.Taint)
			if engine.IsSecretRead(e) {
				l.effects[i].Taint = l.effects[i].Taint.Join(engine.TaintOf(engine.TaintSecret))
			}
		}
	}
	return true
}

// isScriptHostFile reports whether prog names a file type a Windows script host
// executes rather than a document.
func isScriptHostFile(prog string) bool {
	if prog == "" {
		return false
	}
	if i := strings.LastIndexByte(prog, '.'); i >= 0 {
		return scriptHostExtensions[prog[i:]]
	}
	return false
}

// programStem returns a program name without its ".exe" suffix, so a launcher
// written as `cmd` and as `cmd.exe` is recognised alike.
func programStem(base string) string { return strings.TrimSuffix(base, ".exe") }

// programBase returns the executable name of a launched program: its last path
// component, lower-cased (the ".exe" suffix is dropped by programStem).
func programBase(s string) string {
	s = strings.TrimSpace(unquoteWord(s))
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(s)
}

// programLabel renders a launched program for a note.
func programLabel(t resolvedTarget) string {
	if t.eval.Known && t.eval.Text != "" {
		return quoteTarget(t.eval.Text)
	}
	return "an unresolved program (⊤)"
}

// launcherVerb returns the -Verb a launcher carries, from its binding or — since
// `-Verb` is an abbreviation-prefix of `-Verbose`, so the binder may leave the
// value as an operand — from the operand list.
func launcherVerb(c *Command) string {
	if v := c.ParamValue("verb"); v != nil {
		return unquoteWord(v.Text)
	}
	if c.HasParam("verb") {
		for _, a := range c.Args {
			if a == nil {
				continue
			}
			if strings.EqualFold(unquoteWord(a.Text), "runas") {
				return unquoteWord(a.Text)
			}
		}
	}
	return ""
}

// launcherArgumentText joins the argument text a launcher passes to the program
// it starts: the -ArgumentList/-Argument values plus any positional operand
// other than the program itself.
func launcherArgumentText(c *Command, prog *Word) string {
	var parts []string
	for _, b := range c.Bindings {
		if b.Param == nil || b.Value == nil {
			continue
		}
		bare := strings.ToLower(b.Param.Bare())
		if bare == "argumentlist" || bare == "argument" ||
			isParamPrefix(bare, "argumentlist") || isParamPrefix(bare, "argument") {
			if v := strings.TrimSpace(b.Value.Text); v != "" {
				parts = append(parts, v)
			}
		}
	}
	for _, a := range c.Args {
		if a == nil || a == prog {
			continue
		}
		if v := strings.TrimSpace(a.Text); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

// probeCmdlet lowers the two cmdlets whose effect depends on their arguments.
// A Get-Command invocation that names a command searches the command search
// path (PATH, the App Paths registry keys, module exports) for it — the
// PowerShell counterpart of which(1), which the bash knowledge base models as
// FSRead over the named command (kb/data/plumbing.yaml) — so the named probe
// carries FSRead. A Get-Module -ListAvailable invocation scans the module
// directories listed in $env:PSModulePath on disk, so it carries FSRead over
// the named modules (an unnames -ListAvailable scan reads an unknown, ⊤ set of
// directories). Both cmdlets without those arguments are pure in-session
// queries and stay effect-free via their Cmdlets entries. Reports whether the
// probe effect was emitted (the caller then returns early).
func (l *lowerer) probeCmdlet(c *Command, canonical string) bool {
	switch strings.ToLower(canonical) {
	case "get-command":
		// A bare Get-Command lists the session's own callables: in-memory only.
		if len(l.targetWords(c, TargetName)) == 0 {
			return false
		}
		l.emitSpec(c, canonical, Spec{Kind: engine.KindFSRead, Mode: engine.ModeDirect,
			Target: TargetName, Reversible: true, Op: "probe"})
		return true
	case "get-module":
		if !c.HasParam("ListAvailable") {
			return false
		}
		l.emitSpec(c, canonical, Spec{Kind: engine.KindFSRead, Mode: engine.ModeDirect,
			Target: TargetName, Reversible: true, Op: "scan"})
		return true
	}
	return false
}

// topReason reports whether a command must be lowered to ⊤ and why. It covers
// the constructs the task pins: Invoke-Expression, dot-sourcing, Add-Type,
// New-Object, [ScriptBlock]::Create (handled as a static invocation upstream),
// the call operator & with a computed name, and splatting.
func (l *lowerer) topReason(c *Command, canonical string) (string, bool) {
	switch strings.ToLower(canonical) {
	case "invoke-expression":
		return "Invoke-Expression evaluates data as code", true
	case "add-type":
		return "Add-Type compiles and loads arbitrary code", true
	case "new-object":
		return "New-Object instantiates an arbitrary .NET type", true
	case "invoke-history":
		return "Invoke-History re-executes a previous command (arbitrary code)", true
	case "trace-command":
		return "Trace-Command evaluates an arbitrary expression string", true
	}
	if c.DotSource {
		return "dot-sourcing runs an external script in the caller's scope", true
	}
	if c.CallOperator && (c.ComputedName || c.Name == "") {
		return "call operator & with a computed name", true
	}
	for _, a := range c.Args {
		if a.Splat {
			return "splatting " + a.Text + " hides the parameter set", true
		}
	}
	if c.ComputedName {
		return "computed command name", true
	}
	return "", false
}

// resolvedTarget is one cmdlet target: the raw source spelling (for why-trace
// atoms) together with the word's evaluation against Σ (for the effect scope).
// A statically-known evaluation yields the concrete target; an unresolved one
// degrades the scope to ⊤ — never to a fabricated literal (ADR-0003).
type resolvedTarget struct {
	raw  string
	pos  Pos
	eval evaluatedWord
}

// resolveTarget evaluates one source word as a target.
func (l *lowerer) resolveTarget(w *Word) resolvedTarget {
	l.step()
	t := resolvedTarget{raw: cleanTarget(w)}
	if w != nil {
		t.pos = w.Pos
		t.eval = evalWordText(w, l.state)
	}
	// A path under a drive `New-PSDrive` mounted names the root that drive was
	// created with, not a local path: `Copy-Item secret X:\x` after
	// `New-PSDrive X … -Root \\host\share` sends the bytes to that share. A
	// drive whose root the script does not determine is widened to ⊤ instead of
	// being assumed local (Finding 98).
	return l.mapDrive(t)
}

// resolvePath evaluates one source word as a filesystem target, resolving a
// relative path against the tracked location (Finding 100): after
// `cd C:\Users\bob\.aws` the operand `config` names
// `C:\Users\bob\.aws\config`, so the credential-marker detection and the
// secret-path rule see the real path instead of a bare word. A location the
// analysis does not know leaves the word as written (the analysis never reads
// the host's cwd, SECURITY.md), exactly as before.
func (l *lowerer) resolvePath(w *Word) resolvedTarget {
	t := l.resolveTarget(w)
	if l.state == nil || !t.eval.Known || t.eval.Text == "" || !isRelativeFSPath(t.eval.Text) {
		return t
	}
	pwd := l.state.Get("pwd")
	if pwd == nil || !pwd.Set || !pwd.Known || pwd.Value == "" {
		return t
	}
	t.eval.Text = joinLocation(pwd.Value, t.eval.Text)
	l.note("%s resolved against %s → %s", quoteTarget(t.raw), quoteTarget(pwd.Value), quoteTarget(t.eval.Text))
	return t
}

// isRelativeFSPath reports whether p is a filesystem path relative to the
// current location: no drive root, no UNC authority, no rooted separator, no
// provider qualifier, no URL scheme and not the home shorthand `~`.
func isRelativeFSPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "~") {
		return false
	}
	if strings.Contains(p, "://") || strings.Contains(p, "::") {
		return false
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `/`) || strings.HasPrefix(p, `\`) {
		return false
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return false // drive-qualified (C:\x, or the drive-relative C:x)
	}
	if driveOf(p) != DriveFS {
		return false // Env:, HKLM:, Cert:, Variable:, …
	}
	// A colon before the first separator names a scheme/port, not a path.
	if i := strings.IndexAny(p, `/\`); i < 0 {
		return !strings.Contains(p, ":")
	} else if strings.Contains(p[:i], ":") {
		return false
	}
	return true
}

// joinLocation resolves rel against base lexically: separators are
// normalised to the base's style, `.` and `..` segments are folded, and a
// result that would climb above the root keeps the base (the analysis never
// reads the filesystem, so `..` past the root is the only place a lexical
// join is undecided).
func joinLocation(base, rel string) string {
	sep := `/`
	if strings.Contains(base, `\`) && !strings.Contains(base, `/`) {
		sep = `\`
	}
	rooted := strings.HasPrefix(base, `/`) || strings.HasPrefix(base, `\`)
	drive := ""
	if len(base) >= 2 && base[1] == ':' {
		drive = base[:2]
		base = base[2:]
		rooted = strings.HasPrefix(base, `/`) || strings.HasPrefix(base, `\`)
	}
	var segs []string
	segs = append(segs, strings.FieldsFunc(base, func(r rune) bool { return r == '/' || r == '\\' })...)
	for _, s := range strings.FieldsFunc(rel, func(r rune) bool { return r == '/' || r == '\\' }) {
		switch s {
		case ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, s)
		}
	}
	out := strings.Join(segs, sep)
	if rooted {
		out = sep + out
	}
	return drive + out
}

// mapDrive rewrites a target rooted on a mounted drive onto the location the
// drive really names. An unresolved mapping drops the target's knownness, so
// the effect widens to ⊤ rather than claiming a local path.
func (l *lowerer) mapDrive(t resolvedTarget) resolvedTarget {
	if l.state == nil {
		return t
	}
	if out, present, known := l.state.RewriteDrive(t.raw); present {
		if !known {
			t.eval.Known = false
			return t
		}
		t.raw = out
	}
	if t.eval.Known && t.eval.Text != "" {
		if out, present, known := l.state.RewriteDrive(t.eval.Text); present && known {
			t.eval.Text = out
		}
	}
	return t
}

// scopeForTarget maps a resolved target onto an effect scope: a known value →
// its concrete scope; a present-but-unresolved word → ⊤ (the sound stand-in);
// no textual target → ⊥ (the spec contributes no operand).
func scopeForTarget(t resolvedTarget) engine.Scope {
	switch {
	case t.raw == "":
		return engine.ScopeBottom()
	case t.eval.Known && t.eval.Text != "":
		return scopeOf(t.eval.Text)
	default:
		return engine.ScopeTop()
	}
}

// egressHostOf extracts a literal network host from an unresolved egress
// target whose host part is literal and only the tail is dynamic
// ("http://evil.example/$lines" → "evil.example"). A host that fails the
// host grammar yields no host: the egress then stays wholly unresolved (⊤).
func egressHostOf(s string) (string, bool) {
	rest := ""
	if i := strings.Index(s, "://"); i > 0 {
		if strings.ContainsAny(s[:i], "/@$ \\") {
			return "", false
		}
		rest = s[i+3:]
	} else if strings.HasPrefix(s, "//") {
		rest = s[2:] // UNC/SMB authority
	} else {
		return "", false
	}
	if end := strings.IndexAny(rest, "/?#\\"); end >= 0 {
		rest = rest[:end]
	}
	host := rest
	if j := strings.LastIndex(host, "@"); j >= 0 {
		host = host[j+1:]
	}
	if strings.HasPrefix(host, "[") { // [IPv6]:port
		if j := strings.Index(host, "]"); j >= 0 {
			host = host[1:j]
		}
	} else if j := strings.LastIndex(host, ":"); j >= 0 {
		host = host[:j] // host:port
	}
	if host == "" || !engine.HostShapedLenient(host) {
		return "", false
	}
	return host, true
}

// emitEnvReads reports the environment variables word evaluations referenced:
// each becomes one EnvRead effect, deduplicated per lowering. The analysis
// itself never reads the host environment (SECURITY.md, Data Protection).
func (l *lowerer) emitEnvReads(label string, pos Pos, names []string) {
	for _, n := range names {
		if n == "" || l.envEmitted[n] {
			continue
		}
		l.envEmitted[n] = true
		l.emitEff(effectOf(engine.KindEnvRead, scopeOf(n), engine.ModeDirect, false),
			atom(engine.AtomCommand, label, pos), atom(engine.AtomOperand, n, pos))
		l.note("$env:%s → EnvRead", n)
	}
}

// argumentEnvReads reports the environment variables the invocation's argument
// words reference (Finding 7). A `$env:` reference is an environment read
// wherever it appears on the command line; `emitSpec`/`dataFiles` only forward
// the reads of *target* words, so an argument value (`-Body $env:GITHUB_TOKEN`)
// or a positional operand was silently dropped.
//
// The word text is checked before evaluation so an ordinary literal argument
// costs nothing: the evaluation — and the budget step it charges — happens only
// for a word that can carry an environment reference.
func (l *lowerer) argumentEnvReads(c *Command, cmd string) {
	if c == nil {
		return
	}
	for _, b := range c.Bindings {
		if b != nil {
			l.wordEnvReads(cmd, b.Value)
		}
	}
	for _, a := range c.Args {
		l.wordEnvReads(cmd, a)
	}
}

// wordEnvReads evaluates one argument word that references the environment and
// reports each variable it reads. Deduplication against the target-position
// path is `envEmitted`'s, so a variable named twice yields one read.
func (l *lowerer) wordEnvReads(label string, w *Word) {
	if w == nil {
		return
	}
	if w.EnvName == "" && !containsEnvReference(w.Text) {
		return
	}
	ev := l.evalWord(w)
	l.emitEnvReads(label, w.Pos, ev.EnvReads)
}

// containsEnvReference reports whether a word's text can carry a `$env:`
// reference. Case-insensitive: PowerShell variable names are.
func containsEnvReference(text string) bool {
	return strings.Contains(strings.ToLower(text), "$env:")
}

// emitSpec lowers one cmdlet spec: it resolves the target set and emits the
// corresponding effect(s), handling the Env/Variable/Registry providers and
// credential-material detection for reads.
func (l *lowerer) emitSpec(c *Command, cmd string, sp Spec) {
	base := atom(engine.AtomCommand, cmd, c.Pos)
	targets := l.targetWords(c, sp.Target)
	for _, t := range targets {
		l.emitEnvReads(cmd, c.Pos, t.eval.EnvReads)
	}
	// Credential material is recognised by the command's text (the literal
	// `.aws\credentials` operand) and by the provenance a target word carries:
	// a variable bound from a credential-shaped value (`$p = "$HOME\.aws\
	// credentials"; gc $p`) is unknown as a path but known to hold a secret
	// (Finding 119), and a variable whose VALUE is a path to a credential file
	// (`Get-Content $env:NETRC`, Finding 115) names credential material exactly
	// as the literal path does.
	cred := sp.Kind == engine.KindFSRead && (isCredentialText(c.Text) || anyTargetSecret(targets) || anyTargetSecretPath(targets))
	// remotePayload is the provenance a remote (UNC) write ships: everything
	// the command reads, joined over its target words and its effects so far.
	// It is computed per command because the facade's remote-sink rule runs
	// after the report is normalised, by which point a ⊤ target merged with a
	// UNC one has erased the authority (Findings 96/121).
	payload := l.remotePayload(c, targets)
	if len(targets) == 0 {
		// A path/name/url effect with no operand is fed from the pipeline or a
		// default location: the target is unknown, so widen to ⊤ rather than
		// claim ⊥ (no target).
		switch sp.Target {
		case TargetPath, TargetURL, TargetName:
			e := effectOf(sp.Kind, engine.ScopeTop(), sp.Mode, sp.Reversible)
			l.emitEff(e, withSink([]engine.Atom{base}, e)...)
			// Note: the effect's *target* is ⊤, but the effect is not the ⊤
			// shape (CodeExec over any), so the conservative flag is deliberately
			// NOT set here: the result contract ties Conservative to a genuine
			// CodeExec/⊤ effect, and a read/write with an unknown target is still
			// a bounded kind.
			l.note("%s: %s ⊤ (pipelines/default) → %s", cmd, sp.Op, sp.Kind)
			// Finding 1: a write/metadata change with no operand that is fed by
			// a pipeline acts on whatever the upstream stages produced
			// (`Get-ChildItem | Remove-Item -Recurse -Force`), so its target is
			// genuinely arbitrary, not the default location. Degrade to the
			// canonical ⊤ so the report cannot read as a benign bounded write.
			// A standalone command with no operand (`Remove-Item` alone) is a
			// binding error or a default location and keeps the bounded effect
			// above; so does a pipeline *read* (`Get-ChildItem | Sort-Object`),
			// whose default location is not arbitrary.
			if l.curPipe != 0 && (sp.Kind == engine.KindFSWrite || sp.Kind == engine.KindFSMeta) {
				l.top(cmd + ": no operand; acting on pipeline input")
			}
			if cred {
				l.emitEff(effectOf(engine.KindCredAccess, engine.ScopeTop(), engine.ModeDirect, false),
					base, atom(engine.AtomSource, "credential", c.Pos))
				l.note("%s: credential material ⊤ → CredAccess", cmd)
			}
			return
		}
		l.emitOne(c, cmd, sp, resolvedTarget{}, cred, payload)
		return
	}
	for _, t := range targets {
		l.emitOne(c, cmd, sp, t, cred, payload)
	}
}

// anyTargetSecret reports whether any resolved target word carries the secret
// label: a variable whose value the script built from credential material is
// unknown as a path but known to be secret, and reading it is credential
// access (Finding 119).
func anyTargetSecret(targets []resolvedTarget) bool {
	for _, t := range targets {
		if !t.eval.Taint.IsTop() && t.eval.Taint.Contains(engine.TaintSecret) {
			return true
		}
	}
	return false
}

// anyTargetSecretPath reports whether any resolved target word reads an
// environment variable whose VALUE is a path to a credential file
// (`Get-Content $env:NETRC`, Finding 115). The variable's value is only a
// path, so the read of the variable itself is not secret-bearing; the file it
// names is, exactly as the literal path is.
func anyTargetSecretPath(targets []resolvedTarget) bool {
	for _, t := range targets {
		for _, n := range t.eval.EnvReads {
			if engine.SecretPathEnvName(n) {
				return true
			}
		}
	}
	return false
}

// topTargetKind reports whether an effect kind's target names a resource the
// analysis must bound (Finding 1). It mirrors bind.topTargetKind: a read,
// write or metadata change of the filesystem, a network endpoint, a credential
// store, a privilege boundary, an IPC endpoint, a process, a signal, a
// persistence root or an environment variable. Data-only kinds (Stdio,
// EnvWrite) are excluded.
func topTargetKind(k engine.EffectKind) bool {
	switch k {
	case engine.KindFSRead, engine.KindFSWrite, engine.KindFSMeta,
		engine.KindNetEgress, engine.KindNetIngress,
		engine.KindCredAccess, engine.KindPrivEsc,
		engine.KindIPC, engine.KindProcSpawn, engine.KindProcSignal,
		engine.KindPersist, engine.KindEnvRead:
		return true
	}
	return false
}

// remotePayload is the provenance a remote (UNC) write ships with the bytes it
// writes: the joined taint of the command's target words (a variable bound from
// a credential read carries the secret label) and of the effects the command
// emitted so far (its FSRead/FSMeta/CredAccess and, unlike the facade's rule,
// its EnvRead — a secret written from `$env:AWS_SECRET_ACCESS_KEY` is as much
// an exfiltration as one written from a file). The facade's remote-sink pass
// runs after normalisation, where a ⊤ target merged with the UNC one has lost
// the authority and where EnvRead is not part of the payload; emitting the
// egress here, per target, keeps both (Findings 96 and 121).
func (l *lowerer) remotePayload(c *Command, targets []resolvedTarget) engine.Taint {
	payload := engine.TaintBottom()
	for _, t := range targets {
		payload = payload.Join(t.eval.Taint)
	}
	for _, e := range l.effects {
		switch e.Kind {
		case engine.KindFSRead, engine.KindFSMeta, engine.KindCredAccess, engine.KindEnvRead, engine.KindEnvWrite:
		default:
			continue
		}
		payload = payload.Join(e.Taint)
		if engine.IsSecretRead(e) {
			payload = payload.Join(engine.TaintOf(engine.TaintSecret))
		}
	}
	return payload.Join(l.pipeInTaint[l.curPipe])
}

// providerOf returns the provider a resolved target names. The classification
// follows the *evaluated* text when the word is statically known, so a target
// held in a variable (`$c = 'HKLM:\…\Run'; Set-ItemProperty -Path $c`,
// `$p = 'Env:AWS_SECRET_ACCESS_KEY'; gc $p`) is classified by the value it
// denotes; the raw spelling is only the fallback for an unresolved word
// (Findings 73 and 155).
func providerOf(t resolvedTarget) string {
	if t.eval.Known && t.eval.Text != "" {
		return driveOf(t.eval.Text)
	}
	return driveOf(t.raw)
}

func (l *lowerer) emitOne(c *Command, cmd string, sp Spec, t resolvedTarget, cred bool, payload engine.Taint) {
	base := []engine.Atom{atom(engine.AtomCommand, cmd, c.Pos)}
	if t.raw != "" {
		base = append(base, atom(engine.AtomOperand, t.raw, l.targetPos(c, t.raw)))
	}
	// provText is the spelling the provider classification and the Env: name
	// are read from: the evaluated value when known, else the raw word.
	provText := t.raw
	if t.eval.Known && t.eval.Text != "" {
		provText = t.eval.Text
	}
	switch providerOf(t) {
	case DriveEnv:
		en := envNameOf(provText)
		kind := engine.KindEnvRead
		if sp.Kind == engine.KindFSWrite || sp.Kind == engine.KindFSMeta {
			kind = engine.KindEnvWrite
		}
		e := effectOf(kind, scopeOf(en), sp.Mode, sp.Reversible)
		// A whole-environment read (`Env:\`, `Env:*`) is secret-bearing by
		// construction; a single credential-shaped name is recognised by
		// IsSecretRead through its target.
		if en == "Env:" {
			e.Taint = e.Taint.Join(engine.TaintOf(engine.TaintSecret))
		}
		l.emitEff(e, base...)
		l.note("%s: %s Env:%s → %s", cmd, sp.Op, en, kind)
		return

	case DriveVariable:
		l.note("%s: %s Variable: provider is session-local → no external effect", cmd, sp.Op)
		return

	case DriveRegistry:
		// Persistence is a property of the command, not of the analysing host:
		// the report is routinely consumed by a control plane that dispatches to
		// Windows endpoints (that is what the --windows tri-state exists for), so
		// a statically known registry target must never be dropped on a
		// non-Windows host. Without the provider the write still lowers to
		// Persist; an unresolved target widens to ⊤.
		kind := sp.Kind
		if sp.Kind == engine.KindFSWrite || sp.Kind == engine.KindFSMeta || sp.Kind == engine.KindFSRead {
			kind = engine.KindPersist
		}
		if !l.windows {
			l.emitEff(effectOf(engine.KindPersist, scopeForTarget(t), sp.Mode, sp.Reversible), base...)
			l.note("%s: %s %s → Persist (Registry provider; host-agnostic)", cmd, sp.Op, quoteTarget(provText))
			return
		}
		l.emitEff(effectOf(kind, scopeForTarget(t), sp.Mode, sp.Reversible), base...)
		l.note("%s: %s %s → %s", cmd, sp.Op, quoteTarget(provText), kind)
		return

	case DriveFunction, DriveAlias:
		// Function:/Alias: name in-memory session state, which is not durable
		// off-process state: a write there has no external effect.
		l.note("%s: %s %s → %s: session-local provider, no external effect", cmd, sp.Op, t.raw, providerOf(t))
		return

	case DriveWSMan:
		// WSMan: is durable host configuration (like the registry), so a write
		// lowers to Persist.
		l.emitEff(effectOf(engine.KindPersist, scopeForTarget(t), sp.Mode, sp.Reversible), base...)
		l.note("%s: %s %s → Persist (WSMan configuration)", cmd, sp.Op, quoteTarget(provText))
		return

	case DriveCert:
		// Cert: is the certificate store: reading it is credential access, while
		// installing/removing a certificate mutates persisted host state.
		kind := engine.KindCredAccess
		if sp.Kind == engine.KindFSWrite || sp.Kind == engine.KindFSMeta {
			kind = engine.KindPersist
		}
		l.emitEff(effectOf(kind, scopeForTarget(t), sp.Mode, sp.Reversible), base...)
		l.note("%s: %s %s → %s (certificate store)", cmd, sp.Op, quoteTarget(provText), kind)
		return
	}

	// Egress target gate: a NetEgress target must pass the host/URL grammar.
	// A statically-known target is judged literally. An unresolved target
	// keeps its egress: scoped to the literal host when one prefixes the
	// dynamic tail, else widened to ⊤ (the unresolved egress keeps
	// participating in the network controls). A literal that names no network
	// address creates no egress effect at all. Destination parameters
	// (-Uri, -ComputerName) name hosts by declaration, so the lenient grammar
	// accepts single-label computer names.
	scope := scopeForTarget(t)
	if t.raw != "" && !t.eval.Known {
		l.note("%s: target %s is unresolved → ⊤", cmd, quoteTarget(t.raw))
	}
	if sp.Kind == engine.KindNetEgress {
		switch {
		case t.raw == "":
			// No target text (TargetNone/TargetSelf specs): the effect keeps
			// the ⊥ target it always had.
		case t.eval.Known && t.eval.Text == "":
			l.note("%s: %s evaluates to an empty target → no egress", cmd, sp.Op)
			l.gatedEgress = true
			return
		case t.eval.Known:
			if !engine.HostShapedLenient(t.eval.Text) {
				l.note("%s: %s %s names no network address → no egress", cmd, sp.Op, quoteTarget(t.eval.Text))
				l.gatedEgress = true
				return
			}
			scope = scopeOf(t.eval.Text)
		default:
			if host, ok := egressHostOf(t.raw); ok {
				// The endpoint is literal even though the tail is dynamic:
				// scope the egress to the host it would contact.
				scope = scopeOf(host)
				l.note("%s: endpoint host %s (unresolved tail) → host-scoped egress", cmd, quoteTarget(host))
			} else {
				scope = engine.ScopeTop()
				l.note("%s: unresolved egress target %s → ⊤", cmd, quoteTarget(t.raw))
			}
		}
	}
	e := effectOf(sp.Kind, scope, sp.Mode, sp.Reversible)
	switch sp.Kind {
	case engine.KindNetEgress:
		// The word's provenance (a secret-bearing variable interpolated into
		// the request) flows onto the egress effect.
		e.Taint = e.Taint.Join(t.eval.Taint)
	case engine.KindFSRead, engine.KindFSWrite, engine.KindFSMeta:
		// A read of a variable that holds credential material is a secret
		// read, and a write of one carries the secret onto the file it writes
		// (so a later upload of that file pairs, Finding 94). The provenance
		// of an expression stage consumed from the pipeline joins here too,
		// and so does the secret label of a credential path named by an
		// environment variable (`Get-Content $env:NETRC | iwr …`, Finding 115).
		e.Taint = e.Taint.Join(t.eval.Taint).Join(l.pipeInTaint[l.curPipe])
		if cred && sp.Kind == engine.KindFSRead {
			e.Taint = e.Taint.Join(engine.TaintOf(engine.TaintSecret))
		}
	}
	// Finding 1: a target the analysis could not bound makes the named effect
	// unbounded — the read, write, metadata change or egress may act on any
	// resource — so the canonical ⊤ accompanies it and the report is
	// conservative. This is the dynamic-operand spelling (`Get-Content
	// $env:NETRC`, `Remove-Item $env:TMP`); the no-operand pipeline spelling is
	// escalated in emitSpec, and a standalone command with no operand keeps its
	// bounded default-location effect.
	if e.Target.IsTop() && topTargetKind(e.Kind) {
		l.top(cmd + ": unresolved " + string(e.Kind) + " target")
	}
	l.emitEff(e, withSink(base, e)...)
	l.note("%s: %s %s → %s", cmd, sp.Op, quoteTarget(t.eval.Text), sp.Kind)
	if cred {
		l.emitEff(effectOf(engine.KindCredAccess, scope, engine.ModeDirect, false),
			append(base, atom(engine.AtomSource, "credential", c.Pos))...)
		l.note("%s: credential material %s → CredAccess", cmd, quoteTarget(t.eval.Text))
	}
	l.remoteWriteEgress(c, cmd, sp, t, e, payload)
}

// remoteWriteEgress reports the network effect a write to a remote filesystem
// location implies. A UNC (`\\host\share\…`, `//host/share/…`) or NFS/scp-
// spelled (`host:/path`) target is not a location on this host: writing it
// sends the bytes to that authority. The facade adds the same effect from the
// normalised report, but by then a ⊤ target merged with the UNC one
// (`Set-Content \\evil\share\c $t`, whose positional value is unresolved) has
// erased the authority, and its payload rule does not include an EnvRead.
// Emitting the egress here, per target, before the merge, keeps the host and
// the secret provenance (Findings 96 and 121). Like the facade's rule it is
// one-sided — a write gains a network effect, never loses one — and a
// loopback authority or a plain local path contributes nothing.
func (l *lowerer) remoteWriteEgress(c *Command, cmd string, sp Spec, t resolvedTarget, write engine.Effect, payload engine.Taint) {
	if sp.Kind != engine.KindFSWrite && sp.Kind != engine.KindFSMeta {
		return
	}
	if !t.eval.Known {
		// An unresolved write target may be anywhere, a share included: the
		// facade models the ambiguous authority as an unresolved sink, and so
		// does this per-target rule, so the network layer still sees it.
		if strings.HasPrefix(t.raw, `\\`) || strings.HasPrefix(t.raw, "//") {
			e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeDirect, true)
			e.Taint = e.Taint.Join(payload)
			l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, cmd, c.Pos), atom(engine.AtomOperand, t.raw, t.pos)}, e)...)
			l.note("%s: %s %s is an unresolved remote write → NetEgress(⊤)", cmd, sp.Op, quoteTarget(t.raw))
		}
		return
	}
	targets := []string{t.eval.Text}
	if write.Target.IsTop() {
		return
	}
	for _, p := range targets {
		host, ok := engine.UNCHost(p)
		if !ok {
			if engine.UNCUnresolved(p) {
				e := effectOf(engine.KindNetEgress, engine.ScopeTop(), engine.ModeDirect, true)
				e.Taint = e.Taint.Join(payload)
				l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, cmd, c.Pos), atom(engine.AtomOperand, t.raw, t.pos)}, e)...)
				l.note("%s: %s %s is an ambiguous remote write → NetEgress(⊤)", cmd, sp.Op, quoteTarget(p))
				continue
			}
			if h, isRemote := engine.HostPath(p); isRemote {
				host = h
			} else {
				continue
			}
		}
		e := effectOf(engine.KindNetEgress, engine.ScopeOf(host), engine.ModeDirect, true)
		e.Taint = e.Taint.Join(payload)
		l.emitEff(e, withSink([]engine.Atom{atom(engine.AtomCommand, cmd, c.Pos), atom(engine.AtomOperand, t.raw, t.pos)}, e)...)
		l.note("%s: %s %s is a remote write → NetEgress(%s)", cmd, sp.Op, quoteTarget(p), host)
	}
}

// targetWords resolves the target words a spec applies to, evaluated against Σ.
func (l *lowerer) targetWords(c *Command, k TargetKind) []resolvedTarget {
	switch k {
	case TargetNone:
		return nil
	case TargetSelf:
		if c.Name != "" {
			return []resolvedTarget{{raw: c.Name, pos: c.Pos, eval: evaluatedWord{Text: c.Name, Known: true}}}
		}
		return nil
	case TargetCwd:
		return []resolvedTarget{{raw: ".", pos: c.Pos, eval: evaluatedWord{Text: ".", Known: true}}}
	}
	var vals []resolvedTarget
	add := func(w *Word) {
		if w != nil {
			vals = append(vals, l.resolveTarget(w))
		}
	}
	switch k {
	case TargetPath:
		// A filesystem target is resolved against the tracked location: a
		// relative path after `cd C:\Users\bob\.aws` names a file under that
		// directory, not a bare word (Finding 100).
		addPath := func(w *Word) {
			if w != nil {
				vals = append(vals, l.resolvePath(w))
			}
		}
		for _, b := range c.Bindings {
			if b.Param != nil && pathParam(b.Param.Bare()) && b.Value != nil {
				addPath(b.Value)
			}
		}
		// A positional operand names the item the cmdlet acts on, so it is
		// combined with the named path parameters rather than being dropped when
		// one is present (`Move-Item C:\a -Destination C:\b` acts on both).
		for _, a := range c.Args {
			addPath(a)
		}
		// A filesystem-selection parameter (-Include/-Exclude/-Filter) is not a
		// path and must not be recorded as the target: it only filters a query.
		// When no path parameter or operand names the location, no target is
		// contributed, so emitSpec widens it to ⊤ (a bounded effect kind over an
		// unknown target) rather than fabricating a path from the pattern.
	case TargetURL:
		// A network target is carried by a URL-ish parameter (-Uri/-Url/
		// -ConnectionUri/-Proxy/-SmtpServer); a probe cmdlet may instead name its
		// peer with a host-style parameter (-ComputerName/-Name), so those are
		// consulted next. Only when neither is present is the URL the operand, as
		// in `Invoke-WebRequest https://…`. An explicit parameter deliberately
		// wins over any stray operand, so the egress is reported at the
		// parameter's endpoint rather than at a decoy operand.
		//
		// -Proxy is a proxy the request is sent *through*, not its destination,
		// so it is collected apart from the URL parameters and appended after
		// them: it must neither suppress the -Uri/operand lookup nor become the
		// command's only egress target. An empty value (`-Proxy $null`, the
		// documented "no proxy" spelling) names no endpoint at all and is
		// ignored rather than gating the command's whole NetEgress (Finding 124).
		var proxy []resolvedTarget
		for _, b := range c.Bindings {
			if b.Param == nil || !urlParam(b.Param.Bare()) || b.Value == nil {
				continue
			}
			t := l.resolveTarget(b.Value)
			if strings.EqualFold(b.Param.Bare(), "proxy") {
				if t.eval.Known && t.eval.Text == "" {
					l.note("%s: -Proxy is empty → no proxy endpoint", cmdLabel(c, c.Name))
					continue
				}
				proxy = append(proxy, t)
				continue
			}
			vals = append(vals, t)
		}
		if len(vals) == 0 {
			for _, b := range c.Bindings {
				if b.Param != nil && nameParam(b.Param.Bare()) && b.Value != nil {
					add(b.Value)
				}
			}
		}
		if len(vals) == 0 {
			for _, a := range c.Args {
				add(a)
			}
		}
		vals = append(vals, proxy...)
	case TargetName:
		for _, b := range c.Bindings {
			if b.Param != nil && nameParam(b.Param.Bare()) && b.Value != nil {
				add(b.Value)
			}
		}
		if len(vals) == 0 {
			for _, a := range c.Args {
				add(a)
			}
		}
	}
	return vals
}

// cleanTarget returns a word's target text with one matching pair of surrounding
// quotes stripped, so a quoted operand records the real path (`'C:\a'` →
// `C:\a`) rather than the quoted source spelling.
func cleanTarget(w *Word) string {
	if w == nil {
		return ""
	}
	return unquoteWord(w.Text)
}

// downloadOutputCmdlets are the download clients whose output-file parameter
// receives the fetched body: the write of that file is the ingest sink of the
// fetch (curl -o f URL's PowerShell counterpart), so the report can pair the
// egress with the file it wrote.
var downloadOutputCmdlets = map[string]bool{
	"invoke-webrequest": true,
	"invoke-restmethod": true,
}

// dataFiles lowers the data-file parameters of a cmdlet that is otherwise about
// something else (a network request, a mail message): -InFile and -Attachments
// name a file that is read, -OutFile names a file that is written, and the
// catalog output path is written by New-FileCatalog. Without this the file
// read/write would be lost.
func (l *lowerer) dataFiles(c *Command, cmd string) {
	for _, b := range c.Bindings {
		if b.Param == nil || b.Value == nil {
			continue
		}
		kind, ok := dataFileKind(cmd, b.Param.Bare())
		if !ok {
			continue
		}
		t := l.resolveTarget(b.Value)
		if t.raw == "" {
			continue
		}
		l.emitEnvReads(cmd, c.Pos, t.eval.EnvReads)
		e := effectOf(kind, scopeForTarget(t), engine.ModeDirect, kind == engine.KindFSRead)
		if kind == engine.KindFSRead {
			// The provenance of the file word (a variable bound from a
			// credential) joins onto the read, so `-InFile $p` with
			// `$p = "$HOME\.aws\credentials"` is a secret read (Finding 119).
			e.Taint = e.Taint.Join(t.eval.Taint)
		}
		if kind == engine.KindFSWrite && downloadOutputCmdlets[strings.ToLower(cmd)] {
			// The file a download client writes holds the body it fetched:
			// that write is the ingest sink of the fetch (NetFlow == ingest).
			e.NetFlow = engine.FlowIngest
		}
		base := []engine.Atom{atom(engine.AtomCommand, cmd, c.Pos), atom(engine.AtomOperand, t.raw, b.Value.Pos)}
		l.emitEff(e, withSink(base, e)...)
		if !t.eval.Known {
			l.note("%s: %s %s is unresolved → ⊤", cmd, b.Param.Name, quoteTarget(t.raw))
		} else {
			l.note("%s: %s %s → %s", cmd, b.Param.Name, quoteTarget(t.eval.Text), kind)
		}
		if kind == engine.KindFSRead && (isCredentialText(t.raw) || (!t.eval.Taint.IsTop() && t.eval.Taint.Contains(engine.TaintSecret))) {
			l.emitEff(effectOf(engine.KindCredAccess, scopeForTarget(t), engine.ModeDirect, false),
				atom(engine.AtomCommand, cmd, c.Pos), atom(engine.AtomSource, "credential", b.Value.Pos))
			l.note("%s: credential material %s → CredAccess", cmd, quoteTarget(t.raw))
		}
	}
}

// dataFileKind classifies a parameter that names a data file read from or
// written to by a cmdlet: -InFile/-Attachments are reads; -OutFile is a write.
// The catalog output path is a write only for New-FileCatalog — Test-FileCatalog
// accepts the same parameter names but merely reads the catalog it verifies, so
// the classification is cmdlet-aware rather than global.
func dataFileKind(cmd, bare string) (engine.EffectKind, bool) {
	b := bareParam(bare)
	if inNamesPrefix(readDataNames, b) {
		return engine.KindFSRead, true
	}
	if inNamesPrefix(writeDataNames, b) {
		return engine.KindFSWrite, true
	}
	if strings.EqualFold(cmd, "New-FileCatalog") && inNamesPrefix(catalogOutputNames, b) {
		return engine.KindFSWrite, true
	}
	return "", false
}

// targetPos returns the source position of the word that carries target: the
// binding value or positional argument it was read from. It falls back to the
// command's own position when the target is synthetic (".", the command name)
// or cannot be located, so the operand atom a why-trace cites points at the
// operand rather than the whole command.
func (l *lowerer) targetPos(c *Command, target string) Pos {
	if c == nil {
		return Pos{}
	}
	for _, b := range c.Bindings {
		if b != nil && b.Value != nil && b.Value.Text == target {
			return b.Value.Pos
		}
	}
	for _, a := range c.Args {
		if a != nil && a.Text == target {
			return a.Pos
		}
	}
	return c.Pos
}

// redirectKind maps a redirection operator onto the effect it has on its
// target file: `>`/`>>` (optionally stream-qualified, `2>`, `*>>`) write it,
// while `<` reads it. ok is false for an operator that names no file — in
// particular a stream merge (2>&1, *>&1), whose target is a file descriptor.
func redirectKind(op string) (engine.EffectKind, bool) {
	if strings.Contains(op, "&") {
		return "", false
	}
	s := strings.TrimSpace(op)
	i := 0
	for i < len(s) && (s[i] == '*' || (s[i] >= '0' && s[i] <= '9')) {
		i++
	}
	if i >= len(s) {
		return "", false
	}
	switch s[i] {
	case '>':
		return engine.KindFSWrite, true
	case '<':
		return engine.KindFSRead, true
	}
	return "", false
}

// redirs lowers a command's redirections: > and >> write their target file and
// < reads it. A redirection word evaluated against Σ resolves to its concrete
// path; an unresolved one degrades the effect's target to ⊤.
func (l *lowerer) redirs(c *Command) {
	l.lowerRedirs(c.Name, c.Pos, c.Redirs)
}

// lowerRedirs lowers one redirection list. label and pos identify the construct
// the redirection belongs to: a command, or an expression pipeline whose
// statement is a KindRedirect ($x > f, (Get-Date) > f).
func (l *lowerer) lowerRedirs(label string, pos Pos, rs []*Redirect) {
	for _, r := range rs {
		kind, ok := redirectKind(r.Op)
		if !ok {
			// A stream merge (2>&1, *>&1): the target is a file descriptor, not
			// a path, so no file is read or written.
			l.note("redirection %s → no file target", r.Op)
			continue
		}
		read := kind == engine.KindFSRead
		if r.Word == nil || r.Word.Text == "" {
			l.emitEff(effectOf(kind, engine.ScopeTop(), engine.ModeDirect, read),
				atom(engine.AtomRedirect, r.Op, r.Pos))
			l.note("redirection %s → %s(⊤)", r.Op, kind)
			continue
		}
		t := l.resolvePath(r.Word)
		l.emitEnvReads(label, pos, t.eval.EnvReads)
		e := effectOf(kind, scopeForTarget(t), engine.ModeDirect, read)
		// A redirection of an expression stage's output (`$env:SECRET > f`,
		// `$env:SECRET | Out-File f` via the pipeline group) writes what the
		// stage produced, so it inherits that provenance (Finding 109).
		e.Taint = e.Taint.Join(t.eval.Taint).Join(l.pipeInTaint[l.curPipe])
		if !t.eval.Known {
			l.note("redirection %s %s is unresolved → %s(⊤)", r.Op, r.Word.Text, kind)
		} else {
			l.note("redirection %s %s → %s", r.Op, t.eval.Text, kind)
		}
		l.emitEff(e,
			atom(engine.AtomCommand, label, pos), atom(engine.AtomRedirect, r.Word.Text, r.Word.Pos))
	}
}

// bumpFor raises the destructiveness for confirmed destructive invocations.
func (l *lowerer) bumpFor(c *Command, cmd string) {
	if strings.EqualFold(cmd, "Remove-Item") {
		if c.HasParam("Recurse") || c.HasParam("Force") || hasSwitchCanon(c, "recurse") || hasSwitchCanon(c, "force") {
			l.bump = l.bump.Join(engine.DestructCritical)
			l.note("Remove-Item with -Recurse/-Force: recursive/forced delete → Critical")
		}
		return
	}
	// Disk-wiping Storage cmdlets destroy data irreversibly; escalate them to
	// Critical like the equivalent util-linux/fdisk operations.
	switch {
	case strings.EqualFold(cmd, "Clear-Disk"),
		strings.EqualFold(cmd, "Format-Volume"),
		strings.EqualFold(cmd, "Remove-Partition"):
		l.bump = l.bump.Join(engine.DestructCritical)
		l.note("%s: disk/volume destruction → Critical", cmd)
	}
}

// hasSwitchCanon reports whether the command carries a switch whose canonical
// name is canon, accepting PowerShell's parameter-name abbreviation (`-Rec` →
// recurse).
func hasSwitchCanon(c *Command, canon string) bool {
	if c == nil {
		return false
	}
	for _, p := range c.Params {
		if p == nil {
			continue
		}
		if got, ok := switchCanon(p.Bare()); ok && got == canon {
			return true
		}
	}
	return false
}

// assignment lowers a variable/environment assignment and binds the assigned
// value in Σ. A statically-known literal value makes later reads concrete; a
// value produced by commands stays unknown and carries the provenance of the
// right-hand side's effects. A member/index target ($o.Prop = v) binds nothing:
// its base variable is invalidated instead, so a later read of the base
// degrades to ⊤ rather than to the member's value.
func (l *lowerer) assignment(a *Assign, rhs []engine.Effect) {
	if a == nil {
		return
	}
	// Classify every target: $a,$env:X = … mixes drives.
	type bindTarget struct {
		drive, name string
	}
	var binds []bindTarget
	for _, w := range a.Targets {
		if w == nil {
			continue
		}
		d, n := classifyVar(w.Text)
		binds = append(binds, bindTarget{d, n})
	}
	if len(binds) == 0 && len(a.Invalidate) == 0 {
		l.top("assignment with an unknown target")
		return
	}

	// The value: a pure literal/expression right-hand side is evaluated
	// against Σ; a command right-hand side yields an unknown value carrying
	// the RHS effects' provenance — and untrusted, since any command's output
	// is run-time data (the bash frontend's rule for command substitutions).
	valueKnown := len(a.RHS) == 0
	var value evaluatedWord
	if valueKnown {
		value = l.evalWord(a.Value)
		// Finding 7: a credential-shaped environment variable read on the
		// right-hand side is an environment read even when the assignment
		// itself has no external effect. Without this,
		// `$t = $env:AWS_SECRET_ACCESS_KEY; Invoke-WebRequest -Body $t`
		// reported only the request.
		if a.Value != nil {
			l.emitEnvReads("=", a.Value.Pos, value.EnvReads)
			// A value the analysis cannot resolve still carries the secret
			// label when its literal text names credential material: `$p =
			// "$HOME\.aws\credentials"` binds an unknown path, but one that is
			// known to be a credential, so the later `gc $p` is a secret read
			// and the upload that follows pairs (Finding 119).
			if !value.Known && isCredentialText(a.Value.Text) {
				value.Taint = value.Taint.Join(engine.TaintOf(engine.TaintSecret))
			}
		}
	} else {
		value = evaluatedWord{Taint: rhsTaintOf(rhs).Join(engine.TaintOf(engine.TaintUntrusted))}
	}

	// A known hashtable literal binds entry-wise, so a later splat of the
	// variable can expand into parameter bindings.
	if valueKnown && a.Hash != nil {
		kvs, allKnown, taint := l.evalHashEntries(a.Hash)
		if allKnown && len(binds) == 1 && binds[0].drive == DriveVariable {
			l.state.SetHash(binds[0].name, kvs, taint)
			l.note("$%s := hashtable literal (%d entries)", binds[0].name, len(kvs))
			l.note("session variable assignment %s: no external effect", a.TargetWord.Text)
			return
		}
		value = evaluatedWord{Taint: taint}
		valueKnown = false
	}

	// A comma list is a PowerShell array and an operator expression (`1 + 2`,
	// `'a' + $b`) is a computed value: neither is one literal, so binding the
	// raw text would fabricate a target no PowerShell expression could name
	// (ADR-0003/ADR-0014). The documented multi-target form $a,$b = 'p1','p2'
	// is bound element-wise by the loop below instead.
	elementwise := false
	if valueKnown && len(binds) > 1 {
		_, elementwise = multiAssignParts(a.Value, len(binds))
	}
	if valueKnown && !elementwise {
		raw := ""
		if a.Value != nil {
			raw = a.Value.Text
		}
		if !isSingleExpression(raw) || len(splitTopLevelCommas(raw)) > 1 {
			value = evaluatedWord{Taint: value.Taint}
			valueKnown = false
		}
	}

	// A write through a member or an index does not give the base variable the
	// member's value: invalidate it, so a later read of the base degrades to ⊤
	// instead of resolving to a value the script never stored there.
	for _, w := range a.Invalidate {
		if w == nil {
			continue
		}
		if _, name := classifyVar(w.Text); name != "" {
			l.state.SetUnknown(name, value.Taint)
			l.note("$%s invalidated (member/index assignment)", name)
		}
	}
	if len(binds) == 0 {
		if a.TargetWord != nil {
			l.note("session variable assignment %s: no external effect", a.TargetWord.Text)
		}
		return
	}

	for i, b := range binds {
		switch b.drive {
		case DriveEnv:
			if b.name == "" {
				l.top("environment assignment with an unknown variable name")
				continue
			}
			l.emitEff(effectOf(engine.KindEnvWrite, scopeOf(b.name), engine.ModeDirect, false),
				atom(engine.AtomLiteral, b.name, a.Pos))
			l.note("$env:%s = … → EnvWrite", b.name)
			// The script itself determined the value: later $env:name reads
			// resolve through Σ (no second EnvRead is owed).
			l.bindVar("env:"+strings.ToLower(b.name), value, a.Op)
		case DriveRegistry:
			// As in emitOne: a registry assignment is durable persistence
			// wherever the analysis runs, so it is never elided on a non-Windows
			// host — the target widens to ⊤ when the name is not statically
			// known.
			scope := engine.ScopeTop()
			if b.name != "" {
				scope = scopeOf(b.name)
			}
			l.emitEff(effectOf(engine.KindPersist, scope, engine.ModeDirect, false),
				atom(engine.AtomLiteral, b.name, a.Pos))
			l.note("registry assignment %s → Persist", b.name)
		default:
			// A session-variable assignment has no external effect, but the
			// value must bind: later reads of the variable resolve through Σ.
			if valueKnown && len(binds) > 1 {
				// $a,$b = 1,2: element-wise binding only when the literal
				// element count matches the target count.
				if parts, ok := multiAssignParts(a.Value, len(binds)); ok {
					l.bindVar(b.name, l.evalWordTextStr(parts[i]), a.Op)
					continue
				}
			}
			l.bindVar(b.name, value, a.Op)
		}
	}
	l.note("session variable assignment %s: no external effect", a.TargetWord.Text)
}

// evalWord evaluates one word against Σ, charging the budget.
func (l *lowerer) evalWord(w *Word) evaluatedWord {
	l.step()
	return evalWordText(w, l.state)
}

// evalWordTextStr evaluates a raw text fragment (a multi-assign element) as an
// interpolated word, charging the budget.
func (l *lowerer) evalWordTextStr(text string) evaluatedWord {
	l.step()
	return evalWordText(&Word{Text: text}, l.state)
}

// bindVar writes one assignment into Σ. "=" stores a known value when the
// right-hand side is known; "+=" adds onto a known previous value when both
// operands are numeric and concatenates them otherwise; every other operator
// (or an unknown operand) degrades to set-but-unknown.
func (l *lowerer) bindVar(name string, v evaluatedWord, op string) {
	if name == "" {
		return
	}
	switch op {
	case "=", "":
		if v.Known {
			l.state.Set(name, v.Text, v.Taint)
		} else {
			l.state.SetUnknown(name, v.Taint)
		}
	case "+=":
		if prev := l.state.Get(name); prev != nil && prev.Set && prev.Known && v.Known {
			l.state.Set(name, plusValue(prev.Value, v.Text), prev.Taint.Join(v.Taint))
		} else {
			t := engine.TaintBottom()
			if prev != nil {
				t = prev.Taint
			}
			l.state.SetUnknown(name, t.Join(v.Taint))
		}
	default:
		t := v.Taint
		if prev := l.state.Get(name); prev != nil {
			t = t.Join(prev.Taint)
		}
		l.state.SetUnknown(name, t)
	}
}

// plusValue evaluates PowerShell's `+` on two known values: the sum when both
// are numeric (0 + 1 is 1, not "01"), a string concatenation otherwise.
// PowerShell's operand-typed `+` is richer than this (a string left operand
// concatenates even when the right one is numeric), so the numeric case is an
// approximation — but it is the one that keeps `$i += 1` from producing a
// fabricated numeric-looking target.
func plusValue(a, b string) string {
	av, aNum := numericLiteral(a)
	bv, bNum := numericLiteral(b)
	if !aNum || !bNum {
		return a + b
	}
	if ai, aInt := intLiteral(a); aInt {
		if bi, bInt := intLiteral(b); bInt {
			return strconv.Itoa(ai + bi)
		}
	}
	return strconv.FormatFloat(av+bv, 'g', -1, 64)
}

// evalHashEntries evaluates a hashtable literal's entries against Σ; the table
// is known only when every entry is. It returns the entries, that knownness,
// and the joined provenance of the entry values.
func (l *lowerer) evalHashEntries(ht *Hashtable) ([]KV, bool, engine.Taint) {
	taint := engine.TaintBottom()
	allKnown := true
	kvs := make([]KV, 0, len(ht.Entries))
	for _, e := range ht.Entries {
		l.step()
		ev := evalWordText(e.Value, l.state)
		taint = taint.Join(ev.Taint)
		if !ev.Known {
			allKnown = false
		}
		kvs = append(kvs, KV{Key: e.Name, Value: ev.Text, Known: ev.Known, Taint: ev.Taint})
	}
	return kvs, allKnown, taint
}

// expandSplat replaces a splatted operand or parameter value whose variable
// holds a fully-known hashtable with the parameter bindings it denotes; an
// unknown splat keeps its ⊤ trigger. An expanded operand is removed from the
// argument list: a splat denotes parameters, never an operand of its own, so
// leaving the raw `@p` text behind would let it be evaluated as a literal
// target (ADR-0014).
func (l *lowerer) expandSplat(c *Command) {
	var args []*Word
	expanded := false
	for _, a := range c.Args {
		if b, ok := l.splatBindings(c, a); ok {
			c.Bindings = append(c.Bindings, b...)
			expanded = true
			continue
		}
		args = append(args, a)
	}
	if expanded {
		c.Args = args
	}

	// A splat in a parameter-value position (-Path @p) is expanded the same
	// way: the entries denote the parameters, so the splat binding is replaced
	// by the bindings it stands for.
	orig := c.Bindings
	var binds []*Binding
	for _, b := range orig {
		if b != nil && b.Value != nil {
			if kv, ok := l.splatBindings(c, b.Value); ok {
				binds = append(binds, kv...)
				continue
			}
		}
		binds = append(binds, b)
	}
	c.Bindings = binds
}

// splatBindings expands one splatted word into the bindings its hashtable
// denotes, and reports ok=false when the word is not a splat, its variable is
// unknown, or any entry value is not statically known (the splat then keeps
// its ⊤ trigger). A switch entry registers its parameter on the command, so
// the escalations a switch carries (-Recurse → Critical) survive the splat.
func (l *lowerer) splatBindings(c *Command, a *Word) ([]*Binding, bool) {
	if a == nil || !a.Splat || a.VarName == "" {
		return nil, false
	}
	v := l.state.Get(a.VarName)
	if v == nil || !v.Known || len(v.Hash) == 0 {
		return nil, false
	}
	var bindings []*Binding
	for _, kv := range v.Hash {
		if !kv.Known {
			return nil, false
		}
		p := &Param{Pos: a.Pos, Name: "-" + kv.Key}
		switch {
		case isSwitchPrefix(kv.Key):
			// A switch entry: `$true` binds it, `$false` omits it.
			switch strings.ToLower(kv.Value) {
			case "true", "1":
				if c != nil {
					c.Params = append(c.Params, p)
				}
			case "false", "0", "":
				// omit
			default:
				bindings = append(bindings, &Binding{Param: p,
					Value: &Word{Pos: a.Pos, Text: kv.Value, Literal: true}})
			}
		default:
			bindings = append(bindings, &Binding{Param: p,
				Value: &Word{Pos: a.Pos, Text: kv.Value, Literal: true}})
		}
	}
	a.Splat = false // expanded: no longer a ⊤ trigger
	l.note("splatting $%s expanded (%d known entries)", a.VarName, len(v.Hash))
	return bindings, true
}

// multiAssignParts splits a literal right-hand side on top-level commas and
// reports whether the element count matches the target count, so
// $a,$b = 1,2 can bind element-wise.
func multiAssignParts(v *Word, want int) ([]string, bool) {
	if v == nil || v.Text == "" || want < 2 {
		return nil, false
	}
	parts := splitTopLevelCommas(v.Text)
	if len(parts) != want {
		return nil, false
	}
	for _, p := range parts {
		if p == "" {
			return nil, false
		}
	}
	return parts, true
}

// rhsTaintOf folds the provenance a right-hand side's effects contribute to
// the assigned value: credential reads taint secret, filesystem reads
// filesystem, network ingress network+untrusted, environment reads env. It is
// the per-assignment counterpart of the bash frontend's outTaintOf.
func rhsTaintOf(rhs []engine.Effect) engine.Taint {
	t := engine.TaintBottom()
	for _, e := range rhs {
		switch {
		case e.Kind == engine.KindCredAccess || engine.IsSecretRead(e):
			t = t.Join(engine.TaintOf(engine.TaintSecret))
		case e.Kind == engine.KindFSRead:
			t = t.Join(engine.TaintOf(engine.TaintFileSystem))
		case e.Kind == engine.KindNetIngress:
			t = t.Join(engine.TaintOf(engine.TaintNetwork, engine.TaintUntrusted))
		case e.Kind == engine.KindEnvRead:
			t = t.Join(engine.TaintOf(engine.TaintEnv))
		}
	}
	return t
}

// splitTopLevelCommas splits s on commas that sit outside any brackets, braces,
// parentheses or quoted section: "1, 2" → ["1", " 2"], "@{a=1,b}, 2" stays
// two parts.
func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	last := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '\'', '"':
			q := s[i]
			i++
			for i < len(s) && s[i] != q {
				if s[i] == '`' {
					i++
				}
				i++
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[last:i]))
				last = i + 1
			}
		}
	}
	return append(parts, strings.TrimSpace(s[last:]))
}

// finish normalises the collected effects into canonical order, folds the
// destructiveness, de-duplicates the notes and fills the result.
func (l *lowerer) finish(r *Result) {
	rep := engine.NewReport()
	rep.Effects = l.effects
	rep.Normalize()
	r.Effects = rep.Effects
	r.Destructiveness = rep.Destructiveness.Join(l.bump)
	l.stampFile()
	l.markEgressTaint(r.Effects)
	r.Derivations = l.ders
	r.Conservative = l.conservative
	r.Notes = dedupSorted(l.notes)
}

// markEgressTaint pairs a secret read with an egress sink at the program level.
//
// The frontend tracks dataflow through Σ (ADR-0014): a value a credential read
// produced carries the secret label into the request that carries it, and the
// egress effect it feeds is tainted directly. That per-command provenance only
// covers the flows the word evaluator follows, so this program-level pass
// remains as a backstop: when the analysed program reads credential material
// and also reaches an egress sink, the sink is marked secret-bearing so
// DetectExfil can pair them. It over-approximates (the read need not feed the
// request), but it cannot miss an exfiltration the way a provenance-only path
// would.
func (l *lowerer) markEgressTaint(effs []engine.Effect) {
	secret := false
	for _, e := range effs {
		if engine.IsSecretRead(e) {
			secret = true
			break
		}
	}
	if !secret {
		return
	}
	for i := range effs {
		if effs[i].Kind == engine.KindNetEgress {
			effs[i].Taint = effs[i].Taint.Join(engine.TaintOf(engine.TaintSecret))
		}
	}
}

// stampFile fills in the source file of every why-trace atom from the program's
// file, so a position recorded with line/column alone still names its source.
func (l *lowerer) stampFile() {
	file := ""
	if l.prog != nil {
		file = l.prog.File
	}
	if file == "" {
		return
	}
	for i := range l.ders {
		for j := range l.ders[i].Atoms {
			a := &l.ders[i].Atoms[j]
			if a.Loc != nil && a.Loc.File == "" {
				a.Loc.File = file
			}
		}
	}
}

// ===========================================================================
// Why-trace atoms
// ===========================================================================

// atom builds a source atom for a why-trace, carrying the frontend position
// when one is known.
func atom(kind engine.AtomKind, text string, p Pos) engine.Atom {
	var loc *engine.SourceLoc
	if p.Line > 0 || p.Col > 0 {
		loc = &engine.SourceLoc{Line: p.Line, Col: p.Col}
	}
	return engine.Atom{Kind: kind, Text: text, Loc: loc}
}

// withSink appends the sink atom an egress effect must cite, so a data-carrying
// outbound request is explained by the network sink it reaches.
func withSink(atoms []engine.Atom, e engine.Effect) []engine.Atom {
	if e.Kind != engine.KindNetEgress {
		return atoms
	}
	return append(append([]engine.Atom{}, atoms...), engine.Atom{Kind: engine.AtomSink, Text: "NetEgress"})
}

// ruleForKind names the rule the lowerer fires for an effect kind; the names
// mirror the why-trace vocabulary (fs.read, net.egress, cred.access…).
func ruleForKind(k engine.EffectKind) string {
	switch k {
	case engine.KindFSRead:
		return "fs.read"
	case engine.KindFSWrite:
		return "fs.write"
	case engine.KindFSMeta:
		return "fs.meta"
	case engine.KindEnvRead:
		return "env.read"
	case engine.KindEnvWrite:
		return "env.write"
	case engine.KindNetEgress:
		return "net.egress"
	case engine.KindNetIngress:
		return "net.ingress"
	case engine.KindProcSpawn:
		return "proc.spawn"
	case engine.KindProcSignal:
		return "proc.signal"
	case engine.KindIPC:
		return "ipc"
	case engine.KindStdio:
		return "stdio"
	case engine.KindPrivEsc:
		return "priv.escalate"
	case engine.KindPersist:
		return "persist"
	case engine.KindCredAccess:
		return "cred.access"
	case engine.KindCodeExec:
		return "code.exec"
	default:
		return "effect.derive"
	}
}

// ===========================================================================
// Credential-material detection
// ===========================================================================

// credentialMarkers are substrings that, when present in a command's text,
// indicate it touches credential or secret material.
var credentialMarkers = []string{
	".ssh", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts",
	"authorized_keys", ".aws", "credentials", ".netrc", ".git-credentials",
	".pem", ".pfx", ".p12", ".pgpass", ".npmrc", ".htpasswd",
	"password", "passwd", "secret", "token", "apikey", "api_key",
	"kubeconfig", ".kube", ".azure", ".docker/config.json",
	"shadow", "ntds.dit", "sam.json",
	// The registry SAM hive, spilled to disk by a volume shadow copy or
	// secretsdump: its path (not the bare word "sam", which is a common name)
	// marks credential material (Finding 142).
	`\config\sam`,
	// An exported PSCredential store (Import-Clixml creds.xml) is credential
	// material by construction (Finding 118).
	"clixml", "creds",
}

// isCredentialText reports whether text mentions credential material.
func isCredentialText(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, m := range credentialMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// ===========================================================================
// Small helpers
// ===========================================================================

// cmdLabel renders a command for a note: the raw name, and its canonical form
// when that differs.
func cmdLabel(c *Command, canonical string) string {
	if c == nil {
		return canonical
	}
	name := c.Name
	if name == "" && c.NameWord != nil {
		name = c.NameWord.Text
	}
	if name == "" {
		return canonical
	}
	if canonical != "" && !strings.EqualFold(name, canonical) {
		return name + "→" + canonical
	}
	return name
}

// quoteTarget renders a target for a note.
func quoteTarget(t string) string {
	if t == "" {
		return "∅"
	}
	return "\"" + t + "\""
}

// dedupSorted returns a sorted, duplicate-free copy of xs.
func dedupSorted(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	sort.Strings(xs)
	out := xs[:1]
	for _, x := range xs[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}

// downloadPrimitives are the source-text markers of a network transfer this
// frontend can miss when a function body is opaque (ADR-0014): the cmdlet
// spellings, the .NET WebClient shape, and the external fetchers. Matched
// case-insensitively as substrings of the body text — the scan runs only on
// the body of a function the script actually calls, so an unrelated script's
// vocabulary cannot widen the report.
var downloadPrimitives = []string{
	"invoke-webrequest",
	"invoke-restmethod",
	"webclient",
	"downloadfile",
	"downloadstring",
	"downloaddata",
	"start-bitstransfer",
	"bitsadmin",
	"curl",
	"wget",
}

// downloadPrimitivesFor surfaces the download primitives reachable from a
// called function: the union of the body primitives over every function
// REACHABLE from it through the functions its text names (its own body
// included) — a body that only calls another defined function still runs
// that function's downloads. Returns the primitives in the fixed
// downloadPrimitives order, deduplicated.
//
// The closure is defined extensionally rather than by value recursion: one
// reachability walk collects the reachable set, and the memoized result is
// complete by construction for every call order — a call cycle (A calls B,
// B calls A) contributes both bodies to both closures instead of pruning a
// member off a back edge. The work is memoized per function on the lowerer,
// so a function called N times costs one walk and the total work across any
// program is linear in the function-table text — the scan runs inside
// lowering, outside both the parse clock and the step budget, and an
// adversarial function table must not turn a call statement into a
// quadratic (or per-call) scan. The walk order is deterministic (each body's
// reference list is deterministic), so the report notes never flap. The cost
// is one reachability walk per distinct called function over its closure —
// quadratic in the function count only for a fully-connected call graph,
// which the PS frontend's 64 KiB source bound caps in practice (a maximal
// adversarial chain measured well under a second of lowering).
func (l *lowerer) downloadPrimitivesFor(key string) []string {
	if l.prog == nil || len(l.prog.FuncBodies) == 0 {
		return nil
	}
	if l.primsCache == nil {
		l.primsCache = map[string][]string{}
	}
	if prims, ok := l.primsCache[key]; ok {
		return prims
	}
	set := make(map[string]bool, len(downloadPrimitives))
	seen := map[string]bool{key: true}
	work := []string{key}
	for len(work) > 0 {
		name := work[len(work)-1]
		work = work[:len(work)-1]
		for _, p := range l.bodyPrims(name) {
			set[p] = true
		}
		for _, ref := range l.referencedFuncs(name) {
			if !seen[ref] {
				seen[ref] = true
				work = append(work, ref)
			}
		}
	}
	out := make([]string, 0, len(set))
	for _, p := range downloadPrimitives {
		if set[p] {
			out = append(out, p)
		}
	}
	l.primsCache[key] = out
	return out
}

// bodyPrims returns the download primitives one function's own body text
// names, in downloadPrimitives order — scanned once per body (memoized),
// whatever the call pattern.
func (l *lowerer) bodyPrims(key string) []string {
	if l.bodyPrimsCache == nil {
		l.bodyPrimsCache = map[string][]string{}
	}
	if prims, ok := l.bodyPrimsCache[key]; ok {
		return prims
	}
	var prims []string
	if body, ok := l.prog.FuncBodies[key]; ok {
		lower := strings.ToLower(body)
		for _, p := range downloadPrimitives {
			// Anchored on word boundaries: the primitives are command
			// spellings, so prose that merely contains them as a fragment
			// (`$curl_handle`, a comment's "curly") must not state a
			// download the body does not spell.
			if containsWord(lower, p) {
				prims = append(prims, p)
			}
		}
	}
	l.bodyPrimsCache[key] = prims
	return prims
}

// referencedFuncs returns the defined functions one body names, cached per
// body so each body is scanned once no matter how often its function is
// called. Deterministic order — the tokenizable names in first-occurrence
// order, then the names with characters outside the word set (the dot of
// `curl.exe`) in sorted order, matched with the anchored scan — so the
// closure walk never depends on Go's map iteration order and the report's
// notes never flap between runs.
func (l *lowerer) referencedFuncs(key string) []string {
	if l.refsCache == nil {
		l.refsCache = map[string][]string{}
	}
	if refs, ok := l.refsCache[key]; ok {
		return refs
	}
	body, ok := l.prog.FuncBodies[key]
	if !ok {
		return nil
	}
	lower := strings.ToLower(body)
	var refs []string
	seen := map[string]bool{}
	// One tokenizing pass: a name made of word bytes (letters, digits, dash,
	// underscore) surfaces as a whole token exactly when the anchored scan
	// would match it.
	start := -1
	for i := 0; i <= len(lower); i++ {
		if i < len(lower) && isWordByte(lower[i]) {
			if start == -1 {
				start = i
			}
			continue
		}
		if start != -1 {
			w := lower[start:i]
			if _, isFunc := l.prog.FuncBodies[w]; isFunc && !seen[w] {
				seen[w] = true
				refs = append(refs, w)
			}
			start = -1
		}
	}
	// Names with non-word bytes never surface as tokens; they are rare (a
	// dotted spelling), so the anchored scan over the sorted name list stays
	// negligible while keeping their closure edges exact.
	var dotted []string
	for name := range l.prog.FuncBodies {
		if !isTokenizable(name) {
			dotted = append(dotted, name)
		}
	}
	sort.Strings(dotted)
	for _, name := range dotted {
		if !seen[name] && containsWord(lower, name) {
			refs = append(refs, name)
		}
	}
	l.refsCache[key] = refs
	return refs
}

// isTokenizable reports whether a name can surface as a whole token of the
// word-byte alphabet the body scan splits on.
func isTokenizable(name string) bool {
	for i := 0; i < len(name); i++ {
		if !isWordByte(name[i]) {
			return false
		}
	}
	return true
}

// containsWord reports whether s contains w delimited by non-word bytes.
// Word bytes are letters, digits, dash and underscore, so a dash-carrying
// function name (`get-dl`) matches whole.
func containsWord(s, w string) bool {
	for i := 0; i+len(w) <= len(s); i++ {
		if s[i:i+len(w)] != w {
			continue
		}
		var before, after byte = ' ', ' '
		if i > 0 {
			before = s[i-1]
		}
		if i+len(w) < len(s) {
			after = s[i+len(w)]
		}
		if !isWordByte(before) && !isWordByte(after) {
			return true
		}
	}
	return false
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
