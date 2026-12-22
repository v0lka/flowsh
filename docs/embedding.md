# Embedding the analyser (Go library)

Besides the CLI, `flowsh` can be embedded as a **Go library**: an external Go
program imports one package and gets the same analyse → report operation the
binary performs. The supported import path is:

```go
import "github.com/v0lka/flowsh/api"
```

`api` is the public analysis and parse surface; the optional `policy` package evaluates its reports. Everything under `internal/`, including the composition facade `internal/analysis/` and the test-only corpus harness `internal/corpus/`, cannot be imported by a module outside `github.com/v0lka/flowsh` (Go's `internal/` rule) and is **not** a supported API. The CLI and the API are equal entry points over the same facade; the CLI is the first consumer of it (see [ADR-0010](../specs/decisions/0010-public-embedding-api.md)).

This guide shows the embedding workflow. For the report *document* a consumer
parses, see the [JSON report reference](report-json.md); for the command line,
the [CLI user-guide](cli.md).

## Quick start

Analyse one command and emit the canonical JSON report:

```go
package main

import (
	"fmt"
	"os"

	"github.com/v0lka/flowsh/api"
)

func main() {
	// Analyze runs the full pipeline: parse → bind → abstract-execute → score.
	rep, err := api.Analyze(api.LangBash, `rm -rf $HOME`)
	if err != nil {
		fmt.Fprintln(os.Stderr, "flowsh:", err)
		os.Exit(1)
	}

	// Encode validates the report and returns its canonical indented JSON.
	data, err := rep.Encode()
	if err != nil {
		fmt.Fprintln(os.Stderr, "flowsh:", err)
		os.Exit(1)
	}
	os.Stdout.Write(data)

	// A guardrail consumer must treat ⊤ / conservative as deny-or-inspect:
	// the analysis could not bound the input. Covered() is the "no silent
	// miss" invariant — always true here, but a good place to branch.
	if rep.Top || rep.Conservative {
		os.Exit(3)
	}
}
```

`api.Analyze(lang, src)` returns a `*api.Report` (the frozen effect IR plus the
score and the conservative/⊤ flags) or an error. `(*api.Report).Encode()`
validates the report and returns its two-space-indented JSON: the document the
CLI writes and the [JSON report reference](report-json.md) describes, byte for
byte apart from the source name and the CLI's trailing newline. `Analyze` leaves
`Options.Root` empty, so the report omits `root` and the why-trace positions name
the dialect's default source (`script` for bash/POSIX and JavaScript, `flowsh`
for PowerShell) rather than the `<argument>` marker the CLI stamps. Passing
`api.RootArgument` through `AnalyzeWith` (see
[below](#options-source-marker-providers-and-javascript-context)) reproduces the
CLI's document exactly.

## Reusing the analyser

`api.Analyze` uses a process-wide analyser, so repeated calls reuse one loaded
knowledge base. To make that explicit (and to hold a handle you can share), use
`api.NewAnalyzer`:

```go
func analyseMany() error {
	a, err := api.NewAnalyzer()
	if err != nil {
		return err
	}

	// Reuse `a` across many commands; it is safe for concurrent use.
	rep := a.Analyze(api.LangPowerShell, `Get-Content ~/.aws/credentials`)
	data, err := rep.Encode()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}
```

The `*api.Analyzer` methods return a `*Report` **without an error**: a fully
unanalysable input does not fail, it degrades to ⊤ and sets `Report.Top`. Only
`NewAnalyzer` (the one-time knowledge-base load) and `Encode` (report
validation) return errors. The snippet above also imports `os`.

### Concurrent analyses and the PowerShell parse budget

`Analyze` is safe to call from many goroutines, and on an unloaded host
concurrent analyses do not change one another's results. A PowerShell parse
runs under a wall-clock budget, and a parse that trips it is abandoned rather
than stopped: its goroutine runs until its next cancellation poll. `front/ps`
therefore keeps a process-wide ledger of abandoned parses still outstanding
and, while three of them (`maxAbandonedParses = 3`) are outstanding, answers
the next PowerShell analysis with ⊤ — without starting another parse — and the
reason

```
parse refused: 3 parses abandoned after exceeding their µs budget are still running (limit 3): treating source as ⊤
```

The refusal is a host-load artifact exactly like a budget timeout: retry the
analysis, and it clears as the abandoned goroutines exit (typically
milliseconds). On an unloaded host it does not happen — a parse that finishes
inside its budget never takes a ledger slot — and the bound is at most three
abandoned parses plus the parses that were already in flight when the third
slot was taken. The ledger itself is silent; the report's `reason` is its only
observable output. See
[ADR-0024](../specs/decisions/0024-abandoned-parse-ledger.md).

## Choosing the dialect

The dialect is an `api.Lang`. Use the constants, or map a user-supplied name
through `api.ParseLang` (which accepts the canonical spellings and their aliases
(`sh`/`shell`, `ps`/`pwsh`/`powershell`, `javascript`/`node`/`nodejs`), trimmed and case-insensitive):

```go
func analyse(src string) error {
	lang, err := api.ParseLang("ps") // → api.LangPowerShell
	if err != nil {
		return err
	}

	rep, err := api.Analyze(lang, src)
	if err != nil {
		return err
	}
	return rep.Validate()
}
```

`api.Langs` lists every supported dialect in canonical order; the constants are
`api.LangBash`, `api.LangPOSIX`, `api.LangPowerShell`, and `api.LangJavaScript`.

`api.LangJavaScript` (`"js"`) evaluates a bounded statement/expression subset. Modeled Node filesystem/path calls produce precise effects and populate `commandCalls` and `resolution` with the canonical builtin identity (`kind: "builtin"`). Callback execution and general function invocation remain conservative: unmodelled calls and execution return `CodeExec(⊤)` with `Conservative` true; parse/budget failures also set `Top`. Pure understood source (including empty library source) returns `effects: []` without uncertainty flags: it validates, but `Covered()` is false and policy denies it with `uncovered_report`. The report uses shared scoring and source-located explanations. Uncertainty still denies by default and can require Review, never Allow.

## Options: source marker, providers, and JavaScript context

`api.AnalyzeWith(lang, src, opts)` is `Analyze` with explicit
`api.Options`. The zero `Options` is identical to `Analyze`:

```go
func analyseWith(src string) error {
	rep, err := api.AnalyzeWith(api.LangPowerShell, src, api.Options{
		Root:    api.RootArgument, // stamps Report.Root ("<argument>"/"<stdin>")
		Windows: api.Bool(true),   // force PowerShell Registry semantics on any host
	})
	if err != nil {
		return err
	}
	return rep.Validate()
}
```

- `Options.Root` records where the command came from; it is stamped into
  `Report.Root` and used as the source name the why-trace positions are reported
  against. Under `Analyze` it is empty, so the report omits `root` and positions
  name the dialect default instead. Pass `api.RootArgument` or `api.RootStdin`
  when you feed a command from memory, or a path when you read one from a file.
- `Options.Windows` is tri-state: `nil` (default) lets the host OS decide,
  `api.Bool(true)`/`api.Bool(false)` forces the Registry provider on/off
  regardless of the host.
- `Options.Vars` seeds the shell's abstract state with variable bindings the host
  knows from its own context — a session temp directory, a workspace path, a run
  identifier — that the script text alone does not determine. Each binding
  behaves as though the script had assigned it a literal value before its first
  statement, so a later `$name` read resolves to that value instead of degrading
  its word (and every path derived from it) to ⊤. The zero value (`nil`) seeds
  nothing.
- `Options.JavaScript` accepts `*api.JavaScriptContext` with explicit offline POSIX `Home` and `Cwd` paths. A nil context uses symbolic home `/root` (it names path targets but never decides a branch) and unknown cwd; empty fields in a supplied context are unknown. JavaScript analysis reads no host home directory, cwd, environment, or module contents.

`Options.Root` is honored for every dialect. `Options.Windows` remains PowerShell-only and `Options.Vars` remains bash/POSIX-only; JS ignores both. `Options.JavaScript` is JavaScript-only and is ignored by bash/POSIX and PowerShell.

## Parsing shell source

`api.Parse(lang, src)` is the parse counterpart of `api.Analyze`: it returns a
quote-provenanced **syntax** view of a shell command line instead of its
effects. It is the stable surface for a consumer that must inspect the command
line itself — which words a segment received, whether a word was quoted, which
redirect operator carried a here-document and what its body was, which wrapper
prefixes were peeled and what arguments/environment the effective command
received, which subshell or command substitution a segment sits in, and whether
a shell invocation hides a `-c`/`env -S`/`watch` payload — without writing its
own shell splitter.

```go
func inspect(src string) error {
	s, err := api.Parse(api.LangBash, src)
	if err != nil {
		return err // only for a non-shell dialect: ErrParseUnsupportedLang
	}
	if s.Top {
		return fmt.Errorf("cannot parse: %s", s.Reason) // degrade to ⊤
	}
	for _, seg := range s.Segments {
		fmt.Printf("%s (invoked %s) scope=%v\n", seg.Binary, seg.Invoked, seg.Scope)
		for _, f := range seg.Fields {
			fmt.Printf("  field %q quote=%s literalDollar=%v\n", f.Text, f.Quote, f.LiteralDollar)
		}
		for _, f := range seg.Args {
			fmt.Printf("  arg %q quote=%s\n", f.Text, f.Quote)
		}
		for _, f := range seg.Env {
			fmt.Printf("  env %q literalDollar=%v\n", f.Text, f.LiteralDollar)
		}
		for _, w := range seg.Wrappers {
			fmt.Printf("  wrapper %s options=%v\n", w.Name, w.Options)
		}
		for _, r := range seg.Redirects {
			fmt.Printf("  redirect %s%s -> %q body=%q\n", r.Fd, r.Op, r.Target, r.Body)
		}
		for _, i := range seg.Payloads {
			fmt.Printf("  payload[%d] kind=%s\n", i, s.Payloads[i].Kind)
		}
	}
	for _, p := range s.Payloads {
		fmt.Printf("payload kind=%s depth=%d via=%s segment=%d parent=%d: %s\n",
			p.Kind, p.Depth, p.Via, p.SegmentIndex, p.ParentIndex, p.Text)
	}
	return nil
}
```

- **Segments** are one per simple command in source order, including commands
  nested in pipelines, control structures, function bodies and command/process
  substitutions — also inside `[[ … ]]`, `(( … ))`, `let`, case subjects and
  patterns, `for`/`select` in-lists and C-style headers, parameter-expansion
  values, assignment subscripts and array literals, and redirection targets.
  `Text` is the raw source slice; `Name` is the command after the frontend's
  wrapper peel (`sudo rm …` → `rm`), `Binary` its basename.
- **Peeled command view** gives the effective command after the same frontend
  wrapper peel the analysis uses: `Args` is the post-peel argument list (words
  after the effective command word; wrapper options, fixed wrapper operands and
  assignments removed, the command's own flags and operands kept), `Env` is the
  bound environment (leading assignments plus wrapper-supplied assignments in
  peel order), and `Wrappers` summarises the peeled wrapper chain (outermost
  first: name, recorded options, fixed positional operands). `Args`/`Env` are
  `Field`s with the same quote provenance as `Fields`; `LiteralDollar` on an
  `Env` word marks a `$` the shell will not expand.
- **Scope path** — `seg.Scope` is an AST-derived `[]int` (`scope[0] == 0`, a
  fresh group number per depth) identifying the subshell / command-substitution
  / process-substitution grouping the segment lives in; sibling groupings have
  distinct paths, so assignments inside one do not leak to another.
- **Fields** carry quote provenance: `Quote` is `none`, `single`, `double`,
  `ansi` or `mixed`, `Quoted` also covers a word quoted only by backslash
  escapes, and `LiteralDollar` marks a `$` the shell does not expand (a
  `'…'` span, `$'…'` part or escape pair). Text has quoting removed and escapes
  applied, but expansions stay in their written form (`$v`, `$(cmd)`).
- **Redirects** report the operator (`>`, `>>`, `>|`, `&>`, `<<`, `<<<`, …), the
  fd prefix, the quote-removed target, and — for `<<`/`<<-` — the here-document
  body (terminator excluded). A redirection on a compound statement (`{ …; } >
  file`, a subshell, a loop) is reported as its own redirect-only segment after
  the commands inside it.
- **Payloads** are the statically known nested-shell strings: a shell's `-c`
  operand (the first operand after its option words; `sh`, `bash`, `dash`,
  `ash`, `zsh`, `ksh`, `ksh93`), a command-string wrapper's
  `-c`/`--command`/`--session-command` value scanned only in the wrapper's own
  option prefix (`su`, `runuser`, `script`, `flock` — `su postgres psql -c …`
  is not a payload), `eval`'s joined arguments, an `env -S`/`--split-string`
  split string (with trailing operands re-quoted so re-parsing reproduces env's
  argv), and a `watch` operand (handed to `sh -c`), nested to eight levels.
  Each payload has a `Kind` (`shell-c`, `command-string`, `eval`, `env-s`,
  `watch`), a `Via` runner binary, a `Depth`, and association indices
  (`SegmentIndex`/`ParentIndex`); `seg.Payloads` lists the indices of the
  direct payloads the segment hands to a nested shell. A consumer derives
  child-shell vs same-shell from `Kind`: only `eval` runs in the current shell;
  every other kind runs in a child shell.
- **`api.QuoteStepper`** is the byte-level quote state machine for text the AST
  does not retain verbatim (comments, heredoc bodies, unparsed fragments).

`Parse` is shell-only: it accepts `LangBash` and `LangPOSIX` and returns an
error wrapping `api.ErrParseUnsupportedLang` for PowerShell or JavaScript. A
parse failure is not an error: like every frontend it degrades to the top
element ⊤ (`Surface.Top`, `Surface.Reason`, `Surface.ErrPos`). The surface is
tagged by `api.SurfaceVersion` (`parse-surface/v2`), independently of the
report tags. See the [parse surface contract](../specs/contracts/parse.md).

## Exported surface

Every `api` symbol below is a **type alias**, a **copied constant**, or a
**one-line forwarder** over `internal/analysis`/`front/bash`. `api` adds no
behaviour of its own, so an embedding caller sees exactly the CLI's report
contract and the bash frontend's parse surface.

| Kind | Symbols |
| ---- | ------- |
| Types (aliases) | `Analyzer`, `CallRedirect`, `Canonical`, `CommandCall`, `DestructiveFinding`, `Field`, `JavaScriptContext`, `Lang`, `Options`, `PayloadKind`, `QuoteKind`, `QuoteState`, `QuoteStepper`, `RedirectOp`, `Report`, `Segment`, `ShellPayload`, `Surface`, `Variant`, `WrapperSummary` |
| Constants | `ToolName`, `SchemaVersion`, `ToolVersion`, `SurfaceVersion`, `RootArgument`, `RootStdin`, `LangBash`, `LangPOSIX`, `LangPowerShell`, `LangJavaScript`, `QuoteNone`, `QuoteSingle`, `QuoteDouble`, `QuoteANSIC`, `QuoteKindNone`, `QuoteKindSingle`, `QuoteKindDouble`, `QuoteKindANSI`, `QuoteKindMixed`, `PayloadKindShellC`, `PayloadKindCommandString`, `PayloadKindEval`, `PayloadKindEnvS`, `PayloadKindWatch`, `VariantBash`, `VariantPOSIX` |
| Variables | `Langs`, `ErrParseUnsupportedLang` |
| Functions | `ParseLang`, `Analyze`, `AnalyzeWith`, `Parse`, `NewAnalyzer`, `Bool` |
| Methods | `(*Report).Encode`, `(*Report).Validate`, `(*Report).Covered`, `(*Report).HasTop`, `(*Analyzer).Analyze`, `(*Analyzer).AnalyzeWith`, `(*Surface).Encode` |

The methods are reached through the aliases: `go doc` lists them on the facade
types they belong to (`internal/analysis.Report` and `internal/analysis.Analyzer`)
rather than on `api` itself. `CallRedirect`, `Canonical` and `CommandCall` are the
report sub-objects the [JSON report reference](report-json.md) documents as
`commandCalls[]` and `canonical`, aliased so a caller can decode those fields into
named types.

`policy` is not a re-export: it is a real package with its own behaviour, and it
exports the decision layer and nothing else:

| Kind | Symbols |
| ---- | ------- |
| Types | `Action` (a `string`), `Config`, `Decision`, `Match`, `Policy` |
| Constants | `Allow` (`"allow"`), `Review` (`"review"`), `Deny` (`"deny"`) |
| Functions | `New` |
| Methods | `(Decision).Allowed`, `(*Policy).Evaluate` |

`Decision` (`action`, `matches`) and `Match` (`code`, `action`) carry JSON tags, so
a decision is itself serialisable; `Config` and `Policy` do not.

## Stability and versioning

The embedding surface is versioned by **contract constants** rather than by the
module version or the package's shape. They are re-exported and stamped into
the document they tag:

| Constant | Value | Tags |
| -------- | ----- | ---- |
| `api.SchemaVersion` | `effect-ir/v2` | The shape of the effect IR and the report's effect payload. |
| `api.ToolVersion` | `flowsh/v3` | The report document as a whole (envelope + CLI fields). |
| `api.SurfaceVersion` | `parse-surface/v2` | The shell parse-surface document (`Surface`), independently of the report tags. |

**Pin to a contract revision by checking the document's tag —
`Report.SchemaVersion`/`Report.ToolVersion` for a report, `Surface.Version`
for a parse surface — rather than by relying on a module version.** A change to
the shape of an emitted field bumps the corresponding tag; the analyser never
renames or removes a field silently.

Because every exported type is an **alias**, an internal change in
`internal/analysis` is *itself* a change to the public API: the alias gives no
encapsulation barrier. The contract is held by these contract constants and
by review rather than by the type system; treat a bump of any tag as the
signal that your integration must be re-checked.

## Applying a policy

Import `github.com/v0lka/flowsh/policy` to turn a report into an `allow`, `review`, or `deny` decision. Analysis and policy are separate calls: the policy does not change effects, scoring, or the CLI's JSON report.

```go
func guard(source string) error {
	p, err := policy.New(policy.Config{
		Unknown:      policy.Deny,
		Conservative: policy.Review,
		Exfiltration: policy.Deny,
		Cradle:       policy.Deny,
		Effects: map[engine.EffectKind]policy.Action{
			// Unlisted kinds are denied by the fail-closed Default.
			engine.KindFSRead:     policy.Allow,
			engine.KindFSWrite:    policy.Allow,
			engine.KindCredAccess: policy.Deny,
			engine.KindPrivEsc:    policy.Deny,
			engine.KindNetEgress:  policy.Review,
		},
	})
	if err != nil {
		return err
	}
	rep, err := api.Analyze(api.LangBash, source)
	if err != nil {
		return err // Do not execute when analysis fails.
	}
	decision := p.Evaluate(rep)
	if !decision.Allowed() {
		return fmt.Errorf("script requires %s", decision.Action)
	}
	return nil
}
```

The example also imports `fmt` and `github.com/v0lka/flowsh/engine` for effect-kind constants. Reuse the constructed policy across calls; it copies its maps and is safe for concurrent evaluation of reports that callers leave unchanged.

Configuration defaults are `Unknown: Deny`, `Conservative: Review`, `Exfiltration: Deny`, `Cradle: Review`, `Ingest: Allow`, and `Default: Deny`. `Effects` and `Grades` are copied as supplied and default to nil. `Default` applies to every reported effect kind without an `Effects` entry, and its zero value is Deny, so `Config{}` never allows a covered report: an effect kind is permitted only by an explicit `Effects` Allow (or an explicitly configured `Default`). Grade entries match exact grades; to restrict High and Critical, list both. These defaults are a starting point, **not a complete security policy**. Choose rules for the caller's environment and threat model: list the effect kinds the application expects as `Allow`, or set `Default: Review`/`Allow` to opt explicitly into a less restrictive baseline. An explicit `Default: Allow` still leaves unknown and conservative analysis at Review or Deny.

All matching restrictions apply, with `deny > review > allow`. An Allow entry disables only that rule and permits only the kind it names; it cannot override another restriction. Unknown and conservative analysis cannot be configured to Allow. Unknown includes both `Report.Top` and `Report.HasTop()`. Missing, incompatible, invalid, or uncovered reports always deny. A nil or zero policy also denies; a zero decision is never allowed. Flow rules use the report's `exfilPairs`, `cradleFlows`, and `ingestFlows`, not just co-occurring effect kinds. Each `Match.Code` names the rule that fired: `unknown`, `conservative`, `exfiltration`, `cradle` and `ingest` for the five signals, `grade:<Grade>` (say `grade:Critical`) and `effect:<Kind>` (say `effect:CredAccess`) for the two rule maps — with `effect:<Kind>` also naming a `Default` denial for a kind without an entry — and, for a policy or report rejected before any rule runs, the single denial code `invalid_policy`, `invalid_report` or `uncovered_report`.

Valid no-effect reports can be uncovered: `api.Analyze(api.LangBash, "true")` and `api.Analyze(api.LangBash, ":")` return zero effects with `Top == false` and `Conservative == false`, so `Covered()` is false. Policy denies these benign no-op commands with `uncovered_report`. This coverage requirement applies even when analysis reports no uncertainty. Missing, incompatible, or invalid reports use `invalid_report`; nil or zero policies use `invalid_policy`. Report validity is checked before coverage, so an invalid report with no effects still uses `invalid_report`.

Decisions contain sorted reason codes and actions without copying script text, targets, or report reasons. Inspect the original report for evidence and treat it as sensitive. A report received from an untrusted party is not authenticated by validation; use the report from your own analysis call.

Policy cannot recover behaviour absent from analysis, inspect referenced files, or establish runtime confinement. For example, a container command with an unbounded CodeExec effect still requires review or denial. Command semantics belong in the analyser; tenant permissions, approval, runtime isolation, and enforcement remain the embedding application's responsibilities. Keep policy configuration outside the analysed source and the agent being guarded.

See the [policy specification](../specs/domains/policy.md) for the full contract and [ADR-0017](../specs/decisions/0017-report-policy-package.md) for the decision to add a public policy layer alongside `api`.

## Limits

- **Use `api` for analysis and `policy` for decisions.** Do not import `internal/analysis` (or any other `internal/...` path) from another module; the compiler will reject it, and it is not a stable contract.
- **The corpus harness is not part of the embedding surface.** `Case` (and its
  `RequiresCoverage` method), `LoadCorpus`, `CorpusDir`, `CorpusDirFrom`,
  `Filter`, the `Group*` constants and `GuardFallClasses` live in the test-only
  `internal/corpus` package: they are a testing aid rather than a public API.
- **`engine` is the one non-`api` package a policy caller needs.**
  `policy.Config`'s rule maps are keyed by `engine.EffectKind` and
  `engine.Destructiveness`, so configuring an effect or grade rule means also
  importing `github.com/v0lka/flowsh/engine` for constants such as
  `engine.KindCredAccess`. It sits outside `internal/`, and the shape it freezes
  is the effect payload the
  [report contract](../specs/contracts/report-json.md) pins.
- **`Parse` is a syntax view, not an analysis.** It never expands variables,
  resolves aliases or functions, reads the environment or produces effects; it
  is shell-only (`LangBash`/`LangPOSIX`) and degrades to ⊤ rather than erroring
  on unparseable shell text. Use `Analyze` when you need effects.
- **No runtime dependencies.** The knowledge base is compiled into the binary,
  so an embedding program needs nothing at run time, and the analyser is a pure
  function from command text to report: it never executes, fetches, or writes
  anything it analyses.

## Related

- [JSON report reference](report-json.md) — the document `Report.Encode` emits.
- [CLI user-guide](cli.md) — the other supported consumer of the facade.
- [ADR-0010: Public embedding API](../specs/decisions/0010-public-embedding-api.md) — why `api/` is a type-alias re-export and how it is versioned.
- [ADR-0017: Report policy package](../specs/decisions/0017-report-policy-package.md) — the optional public decision layer and its amendment to ADR-0010's sole-public-surface framing.
- [ADR-0021: Public parse surface](../specs/decisions/0021-public-parse-surface.md) — why `api.Parse` and the surface types exist.
- [ADR-0023: Parse surface v2](../specs/decisions/0023-parse-surface-v2-peeled-scope-payloads.md) — why v2 adds the peeled command view, scope path, payload kinds/association and `env -S`/`watch` extraction.
- [Parse surface contract](../specs/contracts/parse.md) — the full parse-surface semantics and breaking-change rules.
- [Layer Architecture](../specs/architecture/layers.md) — where `api/` sits relative to the facade and the CLI.
- [Analysis Report](../specs/domains/analysis-report.md) — the facade `api` re-exports.
- [Report Contract](../specs/contracts/report-json.md) — the `flowsh/v3` envelope pinned across the boundary.
