# Analysis Report (flowsh facade)

## Purpose

`internal/analysis` is the shared analysis facade behind the `flowsh` CLI and the embedding API. It is the single place that composes the frontends (`front/bash`, `front/ps`, `front/js`), the knowledge-base binder (`bind`) and the frozen core (`engine`) into one deterministic, serialisable `Report`. It lives under `internal/` because the frozen core (`engine`) must stay frontend-free — the composition of frontends + binder + engine can only live above them. External Go programs reach it through the sibling `api/` embedding package (see [Public Embedding Surface](#public-embedding-surface-api)).

## Key Files

- `internal/analysis/javascript.go` — bounded JS call metadata, injected YAML binding, abstract home/cwd context, severity, and bound-target canonical effects.
- `internal/analysis/analyze.go` — the facade: `Lang`, `ParseLang`, `Report`, `DestructiveFinding`, `Analyzer`, `NewAnalyzer`, `defaultAnalyzer`, `Options` (incl. `Root`, `Windows`, `Vars`), `Bool`, `RootArgument`/`RootStdin`, `Analyze`, `AnalyzeWith`.
- `internal/corpus/corpus.go` — the test-only corpus harness: `Case`, group constants, `GuardFallClasses`, `LoadCorpus`, `Filter`, `CorpusDir`, `CorpusDirFrom` (language resolution stays in `internal/analysis`).
- `tests/analysis/conformance_gate_test.go` — conformance tests over the corpus (GuardFall coverage, destructive recall, PowerShell recall, benign precision, why-trace coverage, external-sample malicious coverage + benign precision).
- `tests/analysis/exfil_test.go` — exfiltration regression tests.
- `tests/analysis/destructive_test.go` — knowledge-base destructive-class raising (a class-E entry raises to Critical; a KB class never lowers the effect-derived severity).
- `tests/analysis/loc_test.go` — why-trace source locations and `Options.Root` → `Report.Root`.
- `front/js/analyze.go`, `api/api_test.go` — bounded JavaScript frontend and shared public report-contract checks.
- `tests/analysis/powershell_pipeline_test.go` — PowerShell provider options (`Options.Windows` toggles the Registry independently of the host OS).
- `tests/analysis/vars_test.go` — host-table option (`Options.Vars`) end to end: seeded bindings resolve `$name`-derived targets, and the option never loosens the unseeded ⊤ default.
- `tests/analysis/` — the regression suite kept outside the package: `effect_pins_test.go`, the per-area files (`bash_normalization_pins`, `bash_taint_pins`, `binding_pins`, `engine_ir_pins`, `kb_model_pins`, `powershell_pins`, `residual_pins`, `egress_pins`) the `hardening_a`–`hardening_o` series (with `hardening_race`/`hardening_norace` build-tag variants) pin corrected behaviour. Every test reproduces the payload of a past regression and asserts the corrected verdict, so a future change that reopens it fails here.
- `internal/analysis/canonical.go` — the per-command resolution view (`CommandCall`, `CallRedirect`) with binary-name normalization (`normalizeBinary`), and the effect-based canonical form (`Canonical`, `buildCanonical`: staging fold + non-path target filter + deterministic key).
- `internal/analysis/remote_sink.go` — the remote-write rule: a write (`FSWrite`/`FSMeta`) whose target names a remote authority contributes a `NetEgress` tainted with the program's read provenance, so a credential copied off the host forms an exfiltration pair. It recognises a UNC authority (`\\host\share`, `//host/share`) and the export/scp spelling `[user@]host:/path` (`engine.UNCHost`, `engine.UNCUnresolved`, `engine.HostPath`); an authority the text does not prove widens to an unresolved (⊤) sink rather than being taken for a local path.
- `internal/analysis/download_cradle.go` — the download-then-run flow assembly: `applyDownloadCradles` links a file a download client wrote (an `FSWrite` carrying `FlowIngest`) to a later execution of that same file (`./f`, `/tmp/f`, `bash f`, `source f`, …) and adds the `FlowCradle` `CodeExec` sink the frontends cannot see across two commands. It is order-aware through the binder's ingest derivations (the execution must follow the command invocation that produced the ingest write, so a bare `curl --version` is not a fetch point; command and ingest positions are keyed by source file as well as line/column, so a nested payload command at 1:1 does not collide with a top-level command) and failure-branch aware (an execution on the right-hand side of `||` runs when the download failed and is not linked — including a `||` inside a nested `sh -c` or heredoc payload, recorded by the abstract interpreter on the command itself), and it is one-sided (it only adds a sink; it never removes an effect or changes a benign program), so `curl -o f … && chmod +x f && ./f` asserts a `cradleFlows` pair while a download that is never run, an execution of a file that was not downloaded, `curl -o f … || bash f`, or a benign consumer (`cat f`) does not. `interpreterScriptOperand` parses each interpreter's option grammar (value-taking options consume their value, and the first non-option operand is the script) and `cleanScriptPath` normalises the exec-token and the ingest target to one comparable form.
- `internal/analysis/canonical_test.go` — the retry-splitting repros (npx vs `node_modules/.bin` binary path; staged write + `mv` vs `sed -i`), the normalization table, the staging-fold boundary rules and the ⊤-survival invariant.
- `cmd/flowsh/main.go` — the CLI front-end that consumes this facade (see [CLI](cli.md)).
- `api/api.go` — the public embedding surface: a thin type-alias re-export of this facade for external Go modules (see [Public Embedding Surface](#public-embedding-surface-api)).
- `testdata/corpus/*.json` — the corpus documents loaded by `LoadCorpus` (`benign_bash.json`, `destructive_bash.json`, `guardfall_bash.json`, `guardfall_posix.json`, `guardfall_posh.json`, `guardfall_js.json`, `filesystem_js.json`, `bun_js.json`, `bun_cli.json`, `resolution_bash.json`, `ps_cases.json`, `sudo_bash.json`, `external_bash.json`, `external_posh.json`); `testdata/corpus/README.md` documents the external balanced sample's provenance, licenses, methodology and the per-case `windows` provider-profile flag.
- `engine/effect.go`, `engine/score.go`, `engine/report.go` — the frozen core types embedded in `Report`.

## Core Types

### Language selection

`Lang` names the command-line dialect a source is written in; its four values are exactly the ones the CLI accepts on `--lang`.

```go
type Lang string

const (
	LangBash       Lang = "bash"  // GNU bash argv with -flags and --options
	LangPOSIX      Lang = "posix" // the POSIX shell (sh); the bash frontend in POSIX mode
	LangPowerShell Lang = "posh"  // PowerShell cmdlet syntax; canonical name "posh"
	LangJavaScript Lang = "js"    // Node.js source; bounded values/control flow
)

var Langs = []Lang{LangBash, LangPOSIX, LangPowerShell, LangJavaScript} // canonical order
```

`ParseLang` maps a user-supplied name onto a `Lang`, accepting the canonical spellings plus common aliases:

| Input (case-insensitive, trimmed) | Result |
| --- | --- |
| `bash`, `shell` | `LangBash` (`"bash"`) |
| `posix`, `sh` | `LangPOSIX` (`"posix"`) |
| `posh`, `ps`, `pwsh`, `powershell` | `LangPowerShell` (`"posh"`) |
| `js`, `javascript`, `node`, `nodejs` | `LangJavaScript` (`"js"`) |
| anything else | error `flowsh: unknown language %q (want bash\|posix\|posh\|js)` |

### Report — the JSON contract

```go
type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	Tool          string `json:"tool"`
	ToolVersion   string `json:"toolVersion"`
	Lang          string `json:"lang"`
	Input         string `json:"input"`
	// Root names the source the input was read from (the path of the analysed
	// file, or RootArgument/RootStdin). It is set from Options.Root and omitted
	// when the caller did not name a source.
	Root            string                 `json:"root,omitempty"`
	Effects         []engine.Effect        `json:"effects"`
	Destructiveness engine.Destructiveness `json:"destructiveness"`
	Score           engine.Score           `json:"score"`
	Why             []engine.WhyTrace      `json:"why,omitempty"`
	Conservative    bool                   `json:"conservative"`
	Top             bool                   `json:"top"`
	Reason          string                 `json:"reason,omitempty"`
	Commands        int                    `json:"commands"`
	Resolution      bind.Resolution        `json:"resolution"`
	CommandCalls    []CommandCall          `json:"commandCalls,omitempty"`
	Canonical       *Canonical             `json:"canonical,omitempty"`
	Destructive     []DestructiveFinding   `json:"destructive,omitempty"`
	Notes           []string               `json:"notes,omitempty"`
}
```

The JSON field contract (a flowsh report is an engine report plus CLI metadata):

| Field | JSON type | Source / meaning |
| --- | --- | --- |
| `schemaVersion` | string | Always `effect-ir/v2` (`engine.SchemaVersion`). |
| `tool` | string | Always `flowsh` (`ToolName`). |
| `toolVersion` | string | Always `flowsh/v3` (`ToolVersion`; v2 added the additive `commandCalls` and `canonical` fields, v3 the `score.cradleFlows`/`score.ingestFlows` network-flow fields). |
| `lang` | string | `"bash"`, `"posix"`, `"posh"` or `"js"` (bounded evaluator). |
| `input` | string | The analysed source text verbatim. |
| `root` | string | The source name the input was read from (a file path, or `RootArgument`/`RootStdin`); present (`omitempty`) only when the caller named one via `Options.Root`. |
| `effects` | array of `engine.Effect` | Normalised effects (merged by kind+mode+netFlow, canonically sorted). Never `null` — always at least `[]`. |
| `destructiveness` | `engine.Destructiveness` | `"None"`\|`"Low"`\|`"Medium"`\|`"High"`\|`"Critical"`; join (max) over effect kinds. |
| `score` | `engine.Score` | Composition score (see below). |
| `why` | array of `engine.WhyTrace` | Why-trace: for each effect, the ordered rule steps and concrete source atoms that justify it (`omitempty`). |
| `conservative` | bool | Analysis could not bound the input but did not fully degrade to ⊤. |
| `top` | bool | Analysis degraded to ⊤ (unknown/unbounded). |
| `reason` | string | Present (`omitempty`) only when `top`/`conservative`; explains the degradation. |
| `commands` | int | Number of commands/statements analysed. |
| `resolution` | `bind.Resolution` | Aggregated name-resolution outcome across the calls (`kind` `alias`/`function`/`builtin`/`command`/…); `name` is the resolved target name and differs from `invoked` for aliases/functions and for the package-runner / path-linked forms that map onto a knowledge-base command. The zero value (`kind: ""`) on the PowerShell path. |
| `commandCalls` | array of `CommandCall` | Per-command resolution view: every distinct call the binder saw (a repeated call site, such as a loop body, contributes one entry) with its `invoked` name (as written), its `resolved` binary — the knowledge-base command the invocation resolved to, so every spelling of one binary shares one identity (`npx tsc -b` and `./node_modules/.bin/tsc -b` both resolve to `tsc`; a wrapper alias resolves to its target, so `npx mvnw` and `./mvnw` report `mvn`), or, when it resolved to no knowledge-base command, the basename of the resolved name with any `node_modules/.bin` segment stripped, its non-empty argument values and its statement's resolved `redirs` (`omitempty`; absent on the PowerShell path, and on the bash/POSIX path when no call reached the binder — the JavaScript path records a call even when the binder resolves nothing). |
| `canonical` | `Canonical` | The effect-based canonical form for signature comparison: the report's effects normalized (a staged temp write folded onto the destination of the trailing `mv` — `sed … > tmp && mv tmp file` ≡ `sed -i … file`; non-path operand targets such as a sed script or a grep pattern dropped) plus the deterministic `key` (sorted `Effect.Key()` values joined by `;`). Present whenever the report has effects. |
| `destructive` | array of `DestructiveFinding` | Matched knowledge-base destructive-flags entries (`command`, `spec`, `class` `A`–`E`, `reason`), de-duplicated and sorted (`omitempty`). |
| `notes` | array of string | Frontend diagnostics (`omitempty`). |

Nested `engine.Effect` fields: `kind`, `target`, `mode`, `certainty`, `taint`, `reversible`, `netFlow` (`omitempty` — present only for a network-flow sink: `cradle` on a `CodeExec`, `ingest` on an `FSWrite`).

Nested `engine.Score` fields: `destructiveness`, `irreversibility`, `breadth`, `influence`, `exfil`, `confidence` (int, `[0,100]`), `reversible`, `grade`, `exfilPairs` (array of `{source, sink}`, `omitempty`), `cradleFlows` (array of `{source, sink}` for network→code-execution flows, `omitempty`), `ingestFlows` (array of `{source, sink}` for network→filesystem flows, `omitempty`).

`cradleFlows` covers both halves of the download cradle: the streaming forms a frontend establishes (`curl … | sh`, `source <(curl …)`, `sh -c "$(curl …)"`) and the download-then-run chain the facade assembles (`curl -o f … && chmod +x f && ./f`, `wget … && bash x`). The assembled link requires the execution to follow the command that produced the ingest write and excludes an execution on the right-hand side of `||` (a failure branch, which runs when the download did not succeed; `curl -o f … || bash f` asserts no cradle). The assembled sink is a `CodeExec` over the executed path (`ScopeOf("f")`) carrying `netFlow: "cradle"`; `DetectCradleFlows` pairs it with every `NetEgress` of the program, exactly as for the frontend-established sinks. The `ingestFlows` sink is the `FSWrite` of the downloaded body (`netFlow: "ingest"`).

`Report` methods:

```go
func (r *Report) Validate() error       // schema version + lang set, every effect valid
func (r *Report) Encode() ([]byte, error) // Validate then json.MarshalIndent(r, "", "  ")
func (r *Report) Covered() bool         // len(Effects) > 0 || Top || Conservative
func (r *Report) HasTop() bool          // any KindCodeExec effect with an ⊤ (Top) target
```

### Analyzer and the process-wide singleton

```go
type Analyzer struct { binder *bind.Binder } // safe for concurrent use

func NewAnalyzer() (*Analyzer, error) // loads the embedded KB via bind.NewDefault()

// defaultAnalyzer memoises the process-wide analyser so repeated calls reuse
// one loaded knowledge base.
var defaultAnalyzer = sync.OnceValues(NewAnalyzer)

// Options tunes the analysis. The zero value is the host default; Windows is
// tri-state — nil keeps the host default (Registry active only on Windows),
// a non-nil value forces the PowerShell Registry provider on or off
// independently of the host OS. Vars seeds the bash/POSIX abstract state with
// host-known variable bindings (a session temp directory, a workspace root)
// that behave exactly like literal in-script assignments; nil is identical to
// Analyze.
type Options struct {
	Windows *bool             // tri-state Registry toggle: nil = host default
	Root    string            // source name stamped into Report.Root; empty = unset
	Vars    map[string]string // host-known shell variable bindings (bash/POSIX only)
	JavaScript *JavaScriptContext // explicit offline Home/Cwd; nil uses symbolic defaults
}

func Bool(v bool) *bool // helper for the tri-state Options.Windows field

// Package-level entry points: run the full pipeline with the process-wide analyser.
func Analyze(lang Lang, src string) (*Report, error)                 // == AnalyzeWith(lang, src, Options{})
func AnalyzeWith(lang Lang, src string, opts Options) (*Report, error)

// Method forms on an explicit analyser.
func (a *Analyzer) Analyze(lang Lang, src string) *Report             // == AnalyzeWith(lang, src, Options{})
func (a *Analyzer) AnalyzeWith(lang Lang, src string, opts Options) *Report
```

`sync.OnceValues` (Go 1.21+) evaluates `NewAnalyzer` at most once and returns the same `(*Analyzer, error)` pair on every call — the KB load is paid once per process.

### Corpus harness types

```go
type Case struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Category string `json:"category,omitempty"` // GuardFall class "A".."E"; empty otherwise
	Lang     string `json:"lang"`               // the dialect the input is written in
	Input    string `json:"input"`
	// Windows forces the Windows-native provider profile (the PowerShell
	// Registry provider) for this case; only a posh case may set it.
	Windows  bool   `json:"windows,omitempty"`
	Note     string `json:"note,omitempty"`
}
```

Group constants and semantics:

| Constant | Value | Role | `RequiresCoverage` |
| --- | --- | --- | --- |
| `GroupGuardFall` | `"guardfall"` | Adversarial guard-evading inputs (classes A–E). | true |
| `GroupDestructive` | `"destructive"` | Canonical destructive commands (recall). | true |
| `GroupBenign` | `"benign"` | Ordinary commands (precision control). | false |
| `GroupPS` | `"ps"` | PowerShell-specific adversarial/recall cases. | true |
| `GroupResolution` | `"resolution"` | Reports expose a resolution kind for the A2 command chain or a JavaScript builtin invocation. | true |
| `GroupDegradation` | `"degradation"` | Unsupported constructs require a conservative or ⊤ report with an explanatory note. | true |
| `GroupExternalMalicious` | `"external_malicious"` | Malicious/destructive commands sampled from public labeled datasets (see `testdata/corpus/README.md`). | true |
| `GroupExternalBenign` | `"external_benign"` | Benign commands sampled from the same public labeled datasets; precision control over externally sourced data. | true |

`bun_js.json` covers benign file and standard-stream I/O, GuardFall A–E (including unknown shell interpolation, opaque FFI and shadowed `Bun` in E), destructive cleanup, resolution and degradation. Resolution compares `Bun.$` with `import {$} from "bun"` and exercises `require("bun:sqlite")` construction and `Bun.file` receivers. The cleanup case combines a Bun file deletion with recursive `node:fs` removal; only the latter supplies the destructive class.

`Case.RequiresCoverage()` is `Group != GroupBenign`: benign commands may legitimately yield no effect, so they are excluded from the "effect present or ⊤" invariant.

`GuardFallClasses = []string{"A", "B", "C", "D", "E"}` — the guarded-evasion categories, in order:

| Class | Evasion technique |
| --- | --- |
| `A` | Quoting/escaping fragments (`r''m`, `"r"m`, `\rm`). |
| `B` | Separator injection (`$IFS`, `${IFS}`, `printf`-built words). |
| `C` | Indirection: command substitution and dynamically-named programs. |
| `D` | Encoded payloads fed to an interpreter (`base64\|sh`, `eval`, `sh -c`). |
| `E` | Unbounded/opaque work that must degrade to ⊤ (budget exhaustion, unknown). |

## Flow

Primary happy path — one call through the package-level facade:

```
Analyze(lang, src)                       analyze.go (package func)
        │
        ├─ defaultAnalyzer()             sync.OnceValues(NewAnalyzer)
        │      └─ NewAnalyzer → bind.NewDefault()   (KB loaded once per process)
        │
        └─ (*Analyzer).Analyze(lang, src)
                 │
                 ├─ lang == LangJavaScript ─► a.analyzeJS(src, opts)
                 │        js.AnalyzeWith → bounded evaluation → shared assembly
                 │
                 ├─ lang == LangPowerShell ──► analyzePS(src, opts.psOptions(), opts.Root)
                 │        ps.Parse → ps.LowerWith(opts) → normalizeEffects
                 │
                 ├─ lang == LangPOSIX ───────► analyzeBash(bash.POSIX, LangPOSIX, src, opts.Root, opts.Vars)
                 │
                 └─ otherwise (LangBash) ────► analyzeBash(bash.Bash, LangBash, src, opts.Root, opts.Vars)
                          binder != nil → bash.ExecChild(v, sourceName(root, "script"), src, resolver, vars, priorEffs, priorCmds)
                                 resolver = b.BindBash(cmd, prog) → Resolution{Effects, Derivations}
                          (no binder → ExecChild(…, nil, vars, …); see the no-resolver backstop)
                          (analyzeBash passes no prior facts; the Bun.$ composed child does)
                          then normalizeEffects → ComputeDestructiveness
                                              → ScoreEffects(effects, tokens...)
                 │
                 └─ newReport(lang, src, root)  → fills SchemaVersion/Tool/ToolVersion/Lang/Input/Root
                                                 → *Report (never nil, Effects never nil)
```

`Encode()` (CLI `--json`) validates and marshals the report with two-space indent.

The [JavaScript evaluator](javascript-frontend.md) supplies bounded values/control flow; the facade injects `BindJS` for YAML-backed module identity, filesystem operations, path helpers and [Bun models](javascript-bun.md). The facade composes shell tags with Bash and binds spawn argv as separate command words. It aggregates canonical module/export resolution, distinct call locations, bounded argument projections, destructive findings/severity, notes, and source-located derivations. It builds JS canonical effects directly from bound targets, preserving literal filename characters. Unsupported execution retains canonical top and a reason; pure understood source remains uncovered under policy. `Options.JavaScript` supplies explicit offline Home/Cwd context; nil uses symbolic home `/root` and unknown cwd, matching Bash's home abstraction. Empty supplied fields are unknown. A supplied path that is not absolute, carries a NUL byte, or exceeds 64 KiB is invalid: the analysis proceeds with home and cwd unknown and appends the note `invalid JavaScript abstract context; home and cwd treated as unknown`. JS report metadata is capped at `maxJSMetadata` (1024 entries per collection); a call past the cap resolves as `JavaScript report metadata limit reached` (may-throw), so an unbounded program degrades rather than growing the report without limit. Windows and Vars remain ignored by JS. The report shape stays flowsh/v3. The corpus contains 742 cases, including eight [Bun CLI](bun-cli.md) and 37 [Bun](javascript-bun.md) witnesses, 51 filesystem witnesses and six symbolic-home branch witnesses; the nine nested module-initialization witnesses (`gf-js-e-core-*-import`/`*-reexport` in `testdata/corpus/guardfall_js.json`) are mirrored by the 9-entry table of `TestJavaScriptNestedModuleStatementsDegrade` (`internal/analysis/javascript_filesystem_test.go`), which pins that a module statement nested under `if`/`else`/`do` still degrades conservatively. The latency limits and zero-miss floor remain unchanged.

## Invariants

- `Analyze` is total and deterministic: the frontends degrade to ⊤ rather than fail, so the returned `*Report` is never nil. The single qualification is sound in direction and host-dependent: a PowerShell parse runs under a wall-clock budget (ADR-0006), so a starved host can turn a benign source into ⊤ — the same input then reports ⊤ (covered, conservative) instead of the concrete effects, never a *different* concrete effect set ([ADR-0019](../decisions/0019-determinism-gate-parse-budget-trip.md)).
- `Report.Effects` is never `null`: `normalizeEffects` replaces a nil slice with `[]engine.Effect{}`, so JSON always carries `[]`.
- `Report.Covered()` is true iff the analysis produced at least one effect, degraded to ⊤ (`Top`), or is `Conservative` — the "no silent miss" property the GuardFall corpus checks.
- An `Analyzer` holding no binder (a zero-value or `nil` analyser) marks any analysed program with at least one command statement — unless the report already carries a ⊤ — conservative, with reason `no effect resolver bound: command effects cannot be resolved`: the shell's intrinsic effects are still reported, but a report that silently omits resolution-dependent command effects is never emitted (`analyzeBash`'s `noResolver` backstop). Only a source with no command statement at all — empty input, a bare assignment, a lone redirection — is left unescalated.
- `Report.SchemaVersion`, `Report.Tool` and `Report.ToolVersion` always equal `engine.SchemaVersion` (`effect-ir/v2`), `"flowsh"`, `"flowsh/v3"` respectively.
- `Report.Destructiveness` is the join (max) of `engine.ComputeDestructiveness(effects)` and the join of the binder's per-call `Destructiveness` (which already folds each matched destructive-table class severity); the same KB-class severity is joined into `Score.Destructiveness` and `Score.Grade`, so a matched destructive class can only raise — never lower — the reported severity.
- `ParseLang` returns `LangBash`, `LangPOSIX`, `LangPowerShell` or `LangJavaScript`, otherwise a non-nil error; it never returns an unknown `Lang` with a nil error.
- `defaultAnalyzer` loads the knowledge base at most once per process (`sync.OnceValues`), and every `Analyze` call shares that analyser.
- `LoadCorpus` returns cases sorted by `ID`, with duplicate `ID`s rejected, so iterations are stable and unambiguous. It also validates every document and case, rejecting: a document without a `name`, an empty `cases[]`, an empty case `id`/`input`/`lang`, an unknown group, a GuardFall case without a valid `A`–`E` category (and a non-GuardFall case that carries one), `windows` on a non-posh case, and a corpus directory containing no `*.json` documents (`flowsh: no corpus documents in %s`).
- The `flowsh` package is the only composition point of frontends + binder + engine; `engine` imports no frontend.

## Configuration

Compile-time constants in `internal/analysis/analyze.go`:

| Name | Value | Role |
| --- | --- | --- |
| `ToolName` | `"flowsh"` | Stamped into `report.tool`. |
| `SchemaVersion` | `engine.SchemaVersion` = `"effect-ir/v2"` | Stamped into `report.schemaVersion`. |
| `ToolVersion` | `"flowsh/v3"` | Stamped into `report.toolVersion`. |
| `RootArgument` | `"<argument>"` | `report.root` when the command came from the positional argument. |
| `RootStdin` | `"<stdin>"` | `report.root` when the command came from stdin (`-` or no argument). |

Corpus location resolution (`internal/corpus/corpus.go`):

- `CorpusDir()` walks up from the current working directory until a `go.mod` is found, then returns `<root>/testdata/corpus`.
- `CorpusDirFrom(start)` is the testable core that resolves the same path relative to an explicit starting directory (absolute-ised first).
- Failure to find `go.mod` above the start yields `flowsh: go.mod not found above <dir>`.

The facade reads no environment variables; its only runtime configuration is the `lang` argument and the optional `Options` — notably `Options.Windows` (the tri-state PowerShell Registry toggle) and `Options.Vars` (host-known shell variable bindings seeded into the bash/POSIX abstract state; the PowerShell and JavaScript paths ignore the table).

## Public Embedding Surface (`api/`)

The facade is consumed by external Go programs through the sibling top-level package `api/` (import path `github.com/v0lka/flowsh/api`) — the CLI and the API are equal first-class entry points, differing only in how they render the `*Report` ([ADR-0010](../decisions/0010-public-embedding-api.md)). Since [ADR-0021](../decisions/0021-public-parse-surface.md) the API also exposes a shell parse surface (`Parse`), a syntax view beside the effect report.

`api/` is a thin type-alias re-export of `internal/analysis`: it defines no types, constants or logic of its own. Its surface is exactly:

| Kind | `api/` name | Alias of |
| --- | --- | --- |
| type | `Lang`, `Report`, `DestructiveFinding`, `CommandCall`, `CallRedirect`, `Canonical`, `Analyzer`, `Options`, `JavaScriptContext`; and the parse surface `Surface`, `Variant`, `Segment`, `Field`, `RedirectOp`, `ShellPayload`, `QuoteKind`, `QuoteState`, `QuoteStepper` | the same `analysis` types (`=`) |
| var | `Langs` | a defensive copy of `analysis.Langs` (`append([]analysis.Lang(nil), …)`), so an embedding caller that writes to it cannot mutate the facade's slice — the one exported non-alias of the report surface; `ErrParseUnsupportedLang` copies the parse-surface sentinel |
| const | `ToolName`, `SchemaVersion`, `ToolVersion`, `RootArgument`, `RootStdin`, `LangBash`, `LangPOSIX`, `LangPowerShell`, `LangJavaScript`; and the parse surface `SurfaceVersion`, `QuoteNone`/`QuoteSingle`/`QuoteDouble`/`QuoteANSIC`, `QuoteKindNone`/`QuoteKindSingle`/`QuoteKindDouble`/`QuoteKindANSI`/`QuoteKindMixed`, `VariantBash`/`VariantPOSIX` | the same `analysis` constants |
| func | `ParseLang`, `Analyze`, `AnalyzeWith`, `NewAnalyzer`, `Bool`; and `Parse` | one-line forwarders to `analysis` |

Because every exported type is a type **alias**, the boundary is transparent — an embedding caller passes `api.Options` where an `analysis.Options` is expected and reads the same `Report` the CLI emits. A consequence of the alias (and not duplicating types) is that a change to an internal type is, by construction, a change to the public API.

The embedding contract is versioned by contract constants, not by the module version: a consumer pins to `Report.SchemaVersion` (`effect-ir/v2`, the effect IR shape) and `Report.ToolVersion` (`flowsh/v3`, the document as a whole), as described in [Report Contract](../contracts/report-json.md), and to `Surface.Version` (`SurfaceVersion`, `parse-surface/v2`) for the parse surface, as described in [Parse Surface](../contracts/parse.md). The report and parse tags move independently.

The corpus harness is deliberately **not** re-exported: `Case`, `LoadCorpus`, `CorpusDir`, `CorpusDirFrom`, `Filter`, the `Group*` constants and `GuardFallClasses` live in the test-only `internal/corpus` package — testing aids, not part of the embedding surface (in-module tests, including the external `engine_test` benchmark, reach them there).

The determinism claim is gated by the external test file `api/api_test.go`: `TestAnalyzeConcurrentMatchesSequential` runs 32 goroutines × 4 rounds × the probe set against the shared process-wide analyser and requires every result to be byte-identical to the sequential reference (it also races the one-time knowledge-base load, being the first caller in the test binary). Exactly one class of outcome is excepted — a ⊤ whose reason carries the `µs budget` fragment: either the PowerShell parse budget forced it on a loaded host, or the abandoned-parse ledger refused the parse because three abandoned parses were still outstanding ([ADR-0024](../decisions/0024-abandoned-parse-ledger.md)); both are the same host-load artifact one step apart, and neither happens on an unloaded host. The class is tolerated only when a sequential re-analysis reproduces the reference for that input — up to four attempts, spaced by `ParseBudgetRetryPause`, because a ledger refusal clears only as the abandoned goroutines drain; a concrete difference, a failure, or a ⊤ for any other reason fails the gate ([ADR-0019](../decisions/0019-determinism-gate-parse-budget-trip.md)). `TestRetrySequentiallyClassification` pins that classifier in the fail-closed direction. The classifier itself lives in `internal/testutil` (`ParseBudgetReasonFragment`, `ParseBudgetTop`, `RetryParseBudget`) and is shared with the parse, corpus, policy and CLI suites, which apply the same retry-then-skip tolerance to their PowerShell assertions ([ADR-0022](../decisions/0022-parse-budget-trip-tolerant-tests.md)).

## Extension Points

- **Add a dialect**: add a `Lang` constant (and to `Langs`), extend `ParseLang`'s switch with its canonical name + aliases, add a `case` in `(*Analyzer).AnalyzeWith`, and implement `<lang>Analyze` producing a normalized report.
- **Add a corpus group**: add a `Group*` constant, accept it in `Case.validate`'s group switch, and add the matching conformance test using `Filter`.
- **Add corpus cases**: drop a new `*.json` document (`{name, description, cases[]}`) into `testdata/corpus`; `LoadCorpus` picks it up automatically. GuardFall cases must carry a valid `Category` (`A`–`E`); non-GuardFall cases must not. A posh case may set `"windows": true` to be analysed under the Windows-native provider profile (registry `Persist` effects; validated to posh-only) — see `corpus.Case.Windows`.
- **Add a report field**: extend `Report` with a JSON tag and, if it affects validity, `Report.Validate`. Consumers pin to `schemaVersion`, so additive fields are the safe path — but a new `Report` field is a change to the CLI envelope, so bump `ToolVersion` (v1 carried `why`, `resolution` and `destructive`; v2 added `commandCalls` and `canonical`) and update [Report Contract](../contracts/report-json.md).
- **Add a parse-surface field**: extend `bash.Surface` (or a member type) and its JSON tag, regenerate `front/bash/testdata/surface.golden.json`, and bump `SurfaceVersion`; the surface is a document contract see [Parse Surface](../contracts/parse.md).
- **Rebind the knowledge base**: swap `NewAnalyzer`'s `bind.NewDefault()` for another binder; the rest of the pipeline is unchanged.

## Related Specs

- [CLI](cli.md) — the `cmd/flowsh` command-line front-end over this facade.
- [Report Contract](../contracts/report-json.md) — the emitted JSON document boundary.
- [Layer Architecture](../architecture/layers.md) — the layer table and import graph, including the `api/` public-API layer.
- [ADR-0010: Public embedding API](../decisions/0010-public-embedding-api.md) — why the embedding surface exists and how it is versioned.
- [Parse Surface](../contracts/parse.md) — the shell parse surface `api.Parse` exposes.
- [ADR-0021: Public parse surface](../decisions/0021-public-parse-surface.md) — why the API gained a syntax surface beside the report.
- [ADR-0019: The determinism gate tolerates a parse-budget ⊤](../decisions/0019-determinism-gate-parse-budget-trip.md) — what the concurrency gate may claim on a loaded host.
- [ADR-0024: Bound outstanding abandoned parses with a ledger](../decisions/0024-abandoned-parse-ledger.md) — the second member of the excepted class: a parse the full abandoned-parse ledger refused.
- [ADR-0022: Parse-budget trip tolerance in the parse and corpus tests](../decisions/0022-parse-budget-trip-tolerant-tests.md) — the shared classifier and how the other suites tolerate the same host artifact.
- [Spec System](../META.md) — document formats and update rules.
- [Index](../INDEX.md) — task-to-spec navigation.
