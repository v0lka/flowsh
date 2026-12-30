# Data Flow

## Context

All registered dialects end in the same place — a `analysis.Report` whose `effects` are the frozen `engine.Effect` IR and whose `score` is the composite `engine.Score` — but they reach it along three frontend paths. Bash is analysed by *abstract execution*: the frontend walks the syntax tree with an abstract state and interprets control flow, pipelines and redirections, asking the binding layer for the effects of ordinary commands. PowerShell is analysed by *lowering*: the frontend folds a normalized AST directly into effects, using local command tables and an injected handler for literal external Bun calls. This document traces all three paths end to end, then the shared resolution, scoring, facade and CLI stages. JavaScript adds a third bounded parsing/evaluation path: pure values and control flow are evaluated; reviewed filesystem calls bind through YAML, and unsupported execution degrades to top.

## Bash path: parse → normalize / abstract-exec → bind

```
 source text
     │
     ▼
 bash.Parse                       front/bash/parse.go
   (mvdan.cc/sh/v3/syntax parser; failure ⇒ Program.Top=true, Reason set)
     │  *syntax.File  +  normalized Program
     ▼
 bash.Exec / bash.ExecBash        front/bash/exec.go 
   newNormalizer(src).fill(f, prog)          (builds the normalized AST)
   newInterpVars(src, prog, res, f, vars)    (Σ = NewState() from expand.go,
                                              seeded with host-supplied vars)
   it.execStmts(f.Stmts)                     (abstract execution)
     │
     │  per CallExpr:  execCall (exec.go)
     │    1. env assignments  VAR=x cmd     → envWriteEffect, folded into Σ
     │    2. peel wrappers (sudo, env, …)   → donated env assignments
     │    3. expand command words (Σ)       → name + argv + taint
     │    4. build *bash.Command            → handed to dispatch
     │    5. no command word ⇒ bare assignment/redirection, return
     │    6. dispatch(name, nameOK, argv, cmd)
     │
     ▼
 interp.dispatch                  front/bash/exec.go
   alias expansion (bounded) → shell function call → code-exec sink (⊤)
   → builtin state mutation → code-exec builtin (⊤) → shell-only builtin
   → otherwise: effs := it.res(cmd, rp)   ◄── the Resolver seam
       rp = it.resolutionProgram() — the program's aliases restricted to
            those declared so far — or, for a quoted command word (which is
            never alias-expanded), resolutionProgramExcluding(name)
     │
     ▼
 bind.Binder.BindBash             bind/bind.go
   FromBash(cmd, prog) → *bind.Call → Bind
     │
     ▼
 bind.Binder.Bind                 bind/bind.go
   wrapper elevation: per peeled wrapper whose KB record declares
     PrivEsc (sudo) — parseArgs on its own option words, the
     refined -u doctrine → PrivEsc Direct effects (+ notes)
   resolve(c)
     ├─ payload-carrying wrapper the frontend did not peel
     │    (declaresWrapperPayload: a path-qualified /usr/bin/sudo …)
     │    → ⊤ CodeExec, Conservative, note
     └─ bindCommand(res.command, res.args, c.StdinTaint)
          │
          ▼
          lowerParam: KB param → engine.Effect
          (target scope, taint, certainty, reversibility)
     ▼
 []engine.Effect   ── returned up through interp.effs
     │
     ▼
 interp.result / ExecResult       front/bash/exec.go
   engine.NewReport(); rep.Effects = it.effs; rep.Normalize()
   ⇒ canonical, merged, sorted effects + Destructiveness
```

Notes on the bash stage:

- The abstract state Σ = `⟨Vars↑taint, PWD, umask, funcs, aliases⟩` is defined in
  `front/bash/expand.go` (package section "Σ — the abstract state"). Every value
  carries a taint label and a `Known` flag; an unknown value makes words that
  read it dynamic.
- Pipelines thread a value and its provenance stage to stage
  (`execPipeline`, `front/bash/exec.go`); the per-command `outTaintOf`
  (`front/bash/exec.go`) is what makes an egress pairing a real data flow.
- `Bind` always calls `normalizeResult` (`bind/bind.go`), so the binder's output
  is already canonical.
- The binder's wrapper-elevation pass (`wrapperElevation`, `bind/bind.go`) runs
  after the frontend's peel and before `resolve`: a wrapper whose
  knowledge-base record declares a PrivEsc parameter (`sudo`) contributes its
  own elevation from its option words (the refined -u doctrine), ahead of the
  wrapped command's binding. A privilege command the frontend did not peel (a
  path-qualified `/usr/bin/sudo …` — its entry models the wrapped argv as the
  `COMMAND` payload, `declaresWrapperPayload`) is beyond binding and degrades
  to ⊤ with a note. The PowerShell path peels no wrappers, so on that
  path `sudo …` stays an unknown cmdlet and degrades to ⊤. Elevation is not
  bind-only: on the frontend's early-return ⊤ branches (dynamically-named
  commands, code-execution sinks, code-executing builtins) `elevateWrappers`
  (`front/bash/exec.go`) consults the same Resolver seam for the wrapper's own
  PrivEsc evidence, and declaration commands such as `export -p` resolve their
  stdout effects through the seam too.

## PowerShell path: parse → lower

```
 source text
     │
     ▼
 ps.Parse / ps.ParseTimeout      front/ps/parse.go
   (gotreesitter grammar; 250 ms wall-clock budget — DefaultTimeoutMicros,
    disabled under the race detector, see front/ps/budget_race.go)
   parse stop / timeout / panic ⇒ Program.Top=true, Reason set
     │  *ps.Program  (normalized AST: Stmts, decls of Aliases/Funcs)
     ▼
 ps.Lower / ps.LowerWith         front/ps/lower.go 
   for each Stmt:
     KindCommand    → lowerer.command(s)
     KindAssignment → lowerer.assignment(a)
     KindTop        → lowerer.top(reason)                 (⊤)
     │
     │  lowerer.command:
     │    resolve(name) → canonical cmdlet (script aliases ⧺ built-in aliases)
     │    topReason(c, canonical)?  ⇒ ⊤ CodeExec           (see conservatism.md)
     │    shell function?           ⇒ ⊤ CodeExec (transitive)
     │    literal external Bun?     ⇒ opts.Bun → Binder.Bind (if handled)
     │    unknown cmdlet?           ⇒ ⊤ CodeExec
     │    known cmdlet ⇒ emit one effect per Spec, mapping
     │      Target{X}, provider Env/Variable/Registry, credentials
     │    Remove-Item -Recurse/-Force ⇒ bump Destructiveness to Critical
     │    redirs: output ⇒ FSWrite; input redirections are modelled
     │      reads (FSRead of the target) and do not write
     ▼
 Result (Effects, Destructiveness, Conservative, Notes)
   lowerer.finish: rep.Normalize(); Destructiveness.Join(bump)
     │
     ▼
 []engine.Effect
```

The PowerShell frontend consults **its own** tables — `ps.Aliases`
(`front/ps/aliases.go`) and `ps.Cmdlets` — never the bash knowledge base. Its
effects already carry `Mode`/`Certainty` chosen through `effectOf` /
`certaintyOf` (`front/ps/parse.go`).

## JavaScript path: bounded semantic kernel

```
JavaScript source -> pinned parser -> owned normalized nodes
                 -> bounded values/state/completion evaluator
                 -> effects + source-located derivations + uncertainty
                 -> analyzeJS -> shared normalization/scoring/why/canonical
```

The facade injects BindJS for reviewed module/property/call identities and typed arguments. The binder interprets the separate JS YAML namespace and offline POSIX Home/Cwd context, producing values, effects, possible throws/promise rejections, destructive classes, notes, and source-located derivations. The facade aggregates bounded call metadata and builds canonical effects from bound targets without shell filtering. Unsupported execution and callback invocation retain top; pure understood input remains uncovered under policy. Whole-unit parse/budget failures additionally set Top. Function bodies remain dormant until invocation semantics arrive. See [JavaScript Frontend](../domains/javascript-frontend.md) and [Filesystem Models](../domains/javascript-filesystem.md).

## Shared resolution and binding (`bind`)

`bind.Binder.resolve` (`bind/resolve.go`) answers "which command does this
call name?" by walking a fixed chain, stopping at the first match:

```
 alias → function → builtin → command (PATH) → path basename (4a) → runner operand (4b) → ⊤ (ResolveUnknown)
```

- **alias**: expanded textually via `expandAliases` (bounded by
  `maxAliasDepth = 32`); the effective command may itself be shadowed by a
  function.
- **function**: name present in the call's `Funcs` (body opaque to binding ⇒ ⊤).
- **builtin**: `kb.Command(name).Dialect == DialectBuiltin`.
- **command**: a signature in the knowledge base for the name.
- **4a path basename / 4b runner operand**: after the PATH miss, a
  path-qualified name resolves through its `StripBinaryPath` basename and a
  package runner (`npx`, `bunx`) through its first non-flag literal operand
  (both reported as `ResolveCommand`).
- **⊤**: nothing matched, or the name is not statically known.

Once a knowledge-base command is found, `bindCommand` (`bind/bind.go`) splits
argv into matched flags/options, assignment operands (`of=…`) and positional
operands, and `lowerParam` lowers each matched parameter to an `engine.Effect`,
combining the parameter's declared effect (`kb.schema.Effect.EngineEffect`) with
a concrete target scope, taint and certainty. `taintEgress` then carries the
per-command read provenance into the egress effects.

## Shared scoring (`engine`)

`engine.ScoreEffects(effects, tokens...)` (`engine/score.go`) composes the
`Score`:

```
 Destructiveness = ComputeDestructiveness(effects)   fold of KindDestructiveness
 Irreversibility = fold(IrreversibilityOf(e, tokens…))   (rm/dd/mkfs… ⇒ worse;
                   escalated to Critical when irreversibility ≥ High AND
                   breadth ≥ High)
 Breadth        = BreadthSeverity(⊔ targets)          (secret path ⇒ escalate)
 Influence      = MaxInfluence(effects)               fold of taint labels
 Exfil          = exfilSeverity(DetectExfil(effects)) (secret read ⊗ tainted egress)
 CradleFlows    = DetectCradleFlows(effects)          (network → code-exec flows)
 IngestFlows    = DetectIngestFlows(effects)          (network → FS-write flows)
 Confidence     = min ConfidenceOf(e)  (×3/5 for ⊤/⊥ targets)
 Reversible     = AND of every effect's Reversible
 Grade          = join(all risk dimensions)
```

`tokens` are the resolved command names (from `bashTokens` / `psTokens`), which
let irreversibility recognise destructive commands a single effect does not
name. The why-trace is built by `engine.BuildWhy` (`engine/why.go`), and
exfiltration pairings by `engine.DetectExfil` (`engine/taint.go`). The flow
pairings key on the effect-level `NetFlow` role (effect-ir/v2): a code-exec
effect tagged `FlowCradle` or a write tagged `FlowIngest` is the sink half of
the relation, so a consumer keys on the flow rather than on the co-occurrence
of a `NetEgress` and a sink.

## Composition facade (`internal/analysis`)

`analysis.Analyzer.AnalyzeWith` (`internal/analysis/analyze.go`) dispatches on
the language:

```
 analyzeBash (analyze.go)                    analyzePS (analyze.go)
   res := bash.ExecChild(v, source,               prog := ps.Parse(sourceName(root, "flowsh"), src)
         src, resolver, vars,                     res  := ps.LowerWith(prog, opts)
         priorEffs, priorCmds)
       (no prior facts at the top level; the Bun.$
         composed child passes the JS program's)
       resolver = b.BindBash(cmd,prog)
       → Resolution{Effects, Derivations}; the closure aggregates
         the resolution view, command calls, destructive
         findings and binder notes before returning
   rep.Effects = applyRemoteWriteSinks(       rep.Effects = applyRemoteWriteSinks(
         normalizeEffects(res.Effects))             normalizeEffects(res.Effects))
   rep.Root = root                                 rep.Root = root
   rep.Destructiveness = ComputeDestructiveness    rep.Destructiveness = ComputeDestructiveness
         .Join(kbDestruct) — raise-only, D6              .Join(psDestruct) — raise-only, D6
   rep.Conservative/Top/Reason = res…              rep.Conservative = res.Conservative
   rep.Commands = len(res.Cmds)                    rep.Top/Reason = prog.Top/Reason
   rep.Why = BuildWhy(…)                           rep.Why = BuildWhy(…)
   rep.Resolution/Destructive = binder aggregate   (PowerShell: Resolution stays zero)
   rep.Score = ScoreEffects(effects, bashTokens…)  rep.Score = ScoreEffects(effects, psTokens…)
       then .Destructiveness/.Grade .Join(kbDestruct)   (ditto: .Join(psDestruct))
                     │                                          │
                     └──────────────► analysis.Report ◄─────────┘
```

`applyRemoteWriteSinks` (`internal/analysis/remote_sink.go`) runs on the bash
and PowerShell paths (the JavaScript path skips it): a write whose target is a
remote authority — a UNC (SMB) path, or the `[user@]host:/path` spelling —
contributes a `NetEgress` to that host, tainted with everything the same
command read; a spelling that could be either a single-label UNC host or a
doubled POSIX separator is not guessed and becomes a `NetEgress` over ⊤.

`applyDownloadCradles` (`internal/analysis/download_cradle.go`) runs on the
bash/POSIX path, where it assembles the download-then-run cradle the frontends
cannot see: it collects the files an ingest write (`FSWrite` carrying
`FlowIngest`) put on disk, then links a later execution of one of those files —
a path-qualified invocation (`./f`, `/tmp/f`) or a script interpreter /
`source`/`.` with the file as its script operand (`bash f`, `source f`) — by
adding a `FlowCradle` `CodeExec` over the executed path. The link is order-aware
(the execution must follow a `curl`/`wget` invocation) and one-sided (it only
adds a sink), so `curl -o f … && chmod +x f && ./f` asserts a `cradleFlows`
pair, while a download that is never executed, an execution of a file that was
not downloaded, a download that follows the execution, and a benign consumer
(`cat f`) do not. The PowerShell path has no per-command resolution view to
assemble the same link and leaves the chain unasserted.

The report's destructiveness is the effect-derived
`ComputeDestructiveness` joined with the KB destructive class (bash, `.Join(kbDestruct)`)
or the frontend escalation (PowerShell, `.Join(psDestruct)`); `Score.Destructiveness`
and `Score.Grade` are joined the same raise-only way (D6), so neither can sit
below a matched destructive class. `analyzeJS` joins its bound destructive
severity identically.

`normalizeEffects` (`internal/analysis/analyze.go`) re-runs `engine.Report.Normalize` (`engine/report.go`), which merges effects sharing `(Kind, Mode, NetFlow)` and sorts them — so two reports built from the same effects normalise to byte-identical JSON. `AnalyzeWith` supplies `analyzePS` with `opts.Bun = a.bindPSBun` when a binder is available. The [handler](../contracts/frontend-engine.md) binds ordered argv directly and returns effects, derivations, notes, conservative status and severity. Redirects and program-level failures stay with PowerShell. `analyzeJS` is an Analyzer method in `javascript.go`, injects BindJS, and joins the bound destructive severity into the shared score without shell command tokens. `analyzeBash` uses the process-wide `bind.Binder` memoised by `defaultAnalyzer`.

## CLI (`cmd/flowsh`)

`main.run` (`cmd/flowsh/main.go`) parses flags (`--lang bash|posix|posh|js|auto`,
`--batch`, `--json`, `--explain`/`--why`, `--windows[=bool]`, `--version`, `-h`),
reads the command from the positional argument or stdin only — there is no
`--file` flag; runtime I/O beyond argv and stdin is forbidden (SECURITY.md hard
constraint 2) — resolves the language (`api.ParseLang`, or `detectLang` for
`auto`,
after the input is known), then calls
`api.AnalyzeWith(lang, src, api.Options{Root: …})` and either:

- `--json`: `Report.Encode()` → canonical indented JSON on stdout; or
- default: `writeText` prints a human summary (lang, input, root, commands,
  effects, destructiveness, irreversibility, breadth, influence, grade,
  confidence, exfil risk, conservative, top, resolution, destructive entries,
  effect keys, exfil pairs, notes); with `--explain`/`--why`, `writeWhy` then
  prints the why-trace.

With `--batch` the selected source is split into non-blank lines (`splitBatch`)
and each line is analysed (re-running `detectLang` per line for `auto`) and
written as one compact single-line report (`encodeCompact` → `json.Marshal`), so
the output is NDJSON. The one-command-per-line contract is enforced by
degradation, not assumed: a line that continues onto the next one (a trailing
backslash, an open quote — `lineContinues`) is a fragment, and both it and the
line that follows degrade; and `batchState.check` degrades any line that
references a variable — or the positional parameters — assigned on an earlier
batch line. Each degradation marks the whole line's report ⊤/Conservative with
a cross-line reason rather than analysing it as a standalone command.

The CLI reaches the facade exclusively through the public `api` package (and
imports `engine` for the frozen IR types it prints); it does not import
`internal/analysis` directly.

Two flags short-circuit before any analysis: `--help` prints the usage text and
`--version` prints the tool-contract tag (`flowsh/v3`) and `engine.SchemaVersion`
(`effect-ir/v2`), one per line, to stdout; a release build stamped via ldflags
additionally prints a third line, `flowsh <buildVersion>`, after the two contract
lines — additive build metadata only, never affecting the frozen report contract
(see [cli.md](../domains/cli.md)); both exit `0` without reading stdin.

Exit status: `0` analysis produced a report (or `--help`/`--version`), `1`
internal failure, `2` usage error, `3` input error (the source could not be
read, or was empty).

## Coverage snapshot

Features the code covers beyond the paths above, kept concise:

- **Network data-flow roles.** `Effect.NetFlow` (`FlowCradle`/`FlowIngest`,
  effect-ir/v2) tags the sink of a network flow;
  `DetectCradleFlows`/`DetectIngestFlows` (`engine/taint.go`, called from
  `ScoreEffects` in `engine/score.go`) pair egresses
  with code-execution / filesystem-write sinks into `Score.CradleFlows` /
  `IngestFlows`. The bash pipeline marks sink roles through
  `sinkFlowRole`/`stdinNet` (`front/bash/exec.go`).
- **Remote-write composition.** `applyRemoteWriteSinks` adds the `NetEgress`
  implied by UNC (SMB) and `[user@]host:/path` write targets — ⊤ target when
  the spelling is ambiguous — folded with the command's read provenance (see
  the facade section; JS skips it).
- **Download-then-run composition.** `applyDownloadCradles` links an ingest
  write (`FSWrite` carrying `FlowIngest`) to a later execution of the same file
  — `./f`, `/tmp/f`, `bash f`, `source f` — by adding a `FlowCradle` `CodeExec`
  over the executed path, asserting the cradle flow the frontends cannot see
  across two commands (bash/POSIX; order-aware (the exec must follow a
  `curl`/`wget`) and one-sided).
- **D6 raise-only joins.** KB destructive classes (bash, JS) and the PS
  frontend escalation join the report destructiveness and
  `Score.Destructiveness`/`Score.Grade` on all three dialect paths.
- **Report v2/v3 additive fields.** `commandCalls` and `canonical` (v2),
  `cradleFlows`/`ingestFlows` (v3); `buildWhy`'s fallback atoms guarantee the
  WhyGaps invariant (every non-empty effect explained) for every input,
  including ⊤.
- **Library-only options.** `Options.Vars` seeds the shell state host-side
  (via `bash.ExecChild`'s `vars` argument — the host-seeding semantics
  `ExecWithVars` names); `Options.JavaScript` supplies the offline home/cwd
  context (an invalid context ⇒ "home and cwd treated as unknown" note). The
  CLI exposes neither.
- **Batch contract.** One command per line is enforced by degradation, not
  assumed (fragment continuation and cross-line state, see the CLI section).
- **Bash value-flow extras.** Exec-bearing environment assignments
  (`ExecEnvEffect`, `PROMPT_COMMAND` re-exec variables), PATH/`BASH_CMDS`
  resolution side effects, positional-parameter state, assigning builtins
  (`mapfile`/`readarray`, `printf -v`), stdout folding (`echo`, `printf`,
  `base64`), command-hash table modelling, and alias-table opacity (an alias
  applies only from its declaration onward).
- **PowerShell.** Input-redirection modelling (reads, not writes);
  disk-wiping Storage cmdlets (`Clear-Disk`, `Format-Volume`, …) escalate to
  Critical beyond `Remove-Item`; statically-known splats expand into parameter
  bindings (see [conservatism.md](conservatism.md)).
- **JavaScript.** A 2 s parse wall-clock safety net enabled in every build,
  including `-race` (`front/js/parse.go`); the facade caps JS report metadata
  at `maxJSMetadata = 1024`.
- **Frontend-surfaced kinds.** `KindStdio` and `KindCredAccess` are surfaced
  by the frontends (`CredAccess` groups with `CodeExec` in
  `KindDestructiveness`).

## Invariants

- A source produces exactly one `analysis.Report`; all dialects terminate at
  `internal/analysis`'s `Report`.
- The bash path reaches command effects only through the injected `Resolver`
  seam; PowerShell resolves names locally before delegating literal external
  [Bun](../domains/bun-cli.md) calls through `ps.Options.Bun`.
- The resolution chain is ordered `alias → function → builtin → command`, then
  the path-basename and package-runner links, then `⊤`, and stops at the first
  match.
- Every stage output is normalised by `engine.Report.Normalize` before it is
  serialised, so equal effect sets yield byte-identical JSON.
- `Report.Score` is always the result of `engine.ScoreEffects` over the report's
  (normalised) effects plus the dialect's resolved command tokens.
- The analysis is total and deterministic: no stage returns a Go error for
  ill-formed input; failure is represented as ⊤ (see
  [conservatism.md](conservatism.md)).

## Anti-Patterns

- **Bypassing `Normalize` before comparison or serialisation.** Effects that
  share `(Kind, Mode, NetFlow)` would not be merged and outputs would differ
  run to run.
- **Scoring effects without the command tokens.** The irreversibility dimension
  would miss destructive commands (`rm`, `dd`, `mkfs*`) that a single effect
  does not name.
- **Threading a pipeline value as per-script rather than per-command taint.**
  Would turn mere co-occurrence of a read and an egress into a false
  exfiltration pairing.
- **Resolving PowerShell cmdlets through the bash knowledge base.**
  Tokens such as `rm`, `curl` and `iex` mean different things in the two
  dialects.
- **Adding a second facade that wires the frontends itself.** Frontend + binder
  + engine composition belongs only in `internal/analysis`.

## Related Specs

- [layers.md](layers.md) — the layer boundaries and import rules these flows
  obey.
- [conservatism.md](conservatism.md) — the ⊤ outcomes each stage can produce.
