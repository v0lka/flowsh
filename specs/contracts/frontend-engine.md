# Contract: Frontends <-> Engine

## Boundary Rule

A frontend (`front/bash`, `front/ps`, `front/js`) may import the core (`engine`) and lower its constructs into `engine.Effect`; the core never imports a frontend. Data crosses the boundary one way only: frontends produce effects, the core consumes them. These rules are about *production* imports — test-only upward imports exist (`engine/bench_test.go` → `internal/analysis`; `kb/coverage_test.go` and `kb/egress_model_test.go` → `bind`).

## Interfaces

| Interface | Package | Consumed By | Purpose |
| --------- | ------- | ----------- | ------- |
| `engine.Effect` | `engine` | frontends | the atom a frontend emits |
| `engine.EffectKind`, `engine.EffectMode` | `engine` | frontends | the closed kind/mode vocabulary |
| `engine.Scope`, `engine.Taint` | `engine` | frontends | target and provenance lattices |
| `engine.Certainty` | `engine` | frontends | belief strength |
| `engine.Report`, `Report.Normalize` | `engine` | frontends (bash `ExecResult` folds through it) | canonical effect aggregation |
| `engine.Derivation`, `engine.Atom` | `engine` | frontends | the concrete source facts (nodes/flags) a reported effect rests on — the why-trace vocabulary |
| `bash.Resolver` (`func(*Command, *Program) bash.Resolution`) | `front/bash` | `bind`, via the facade | injected seam for ordinary-command effects and their `Derivation`s |
| `bash.ExecChild(v, name, src, r, vars, priorEffs, priorCmds)` | `front/bash` | `internal/analysis` (the facade: `analyzeBashChild`; `analyzeBash` delegates with no prior facts) | the production seam entry: `Exec` with the abstract state pre-seeded from host-known variable bindings, each resolving like a literal in-script assignment, plus the enclosing program's prior effects/invocations for the composed-child sink-gate conditions (the `Bun.$` shell payload; the child's command log flows back, see [exec-resolver.md](exec-resolver.md)); `bash.ExecWithVars(…)` — the same entry without prior facts — is consumed by tests |
| `bash.SinkGate`/`bash.SinkGateState` (`ParseEnvExec`, `ModuleShadowingWrite`, `ArchiveExtractsIntoPWD`) | `front/bash` | `internal/analysis` (the Bun spawn facade), the shell dispatch | the shared code-execution-sink gate and its state/env predicates, so the `Bun.spawn`/`Bun.$` and shell spellings of one program cannot diverge (see [exec-resolver.md](exec-resolver.md)) |
| `ps.Result` | `front/ps` | `internal/analysis` | lowering outcome (mirrors `bind.Result`) |
| `ps.BunHandler` (`func(string, []string, ps.Pos) *ps.Result`) | `front/ps` | composition via `LowerWith` | optional external Bun model, [ADR-0028](../decisions/0028-ps-bun-handler.md) |
| `ps.Options{Windows bool; Bun BunHandler}` + `ps.LowerWith(prog, opts)` / `ps.ParseTimeout(name, src, timeoutMicros)` | `front/ps` | `internal/analysis` | option-aware lowering in production wiring (`Windows` gates the Registry provider's path reading); `Lower`/`Parse` remain the host-default wrappers |
| `js.Resolver` (`func(js.Call) js.Resolution`) | `front/js` | bind, via composition/test models | injected typed module/property/call boundary |
| `js.Result` | `front/js` | `internal/analysis` | bounded JS effects/derivations and Top/Conservative/Reason |
| `bind.Binder.BindJS(call js.Call, context JSContext) JSResult` (`JSContext{Home, Cwd string; SymbolicHome bool}`, `JSResult{Resolution js.Resolution; Binding Result}`) | `bind` (`js.go`) | the facade's injected `js.Resolver` | the JS seam's context parameter supplies offline home/cwd paths (a nil context defaults to home `/root`, marked symbolic); `JSResult` splits the frontend `Resolution` from the binder's `Result` |
| `analysis.Options{Windows *bool; Root string; Vars map[string]string; JavaScript *JavaScriptContext}` + `func Bool(v bool) *bool` | `internal/analysis` (re-exported as aliases by `api`) | library embedders; the CLI (only `--windows`) | composition tuning: `Vars` host-seeding and the JS home/cwd context are library-only surfaces — the CLI exposes only `--windows` |

## Initialization

The core has no initialization. A frontend is constructed per analysis: the facade builds the bash side via `bash.ExecChild(v, name, src, resolver, vars, priorEffs, priorCmds)` — a top-level analysis passes no prior facts, while a composed child (the `Bun.$` shell payload) passes the JS program's observed effects and prior invocations, and the child's executed command log flows back as prior spawn facts — `bash.ExecBash(src, resolver)` and `bash.ExecWithVars(…)` remain test-facing/host-seeded wrappers — and the PowerShell side via `ps.Parse` + `ps.LowerWith(prog, opts)` (`ps.Lower` is the host-default wrapper). The bash `Resolver` is supplied by the composition layer (the facade passes a closure that calls `binder.BindBash`); passing `nil` disables command binding while the shell's own intrinsic effects are still emitted.

`ps.Options.Bun` defaults to nil. When a binder is available, `Analyzer.AnalyzeWith` injects `bindPSBun`, which passes each word as a literal `bind.Arg` to `Binder.Bind` at the command position. An embedded NUL declines the call. Binder notes explain local uncertainty; `Top` and `Reason` remain program-level fields. PowerShell keeps zero resolution and omits command calls and destructive findings. After local name resolution, PowerShell passes `bun` or `bunx`, a copy of the complete literal argv excluding the executable and redirects, and the original command position. The handler returns effects, derivations, notes, conservative status and destructiveness for aggregation. A nil or effectless result declines the call. Missing handlers and unbounded arguments retain standard lowering, including `CodeExec(⊤)` for unknown externals. PowerShell lowers redirects independently.

`js.AnalyzeWith(name, src, resolver)` parses and evaluates a bounded subset. The facade injects `bind.Binder.BindJS`, resolving its `bind.JSContext` from `Options.JavaScript` (a nil context defaults to home `/root`, marked symbolic); module and property requests carry exact identities, and call requests carry canonical module/export identity, typed values, argument locations, and the invoked spelling. `js.Resolution` returns Handled, Value, Effects, Derivations, MayThrow, and Reason. Handled distinguishes a pure modeled call from an unresolved one; Reason requests canonical degradation beside any known effects. Trusted modeled promises retain rejection at await. The evaluator charges model arguments/options before resolution and applies the existing work, string, and record limits. Frontend imports remain directed toward engine, with bind/KB injected above it. See the [filesystem contract](../domains/javascript-filesystem.md).

## Data Flow Across Boundary

```
frontend internals (syntax tree, Σ, cmdlet tables)
        |  lower each construct
        v
[]engine.Effect   (Kind, Target=Scope, Mode, Certainty, Taint, Reversible, NetFlow)
        |
        v
engine.Report.Normalize  (merge equal kind|mode|netFlow by Join, sort)
        |
        v
engine.ComputeDestructiveness / engine.ScoreEffects
```

Only `engine` types cross: no frontend type (AST node, `Command`, `State`) appears in the core. The Bash binder capability flows through its `Resolver` function value, not through an import.

## Error Propagation

Frontends never return Go errors for bad input; they fold failure into a ⊤ result (`Top=true`, a `Reason`, a `CodeExec`/⊤ effect) and preserve any effects discovered first. The core reports malformed data through return values (`Validate`, `Encode`, `Join`'s boolean) and never panics on a well-formed value.

## Breaking Change Checklist

If you change… | you MUST also update…
--- | ---
An `EffectKind`/`EffectMode` constant | `EffectKinds`/`EffectModes`, `KindDestructiveness` (`engine/report.go`), `kb.DefaultReversible`, the frontends that emit it, and the report contract
The `Effect` field set or its JSON tags | the golden fixtures (`engine/testdata/*.golden.json`) and the [Report Contract](report-json.md)
`Effect.Key()` | the frontends' effect construction and the why-trace reference scheme
The `Resolver` signature | `bind.BindBash` and the facade's resolver closure
`engine.SchemaVersion` | the [Report Contract](report-json.md) and every golden fixture
A frontend's emitted kinds | `DefaultReversible` and the corpus expectations

## Related Specs

- [Layer Architecture](../architecture/layers.md) — the import rules
- [Effect IR](../domains/engine/README.md) — the target vocabulary
- [bash Frontend](../domains/bash-frontend/README.md) — a producer
- [JavaScript Frontend](../domains/javascript-frontend.md) — the bounded source-dialect evaluator
- [Report Contract](report-json.md) — the downstream boundary
