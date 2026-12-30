# Contract: Front/Bash <-> Caller (Resolver Seam)

## Boundary Rule

`front/bash` depends on `engine` only, and must never import `bind`, `kb`, or `front/ps`. The dependency is inverted through a function value — the `Resolver` seam — so the caller injects the binder rather than the frontend reaching for it. `bind` already imports `front/bash` (via `FromBash` and the exported env-assignment helpers `ExecEnvVar`/`ExecEnvEffect`), so a `front/bash`→`bind` import would be a cycle; the seam is what keeps the shell frontend free of the knowledge base entirely. The caller-side imports point the allowed way only: `internal/analysis` (the layer above) imports `front/bash` for the execution entry points (`ExecChild`) and for the shared sink-gate surface (`SinkGate`/`SinkGateState`, `ParseEnvExec`, `ModuleShadowingWrite`, `ArchiveExtractsIntoPWD`) that the JavaScript Bun facade consumes beside the shell dispatch — no new dependency direction, no cycle. A `nil` Resolver is a valid configuration: it disables command binding and leaves only the shell's own intrinsic effects.

## Interfaces

| Interface | Package | Consumed By | Purpose |
| --------- | ------- | ----------- | ------- |
| `type Resolution struct{ Effects []engine.Effect; Derivations []engine.Derivation }` + `type Resolver func(cmd *Command, prog *Program) Resolution` | `front/bash` (`exec.go`) | the caller — `internal/analysis` (production), `front/bash/exec_test.go` (tests) | The seam: maps one normalized, fully-expanded command invocation to its effects and the derivations (concrete source atoms) that justify them. |
| `func ExecChild(v Variant, name, src string, r Resolver, vars map[string]string, priorEffs []engine.Effect, priorCmds []*Command) *ExecResult` | `front/bash` (`exec.go`) | `internal/analysis.analyzeBashChild` | The production entry: parse and abstractly execute `src` as a composed child shell program, with the abstract state pre-seeded from host-known `vars` bindings (a nil/empty table reproduces the plain interpreter) and the stateful sink-gate conditions (`SinkGateState`) additionally reading the enclosing program's observed effects (`priorEffs`) and prior invocations (`priorCmds`) — `analyzeBash` delegates through `analyzeBashChild` with no prior facts, and the JavaScript `Bun.$` composition passes the JS program's facts; never panics; every failure degrades to ⊤. |
| `func ExecWithVars(v Variant, name, src string, r Resolver, vars map[string]string) *ExecResult` | `front/bash` (`exec.go`) | tests (`tests/bash/expand_resolve_test.go`) | The host-seeded entry: `ExecChild` with no prior facts — the abstract state pre-seeded from host-known `vars` bindings (a nil/empty table reproduces the plain interpreter); it has no production caller (the facade enters through `ExecChild`); never panics; every failure degrades to ⊤. |
| `func Exec(v Variant, name, src string, r Resolver) *ExecResult` | `front/bash` (`exec.go`) | tests | `ExecWithVars` without host-seeded variables; never panics; every failure degrades to ⊤. |
| `func ExecBash(src string, r Resolver) *ExecResult` | `front/bash` (`exec.go`) | tests (`front/bash/exec_test.go`) | `Exec` specialised to the bash dialect (`Exec(Bash, "script", src, r)`); a test-facing wrapper — the production path enters through `ExecChild` (`internal/analysis.analyzeBashChild`; `analyzeBash` delegates with no prior facts). |
| `func Parse(v Variant, name, src string) *Program` | `front/bash` (`parse.go`) | `bind.resolve` (alias expansion), tests | Produce the normalized `Program` that a Resolver receives. |
| `type Program struct{ Variant Variant; File, Source string; Top bool; Reason string; ErrPos *Pos; Stmts []*Stmt; Aliases map[string]*Alias; Funcs map[string]*Func }` | `front/bash` (`normalize.go`) | the Resolver impl, `bind.FromBash` | The normalized AST handed to the Resolver (carries the declared aliases/functions). |
| `type Command struct{ Pos Pos; Name string; NameWord *Word; Args []*Word; Assigns []*Assign; Wrappers []*Wrapper; ResolveKind, ResolvesTo string; StdinTaint engine.Taint; Redirs []ExecRedirect \`json:"-"\` }` | `front/bash` (`normalize.go`) | the Resolver impl, `bind.FromBash` | The normalized simple command handed to the Resolver. `Redirs` carries the statement's resolved redirections (operator + expanded target), attached during execution to feed the report's `commandCalls[].redirs` view; it is deliberately not part of the serialized normalized AST. |
| `type ExecResult struct{ Variant Variant; File, Source string; Top bool; Reason string; Conservative bool; Effects []engine.Effect; Destructiveness engine.Destructiveness; Derivations []engine.Derivation; State *State; Cmds []*Command; Notes []string }` | `front/bash` (`exec.go`) | `internal/analysis.analyzeBashChild` | Aggregate result of abstract execution (effects from both the Resolver and the shell itself, plus their derivations). `Cmds` — the executed command log, a composed child's `-c` payload commands included — also flows back to the caller: `analyzeBashChild` returns it beside the report, and the JavaScript facade records it as prior spawn facts. |
| `func FromBash(cmd *bash.Command, prog *bash.Program) *Call` | `bind` (`bind.go`) | `Binder.BindBash`, tests | Adapter: lowers the frontend's `Command`/`Program` into the binder's frontend-agnostic `Call`. |
| `func ExecEnvVar(name string) bool` / `func ExecEnvEffect(name, val string, known bool, taint engine.Taint) (engine.Effect, bool)` | `front/bash` (`exec.go`) | the interpreter, `bind.envAssignEffects` | Whether an environment assignment reaches the code-execution channel (a program-valued variable, an option channel, git's `GIT_CONFIG_*` family), and the effect it implies — the single source of truth shared by the shell's own assignment channels and the binder's copy of them; a second `bind`→`front/bash` surface besides `FromBash`. |
| `func SinkGate(name string, argv []string, st SinkGateState) bool` + `type SinkGateState interface{ StdinFed() bool; PythonStartupEnvSet() bool; WorkingDirKnown() bool; PythonModuleShadowed(module string) bool }` | `front/bash` (`builtins.go`) | the shell dispatch (`front/bash/exec.go`), `internal/analysis` (the Bun spawn facade, `javascript_bun.go`) | The one shared code-execution-sink gate: whether an invocation degrades as a sink instead of binding the sink's bounded row, with the bounded exceptions (the direct Bun CLI spellings, the package-manager forms and their startup conditions) evaluated through the caller-supplied state. Both dispatch paths consume the same predicate, so a sink verdict cannot diverge between the shell and the `Bun.spawn`/`Bun.$` spellings of the same program; a nil state fails closed. |
| `func ParseEnvExec(name string, argv []string) EnvExecForm` / `func ModuleShadowingWrite(module, cwd string, effs []engine.Effect) bool` / `func ArchiveExtractsIntoPWD(cmds []*Command, cwd string) bool` | `front/bash` (`builtins.go`) | `internal/analysis` (the Bun spawn facade, `javascript_bun.go`), the shell dispatch | The env-wrap peel (which operand env execs and which are its `NAME=value` assignments; an unresolvable option run ⇒ fail closed) and the stateful predicates behind `SinkGateState`'s module-shadowing question — a second `front/bash`→`internal/analysis` surface besides the entry points, mirroring `ExecEnvVar`/`ExecEnvEffect` on the `bind` side. |
| `func (b *Binder) BindBash(cmd *bash.Command, prog *bash.Program) *Result` | `bind` (`bind.go`) | the injected Resolver closure | Convenience wrapper: `Bind(FromBash(cmd, prog))`. |
| `func (b *Binder) Bind(c *Call) *Result` | `bind` (`bind.go`) | `Binder.BindBash` | The actual binding entry point for a normalized `Call`. |

## Initialization

The two halves are joined in exactly one place, `internal/analysis/analyze.go` (`analyzeBashChild`; `analyzeBash` delegates through it with no prior facts), which holds a `*bind.Binder` and passes a closure matching the `Resolver` signature to `bash.ExecChild`:

```go
b := a.binder
res = bash.ExecChild(v, sourceName(root, "script"), src, func(cmd *bash.Command, prog *bash.Program) bash.Resolution {
    br := b.BindBash(cmd, prog)
    // … observe br.Resolution (the aggregated report resolution), append the
    // per-command call view, join br.Destructiveness (raise-only, D6), and
    // collect br.Notes …
    return bash.Resolution{Effects: br.Effects, Derivations: br.Derivations}
}, vars, priorEffs, priorCmds)
```

`ExecChild`'s two trailing arguments are the composed-child channel: `priorEffs`/`priorCmds` carry the enclosing program's observed effects and prior invocations so the interpreter's stateful sink-gate conditions (`SinkGateState`) see them — the JavaScript `Bun.$` composition passes the JS program's facts (`composeBunShell`), a top-level `analyzeBash` passes none. The channel is answered in kind: `analyzeBashChild` returns the child's executed command log (`ExecResult.Cmds`, payload commands included) beside the report, and the JavaScript facade records it back as prior spawn facts, so an extraction composed through a child stays visible to a later `Bun.spawn`'s gate.

The seam's return type is unchanged — only `Effects` and `Derivations` cross it; the closure's additional observations (`br.Resolution`, the per-command calls, `br.Destructiveness`, `br.Notes`) stay on the composition side. When the analyser holds no binder, it calls `bash.ExecChild(v, sourceName(root, "script"), src, nil, vars, nil, nil)`, and only the shell's intrinsic effects are reported. `bind.FromBash(cmd, prog) *Call` is the pure `Command`/`Program`→`Call` handoff used by `BindBash`; the whole-program walkers `BindProgram`/`BindScript` (test-only, in `bind/program_bind_test.go`) use it too, binding a whole program without abstract execution. The frontend side is wired by the interpreter: `newInterpVars(src, prog, r, f, vars)` stores `r` in `interp.res` and seeds the abstract state from `vars`, and the interpreter invokes `it.res(cmd, it.resolutionProgram())` for each ordinary command it reaches — a copy of the program whose `Aliases` are restricted to those declared so far (`resolutionProgramExcluding` additionally suppresses the alias for a quoted or backslash-escaped command word, Finding 78).

## Data Flow Across Boundary

Direct recognized [Bun CLI](../domains/bun-cli.md) invocations without stdin reach the ordinary Resolver, including runtime forms. The resolver returns known effects alongside local `CodeExec(⊤)` for unbounded execution.

```
  internal/analysis.analyzeBashChild      (analyzeBash: no prior facts;
        │  holds *bind.Binder              Bun.$ child: the JS program's facts)
        ▼
  bash.ExecChild(v, name, src, r, vars, priorEffs, priorCmds)   r == nil ⇒ no command binding
        │                                    │
        ▼                                    ▼
  interp{ .res = r, .priorEffs, .priorCmds } (newInterpVars, vars-seeded) ── per ordinary command ──▶  r(cmd *bash.Command, it.resolutionProgram())
        │                                                  │  (closure)
        │                                                  ▼
        │                                          b.BindBash(cmd, prog)
        │                                                  │  FromBash → *Call → Bind
        │                                                  ▼
        │                                          *bind.Result
        │                                                  │  .Effects, .Derivations
        ▼                                                  ▼
  interp.effs/ders  ◀───  bash.Resolution{Effects, Derivations}  ───┘
        │  folded with shell-intrinsic effects (redirections, env writes, code-exec sinks)
        ▼
  ExecResult{ Effects, Derivations, Destructiveness, Cmds, Conservative, Top, Notes }
        │
        └─ Cmds (the executed command log, payload commands included) also
           returns to the caller: the JS facade records it as prior spawn facts
```

The Resolver is called for *ordinary* commands; everything the shell contributes on its own (redirections, environment writes, code-execution sinks) is emitted directly by the interpreter. It is also consulted for the call shapes that never reach the ordinary flow but still carry privilege-wrapper knowledge: a wrapper that consumed the whole command line (`sudo -i` — no command word after the peel), a wrapper over a dynamically-named inner command (`sudo $X` — the name cannot be bound), a wrapper over a code-execution sink (`sudo sh -c '…'`), and a wrapper over a code-executing builtin (`sudo eval '…'`); the interpreter folds the returned effects (the wrapper's `PrivEsc`; the binder's own ⊤ `CodeExec` for a dynamically-named inner command is subsumed by the interpreter's) via `elevateWrappers` — and folds a consult at all only when it carries elevation evidence, so a wrapper over an effect-free line stays benign. When the interpreter has already derived its own ⊤ `CodeExec` for the statement, the binder's ⊤ (with its derivation) is dropped — `Report.Normalize` keys the merge on the flow role, so both rows would report the same unknown execution twice. The seam carries effects and derivations but no notes, so the composition layer may still hold a binder note explaining a ⊤ the interpreter subsumed (e.g. `unresolved command "sh": assuming ⊤ (CodeExec)` beside the sink's own note) — duplicative provenance for one row, never a false claim; for the same reason, a destructive-table row joined per consult can survive a subsumed ⊤ (documented residual, SECURITY.md Known Risks). Each call returns a fresh `bash.Resolution` whose `Effects` and `Derivations` the interpreter accumulates; the frontend never sees `bind` types, only `engine.Effect`/`engine.Derivation`.

## Error Propagation

`bash.Exec`/`bash.ExecWithVars`/`bash.ExecChild` never propagate an error across the seam: they recover from any panic and return a ⊤ result (`topResult`), a parse failure becomes `Program.Top=true` with a `Reason`, and an exhausted step budget unwinds to ⊤ as well. The `Resolver` contract carries no `error` — a resolver that cannot bound a command returns the ⊤ effect (`CodeExec` over `ScopeTop()`) inside the returned slice. On the binder side `Bind` is total: it returns a non-nil `*Result` for any well-formed `Call` (a `nil` call yields a conservative result). Because binding cannot fail, the only way the seam affects the analysis outcome is by returning a more or less precise effect set, never by raising.

## Breaking Change Checklist

- **Change the `Resolver` signature** — you MUST update `type Resolver`, the `interp.res` field, `newInterpVars`, `Exec`, `ExecWithVars`/`ExecChild`/`execChild`, and `ExecBash` in `front/bash/exec.go`, then every injection site: the closure in `internal/analysis/analyze.go` (`analyzeBashChild`) and `newResolver` in `front/bash/exec_test.go`.
- **Change `bash.ExecChild`'s signature or the prior-facts channel** — you MUST update `internal/analysis.analyzeBashChild` (its only production caller, and the delegating `analyzeBash`), the JavaScript `Bun.$` composition that feeds it (`internal/analysis/javascript_bun.go` — `composeBunShell` passes the JS program's facts and records the returned command log), and `Exec`/`ExecWithVars`, which pass no prior facts.
- **Change `bash.SinkGate`, `SinkGateState`, `ParseEnvExec`, `ModuleShadowingWrite`, or `ArchiveExtractsIntoPWD`** — you MUST update both consumers: the shell dispatch (`front/bash/exec.go`) and the JavaScript Bun spawn facade (`internal/analysis/javascript_bun.go`), and keep the parity tests (`tests/analysis/js_bun_spawn_parity_test.go`) green; the one-shared-predicate invariant is specified in [javascript-bun.md](../domains/javascript-bun.md).
- **Change `bash.Command` or `bash.Program`** — you MUST update `bind.FromBash` (`bind/bind.go`) and its consumers (`BindBash` in production; `BindProgram`/`bindStmt`, test-only in `bind/program_bind_test.go`), and regenerate the frontend golden fixtures `front/bash/testdata/program.golden.json` and `front/bash/testdata/wrappers.golden.json`.
- **Change `bind.Result`** — you MUST update the closure in `internal/analysis/analyze.go` (it reads `.Effects` and `.Derivations`) and the consumers of `ExecResult`.
- **Make `front/bash` import `bind`/`kb`/`front/ps`** — forbidden: it creates an import cycle and violates the one-way rule; extend the `Resolver` seam instead.
- **Change `bash.ExecResult`** — you MUST update `internal/analysis.analyzeBashChild`, which reads `Effects`, `Derivations`, `Conservative`, `Top`, `Reason`, `Cmds`, and `Notes`, and the JavaScript facade's use of the child command log (`internal/analysis/javascript_bun.go` records `Cmds` as prior spawn facts).

**Related specs:** [frontend-engine.md](frontend-engine.md) — the `engine.Effect` values that cross this seam; [bind-kb.md](bind-kb.md) — what the injected binder does once the Resolver calls it.
