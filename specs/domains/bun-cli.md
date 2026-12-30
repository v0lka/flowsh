# Bun CLI

## Purpose

Identify candidate Bun 1.5 commands in expanded shell words, independently of effect binding. The reference is `oven-sh/bun` tag `bun-v1.5.0`, commit `9749a871ac9f4fec0bc51eea60116890314e5e37`.

## Key Files

- `front/bash/bun_cli.go` — bounded dispatcher.
- `front/bash/bun_cli_test.go` — executable acceptance matrix `TestBunMatrix` (one spelling, expected command and source per row); `TestBunBoundaries` pins forwarding and refusal cases.
- `front/bash/builtins.go` — legacy package exception, narrower than dispatch recognition.
- `tests/analysis/bun_cli_frontends_test.go` — exact canonical effects across frontends.
- `testdata/corpus/bun_cli.json` — precision and conservative fallback cases.

## Core Types

```go
func ParseBunCLI(name string, argv []string) BunInvocation
type BunInvocation struct {
    Command, Target, Package string
    Args []string
    Ambiguous bool
}
```

`Command` is a canonical command path, empty on failure. `Target` identifies inline source, runner operand or help subject. `Package` separates the bunx package override from its binary. `Args` borrows the unvalidated tail. `Ambiguous` flags potential alternate dispatch, not a safety verdict.

## Flow

1. Match the basename. `bunx` enters `x` directly. Consume only supported prefix options and their values; `--` ends the option scan. `bun -e add` evaluates source, whereas `bunx -p pkg tool` runs `tool` from `pkg`.
2. Normalize root aliases and `pm` paths including `cache` and `pkg`. Preserve `ci` separately from ordinary install. Unknown bare names are `auto` (possible script/file/binary); reserved commands and unknown nested operations are unknown.
3. `bun build` names the bundler. `bun run build` names a runner target. After `run dev`, consume one optional separator and forward the rest including `--watch`. Match `check`, `lint`, `fmt`, `compile` as possible builtins alongside project execution unless explicitly forced. Treat leading options conservatively.
4. Effect consumers check operand knownness and flags separately. An unsupported tail or project-dependent execution retains ⊤. The existing package predicate is a routing hint, not proof that lifecycle scripts are absent.

5. `bind/bun.go` selects `kb/data/toolchain.yaml` effects. `tests/analysis/bun_cli_test.go` checks targets and conservative status through the resolver.

| Family | Evidence |
| --- | --- |
| Runtime, run, exec, x | File or manifest reads where identifiable; execution remains unknown. `x` also names the binary and possible package fetch. |
| Dependencies | Named package store mutations retain the legacy bounded form. Removal adds `FSMeta` for unlink. Operandless install reads `package.json` and `bun.lock`, writes the store, and retains registry egress and possible lifecycle execution. |
| Publish, init, create | Project reads or writes, possible registry access, unknown hooks or generator execution. |
| Build, compile, test | Input reads, `--outdir`/`--outfile` writes, test coverage output (`coverage` or explicit directory), unknown project code. |
| Check, lint, fmt | Read inputs; lint writes with `--fix`, fmt writes unless `--check`. Ambiguous project dispatch keeps ⊤. |
| Utilities | Manifest, lockfile, cache, registry or standard output according to operation. Unresolved destinations use top scope. |

### Frontend regression matrix

`tests/analysis/bun_cli_frontends_test.go` pins `canonical.key`, `conservative` and `top=false` for these cases.

| Test | Inputs | Expected behavior |
| --- | --- | --- |
| `TestBunCLIFrontends` | `build`, `test --coverage`, `install`, `run`, `check`, `lint`, `fmt`, `pm` | Bash and PowerShell agree on targets and local uncertainty. JS spawn adds `ProcSpawn[bun]`. |
| `TestPowerShellBunShellParity` | Quoted build paths, redirected `pm hash`, `bunx` and `bun x` | Both shells preserve each path as one target, record the redirect separately and distinguish runner spellings. |
| `TestPowerShellBunBoundaries` | Unknown or assigned variable, splatting, function or alias named `bun` | Dynamic argv falls back as a whole. Shadowed calls follow [PowerShell resolution](../decisions/0028-ps-bun-handler.md) instead of reading `bun.lock`. |
| `TestPowerShellBunReport` | `build` with a quoted output path | Known paths accompany local uncertainty, notes and evidence; PowerShell keeps its own report metadata. |

## Invariants

- Dispatch depends only on the supplied words. Project contents, executable search and host configuration remain unknown.
- Unknown execution stays conservative. Recognition conveys syntax only.
- For the literal argv in the frontend matrix, [JS spawn](javascript-bun.md) preserves Bash targets and adds `ProcSpawn`. [PowerShell](../contracts/frontend-engine.md) matches Bash canonical effects, `conservative` and `top` for these literal calls. The facade preserves the executable name: `bunx` can resolve a runner operand before Bun dispatch, while `bun x` binds through `bun`. Known targets coexist with local `CodeExec(⊤)` when execution remains unknown.
- Dependencies point from the binder to the frontend.

## Configuration

Fixed limit: 1024 words excluding the executable. Overflow yields the zero value.

## Extension Points

Compare `bun --help`, `bun pm --help`, `bun x --help` with `src/runtime/cli/{mod,package_manager_command,script_or_command,bunx_command}.rs` and `src/clap/comptime.rs` at the pinned tag. Add sourced matrix rows and negative boundary tests before widening dispatch. Reserved names and build-only fuzzing hooks are outside the public command set.

## Related Specs

- [ADR-0027](../decisions/0027-bun-cli-effects.md) — additive uncertainty.
- [Bash frontend](bash-frontend/README.md) — expansion and sinks.
- [Resolver](../contracts/exec-resolver.md) — binding boundary.
