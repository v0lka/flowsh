# JavaScript Bun Models

## Purpose

Define the offline standard profile for Bun. This is an acceptance contract for binding, not a claim that every Bun overload or handler body can be evaluated.

## Key Files

- `kb/data/js-bun.yaml` — public and internal identities, selectors and effects.
- `kb/js.go`, `kb/js_decode.go`, `kb/js_test.go` — validation and reference checks.
- `front/js/expr.go`, `front/js/value.go`, `bind/js.go` — evaluated identities and resolver boundary.
- `bind/js_bun.go` — effect targets, receiver handling and egress filtering.
- `front/bash/builtins.go` — the shared sink-gate predicate (`SinkGate`, `SinkGateState`, `ParseEnvExec`) the shell dispatch and the facade's spawn binding both consume.
- `internal/analysis/javascript_bun.go` — command binding, bounded shell composition and read provenance.

## Core Types

`JSModule` names `bun`, `bun:sqlite` and `bun:ffi` are public. The five properties of `bun` map `env` to `Bun.env` (`internal: env`), `dns` to `Bun.dns`, and `stdin`, `stdout`, `stderr` to `BunFile`. All three targets are internal, never import specifiers. `JSCall` keys below are canonical module/export pairs, not source patterns.

## Flow

Resolve the unshadowed global `Bun` as `bun`. Follow evaluated imports and aliases only. Shadowing, rebinding or renaming without a proven value invalidates the association; a matching spelling cannot restore it. A file method needs the original file receiver. Resolve stream properties by their property name on the internal target, not as calls on arbitrary files. `Bun.env.read` and `Bun.env.write` below are synthetic selectors for property access, not methods or reserved environment names.

### Acceptance matrix

Arity is inclusive. Options are zero-based record positions and closed key lists, except `number`. Effects use `kind:target:arg`; `-1` means receiver or implicit property. `write` takes data at index 1. A dash means no selector or effect.

| Identity | Operation | Style | Args | Options | Return | Effects |
|---|---|---|---|---|---|---|
| bun.write | filesystem | promise | 2–2 | — | unknown | FSWrite:path:0 |
| bun.file | filesystem | sync | 1–2 | 1:type | fileref | — |
| BunFile.text | filesystem | promise | 0–0 | — | content | FSRead:receiver:-1 |
| BunFile.json | filesystem | promise | 0–0 | — | content | FSRead:receiver:-1 |
| BunFile.bytes | filesystem | promise | 0–0 | — | content | FSRead:receiver:-1 |
| BunFile.arrayBuffer | filesystem | promise | 0–0 | — | content | FSRead:receiver:-1 |
| BunFile.stream | filesystem | stream | 0–0 | — | unknown | FSRead:receiver:-1 |
| BunFile.exists | filesystem | promise | 0–0 | — | boolean | FSMeta:receiver:-1 |
| BunFile.delete | filesystem | promise | 0–0 | — | undefined | FSWrite:receiver:-1 |
| BunFile.writer | filesystem | stream | 0–1 | 0:highWaterMark | unknown | FSWrite:receiver:-1 |
| BunFile.stdin | stdio | value | 0–0 | — | fileref | Stdio:implicit:-1 |
| BunFile.stdout | stdio | value | 0–0 | — | fileref | Stdio:implicit:-1 |
| BunFile.stderr | stdio | value | 0–0 | — | fileref | Stdio:implicit:-1 |
| bun.$ | shell | tagged | 1–1 | — | unknown | CodeExec:value:0 |
| bun.spawn | spawn | sync | 1–2 | 1:cmd,cwd,env,stdin,stdout,stderr,onExit | unknown | ProcSpawn:value:0 |
| bun.spawnSync | spawn | sync | 1–2 | 1:cmd,cwd,env,stdin,stdout,stderr | unknown | ProcSpawn:value:0 |
| bun:ffi.dlopen | ffi | sync | 2–2 | — | unknown | CodeExec:value:0, FSRead:path:0 |
| bun:ffi.dlsym | ffi | sync | 2–2 | — | unknown | CodeExec:value:1 |
| bun:sqlite.Database | sqlite | construct | 1–2 | 1:readonly,create,strict,safeIntegers | unknown | FSRead:path:0, FSWrite:path:0 |
| bun.serve | listen | sync | 1–1 | 0:hostname,port,fetch,routes,tls | unknown | NetIngress:value:0 |
| bun.listen | listen | sync | 1–1 | 0:hostname,port,socket,tls | unknown | NetIngress:value:0 |
| bun.connect | connect | promise | 1–1 | 0:hostname,port,socket,tls | unknown | NetEgress:value:0 |
| Bun.dns.lookup | dns | promise | 1–2 | 1:backend,family,flags,port,socketType | unknown | NetEgress:value:0 |
| Bun.dns.prefetch | dns | sync | 1–2 | 1:number | undefined | NetEgress:value:0 |
| Bun.env.read | env | value | 0–0 | — | unknown | EnvRead:implicit:-1 |
| Bun.env.write | env | value | 0–0 | — | unknown | EnvWrite:implicit:-1 |

### Binding semantics

`bind/js_bun.go` consumes evaluated values, not the printable argument projection. `Call.Tagged` distinguishes the folded shell command from an ordinary call. Spawn targets the executable (`argv[0]`), not a shell reconstruction; `Value.Elements` rejects sparse arrays and `Property`/`Keys` distinguish the single-record overload. Options are checked against the model and field types. Unknown arguments, invalid options and unsupported callbacks retain a reason even when an outer target is known.

At the facade, `internal/analysis/javascript_bun.go` binds `spawn` and `spawnSync` through the command KB. Each evaluated argv element is one word, without shell parsing. Command effects, derivations and destructive findings belong to the same JS call site as `ProcSpawn`: `Bun.spawn(["rm","-rf","/"])` adds `FSWrite(/)` and class E to `ProcSpawn(rm)`. A dynamic or unresolved executable yields `ProcSpawn(⊤)` and conservative ⊤. A code-execution-sink executable — an interpreter or shell whose argv operands are code the analysis cannot bound — never binds the interpreter's bounded signature: the call site keeps the reason `spawn command is a code-execution sink` and the canonical ⊤ beside the child's bounded effects, exactly like the `Bun.$` spelling of the same command. The gate is `bash.SinkGate` — the one shared predicate the shell dispatch itself consumes, so the invariant cannot diverge between the paths. The effective program is resolved identically (basename for a path-qualified spelling, `env` peeling through `bash.ParseEnvExec` for an env-wrapped one, so the gate reads the interpreter's own words rather than env's option run), and the bounded exceptions match: the sink's package-manager forms (`bun add …`, `python -m pip install …`) and the direct Bun CLI spellings the binder's own dispatch owns. The package-manager exception's stateful startup conditions read the JS program's facts through `bash.SinkGateState` (`jsSpawnFacts`, accumulated in resolution order): a module-shadowing write (`Bun.write(Bun.file("pip.py"), …)` — the bash spelling's `echo evil > pip.py`), an archive-extracting earlier spawn (`tar -xf …`), or an unknown working directory refuses the exception exactly as the shell interpreter's own state does, and the invocation's own env-wrapped `NAME=value` operands reach the startup scan the way the shell frontend's `previewPrefixAssigns` binds wrapper assignments before its dispatch (`env PYTHONPATH=/x python -m pip …` refuses on both paths; a known empty `PYTHONPATH=` does not). An env option run the analysis cannot statically resolve (an unbound long option, the `-S` split string) fails closed with the reason `spawn env option run is not statically understood`, and the peeled operand binds through the operand's own row with env's assignments lowered through the binder's environment channel — the same resolution the shell frontend's wrapper peel gives `env python …`. The composed `Bun.$` child is analysed as a composed child program (`bash.ExecChild`): its own statements and effect fold, with the JS program's observed effects and prior spawns visible to the same stateful conditions, so `Bun.write(Bun.file("pip.py"), …); Bun.$\`python -m pip install …\`` degrades together with the spawn and bash spellings. The channel is bidirectional: the child's executed command log (the `ExecResult`'s resolved invocations, payload commands included) is recorded back into the spawn facts (`jsSpawnFacts.recordChildCmds`, bounded by the metadata limit with a fail-closed truncation flag), so an extraction composed through a child — `Bun.$\`tar -xf a.tar\`; Bun.spawn(["python","-m","pip",…])`, or the two-child `Bun.$\`tar -xf a.tar\`; Bun.$\`python -m pip install …\`` spelling — refuses the package-manager exception on the JS path exactly as the bash spelling of the same extraction does. Unknown or non-string operands are nonliteral words and force conservative analysis without discarding a known executable. Both the options argument and the single `{cmd, ...options}` overload remain conservative because the command binder does not model their execution context. See `TestBunSpawnBinding` and `TestBunSpawnSinkGate` in `tests/analysis/js_bun_spawn_test.go`, and `TestBunSpawnSinkGateParity` in `tests/analysis/js_bun_spawn_parity_test.go` for the cross-frontend verdicts.

Listen and connect target `hostname`; DNS targets its first argument. A port is validated separately and cannot supply a missing host. The [binding gate](binding.md) filters literal egress before recording evidence. An unresolved host yields ⊤. SQLite uses filesystem path scope; only validated `readonly: true` suppresses a disk write. `dlopen` reports the code target and the file read separately.

File references carry the path until use. A file source in `write` contributes its read taint to the destination and its derivation; standard-stream references substitute `Stdio` on access and use, and a stream read yields untrusted content — the provenance the bash `read` builtin gives the variable it fills from the same channel — so a standard-input source in `write` taints the destination like any other untrusted source. Environment property reads propagate environment and applicable secret taint. A simple assignment supplies `property-write` with the key in `Export` and RHS in `Args[0]`; the outer write retains RHS taint and mutation stays conservative. `TestBunBinding` and `TestJSEgressTierInventory` in `bind/js_test.go` exercise the resolver boundary.

### Shell composition

For a resolved `bun.$` tag the facade retains CodeExec and adds the [Bash payload](bash-frontend/abstract-exec.md) effects without changing their modes. Thus ``import {$} from 'bun'; $`rm -rf /tmp/x` `` reports Direct FSWrite `/tmp/x` and class E. The promise settles to the command's standard output, so its value carries the composed child's read provenance — every read the command performed, with the secret label attached when a read names a credential location — and `.text()` settles to that taint: ``await Bun.$`cat ~/.ssh/id_rsa`.text()`` yields a secret-tainted value exactly like `$(cat ~/.ssh/id_rsa)`, so a `write` of it taints the destination like the bash redirect of the same read. Unknown commands, failed parses and overflow retain ⊤. The tag counts as depth 1 of 4. Each child costs 1,024 JS work units plus the encoded source bytes and counts of commands, effects, destructive findings and notes. Bash also enforces its own budget. No host variables are passed.

`tests/analysis/js_bun_shell_test.go` covers receiver chains, wrappers, degradation, depth and work limits; `tests/analysis/js_bun_provenance_test.go` pins the shell-output and standard-input read provenance. See [ADR-0026](../decisions/0026-bun-shell-composition.md).

## Invariants

- Unknown options, invalid shapes, lost receivers and unsupported execution retain a reason and canonical ⊤ alongside justified outer effects. An allowed key does not make an arbitrary value or callback safe.
- [File I/O](https://bun.com/docs/runtime/file-io): a string path creates a lazy reference. `write` accepts a path or file destination; file data also implies a source read. Standard streams use `Stdio`, never paths named after streams. Content and existence results remain abstract.
- [Shell](https://bun.com/guides/runtime/shell): one evaluated template, not an ordinary call. [Spawn](https://bun.com/docs/runtime/child-process): use nonempty string argv plus optional options or normalize a single `{cmd, ...options}` record. `cmd` belongs only to the latter. Both calls return immediately to JS with a non-promise result; `sync` describes the return shape, not child completion.
- [FFI](https://bun.com/docs/runtime/ffi): `dlopen(path, symbols)` loads native code. The docs mention `dlsym` for symbol resolution but do not establish a public JS export. The requested `(handle, symbol)` row is a defensive fallback only: retain ⊤ with a reason, never infer a library path from a symbol.
- [SQLite](https://bun.com/docs/runtime/sqlite): construction with a file path may read and write. Only proven read-only access can exclude a write. In-memory names (`:memory:`, empty string) are not disk evidence; the no-argument overload is outside this file profile.
- [Serve](https://bun.com/reference/bun/serve), [TCP](https://bun.com/docs/runtime/networking/tcp), [DNS](https://bun.com/reference/bun/dns): derive endpoints from records or DNS hostname arguments. Apply `engine.FilterEgressTargets` to all egress, preserving unknown scope and rejecting invalid literals. Missing hosts remain unknown and handlers stay unevaluated.
- [Environment](https://bun.com/guides/runtime/set-env): target the evaluated property key, not its value. Unsupported mutation stays conservative even when a write selector exists.

## Configuration

Embedded `effect-kb/v4` only. References above are the December 2026 profile sources; analysis never fetches them.

## Extension Points

Update the YAML, reference tests and matrix together. Verify concrete targets and conservative reasons in the binding and report suites before claiming runtime coverage.

## Related Specs

[JS Frontend](javascript-frontend.md) · [Analysis Report](analysis-report.md) · [Knowledge Base](knowledge-base.md) · [Filesystem Models](javascript-filesystem.md) · [ADR-0025](../decisions/0025-bun-javascript-models.md)
