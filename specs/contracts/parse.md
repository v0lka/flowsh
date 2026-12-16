# Contract: Parse Surface <-> Embedding Consumer

## Boundary Rule

The parse surface is produced by the shell frontend (`front/bash`), re-exported
by the composition facade (`internal/analysis`) and aliased/forwarded by the
public embedding package (`api`). An external consumer imports `api` only and
must never import `internal/...`. `api` adds no behaviour of its own: every
surface type is a type alias, every constant a copy, every function a one-line
forwarder, exactly as for the report contract ([ADR-0010](../decisions/0010-public-embedding-api.md), [ADR-0021](../decisions/0021-public-parse-surface.md)).

The surface is **shell-only** (bash and POSIX). PowerShell and JavaScript have
their own frontends and no shell parse surface; `api.Parse` reports
`ErrParseUnsupportedLang` for those dialects instead of inventing one.

The surface is a *syntax* view: it never performs expansions, never resolves
aliases, functions or the working directory, never reads the environment, and
never produces effects. `Analyze` reports what a program does; `Parse` reports
what the program is made of.

## Interfaces

| Interface | Package | Consumed By | Purpose |
| --------- | ------- | ----------- | ------- |
| `func ParseSurface(v Variant, name, src string) *Surface` | `front/bash` (`surface.go`) | `internal/analysis` | Parse one shell source into the surface; degrades to ⊤ instead of returning an error. |
| `type Surface`, `type Variant`, `type Segment`, `type Field`, `type RedirectOp`, `type ShellPayload`, `type PayloadKind`, `type WrapperSummary`, `type QuoteKind`, `type QuoteState`, `type QuoteStepper` | `front/bash` (`surface.go`) | `internal/analysis` (aliased), `api` (aliased) | The surface value types, the payload-kind enum and the byte-level quote tracker. |
| `const SurfaceVersion = "parse-surface/v2"` | `front/bash` (`surface.go`) | `internal/analysis`, `api`, CI | Tags the surface contract; stamped into `Surface.Version`. |
| `const PayloadKindShellC`, `PayloadKindCommandString`, `PayloadKindEval`, `PayloadKindEnvS`, `PayloadKindWatch` | `front/bash` (`surface.go`) | `internal/analysis` (copied), `api` (copied) | The `PayloadKind` values (`shell-c`, `command-string`, `eval`, `env-s`, `watch`). |
| `func Parse(lang Lang, src string) (*Surface, error)` | `internal/analysis` (`parse.go`) | `api` (forwarded) | Dispatches bash/posix to `bash.ParseSurface`; errors for other dialects. |
| `var ErrParseUnsupportedLang` | `internal/analysis` (`parse.go`) | `api` (re-exported) | Sentinel for a dialect without a shell surface; match with `errors.Is`. |
| `func Parse(lang Lang, src string) (*Surface, error)` + aliases | `api` (`parse.go`) | external embedders | The public parse entry point, beside `Analyze`. |

### Surface types

| Type | Fields | Meaning |
| ---- | ------ | ------- |
| `Surface` | `Version string`; `Variant Variant`; `File string`; `Top bool`; `Reason string`; `ErrPos *Pos`; `Segments []Segment`; `Payloads []ShellPayload` | The whole parse view. `Version` is `SurfaceVersion`. `Top` marks an unparseable source; `Segments` is then empty and `Reason` explains why. |
| `Segment` | `Text string`; `Pos`, `End Pos`; `Invoked string`; `Name string`; `Binary string`; `Fields []Field`; `Redirects []RedirectOp`; **`Scope []int`** (json `scope`); **`Args []Field`** (json `args`); **`Env []Field`** (json `env`); **`Wrappers []WrapperSummary`** (json `wrappers`); **`Payloads []int`** (json `payloads`) | One simple command. `Text` is the raw source slice (wrappers included); `Invoked` is the first command word as written; `Name` is the command after the frontend's wrapper peel (`sudo rm …` → `rm`), static-only; `Binary` is `path.Base(Name)`. The bold fields are the v2 additions: the AST-derived scope path, the peeled command view and the segment's direct payload indices (see Surface Semantics). |
| `Field` | `Text string`; `Quote QuoteKind`; `Quoted bool`; `LiteralDollar bool`; `Pos`, `End Pos` | One word. `Text` has quoting removed and escapes applied, with expansions left in their written form (`$v`, `$(cmd)`, `$((x+1))`, `<(cmd)`). |
| `RedirectOp` | `Op string`; `Fd string`; `Target string`; `TargetQuote QuoteKind`; `Body string`; `Pos Pos` | One redirection. `Body` carries the here-document body for `<<`/`<<-` only. |
| `ShellPayload` | `Text string`; `Via string`; `Depth int`; **`Kind PayloadKind`** (json `kind`); **`SegmentIndex int`** (json `segmentIndex`); **`ParentIndex int`** (json `parentIndex`) | One nested-shell payload: a `-c` operand, a command-string wrapper's `-c`/`--command` value, `eval`'s joined argument list, an `env -S` split string or a `watch` operand. `Depth` 0 is a top-level segment's payload. `Kind` names the runner form; `SegmentIndex`/`ParentIndex` associate the payload with its emitting segment or containing payload (`-1` when not applicable, see below). |
| `WrapperSummary` | `Name string` (json `name`); `Options []string` (json `options`); `Args []Field` (json `args`) | One wrapper consumed by the frontend peel, outermost first in `Segment.Wrappers`. `Name` is the wrapper basename; `Options` mirrors the frontend's recorded option list (`front/bash` `Wrapper.Options`: option tokens with the literal value word after a value-taking option, `@` for a dynamic value); `Args` are the wrapper's fixed positional operands as `Field`s. |
| `PayloadKind` | `PayloadKindShellC` = `shell-c`; `PayloadKindCommandString` = `command-string`; `PayloadKindEval` = `eval`; `PayloadKindEnvS` = `env-s`; `PayloadKindWatch` = `watch` | The form that handed a payload to a nested shell; `eval` is same-shell, the other four are child-shell (see Surface Semantics). |
| `Variant` | `VariantBash`, `VariantPOSIX` | The shell dialect a `Surface` was parsed as (`bash`/`posix`). |
| `QuoteKind` | `QuoteKindNone`, `QuoteKindSingle`, `QuoteKindDouble`, `QuoteKindANSI`, `QuoteKindMixed` (string values `none`, `single`, `double`, `ansi`, `mixed`) | A word's quoting provenance. |
| `QuoteState` | `QuoteNone`, `QuoteSingle`, `QuoteDouble`, `QuoteANSIC` | The lexical context `QuoteStepper` walks. |
| `QuoteStepper` | `State() QuoteState`; `Advance(s string, i int) (next int, entered, left QuoteState)` | Byte-level quote state machine. The zero value starts outside any quote; `Advance` consumes one quoting unit (byte, `$'` opener, or escape pair) and panics only when `i` is outside `s`. |

### New-field JSON shape (abridged)

For the source `FOO=1 sudo env BAR=2 bash -c 'rm -rf /x'` (positions elided
except where illustrative; unchanged v1 fields omitted):

```json
{
  "scope": [0],
  "args": [
    { "text": "-c", "quote": "none", "pos": {"line": 1, "col": 27, "offset": 26}, "end": {"line": 1, "col": 29, "offset": 28} },
    { "text": "rm -rf /x", "quote": "single", "quoted": true, "pos": {"line": 1, "col": 30, "offset": 29}, "end": {"line": 1, "col": 41, "offset": 40} }
  ],
  "env": [
    { "text": "FOO=1", "quote": "none", "pos": {"line": 1, "col": 1, "offset": 0}, "end": {"line": 1, "col": 6, "offset": 5} },
    { "text": "BAR=2", "quote": "none", "pos": {"line": 1, "col": 16, "offset": 15}, "end": {"line": 1, "col": 21, "offset": 20} }
  ],
  "wrappers": [
    { "name": "sudo" },
    { "name": "env" }
  ],
  "payloads": [0]
}
```

and the corresponding `Surface.Payloads[0]`:

```json
{
  "text": "rm -rf /x",
  "via": "bash",
  "depth": 0,
  "kind": "shell-c",
  "segmentIndex": 0,
  "parentIndex": -1
}
```

## Invariants

- **Syntax-only.** Every surface value is a syntax projection of the parsed
  source: no expansion, alias/function resolution, working-directory lookup,
  environment read, or effect production happens anywhere in `ParseSurface`.
  The v2 fields preserve this invariant — `Args`/`Env` are quote-removed word
  text with expansions left in written form, `Scope` is an AST-position path,
  `Wrappers` is the frontend peel's own summary, and `Payloads` contain only
  statically spelled text. A dynamic operand yields no payload; the surface
  never guesses a value.
- **Alias-only `api`.** Every surface type (including `PayloadKind` and
  `WrapperSummary`) is defined once in `front/bash` and re-exported as a Go
  type alias by `internal/analysis` and `api`; every constant is copied; no
  behaviour lives in `api`. The v2 additions introduce no new method, package
  dependency or wrapper layer, and leak no `mvdan` node type — every added
  value is a plain, JSON-serialisable struct or scalar.
- **Boundary-free of the engine.** No `engine` type, effect, score or binder
  result crosses this boundary; the surface remains a document a consumer can
  persist or transport without the parser or the analyser.

## Initialization

There is none. `Parse` is a pure function from `(dialect, source)` to a
`*Surface`: it parses with the vendored `mvdan.cc/sh/v3/syntax` parser and walks
the resulting tree. It loads no knowledge base and shares no state, so it is
safe for concurrent use.

## Data Flow Across Boundary

```
  source text
      │
      ▼
  mvdan syntax tree (front/bash Parse + ParseSurface)
      │  walk simple commands, words, redirections, scope nodes,
      │  and the frontend's wrapper peel (unwrap)
      ▼
  *bash.Surface  ──alias──▶  *analysis.Surface  ──alias──▶  *api.Surface
      │                                                        │
      │  segments, fields(+quote kind), redirect ops(+body),   │
      │  scope path, peeled Args/Env/Wrappers,                ▼
      │  shell payloads(+kind, association, env -S/watch),  embedding consumer
      │  QuoteStepper
      └───────────────────────────────────────▶
```

No `engine` type, effect, score or binder result crosses this boundary. The
surface does not leak `mvdan` node types either: every value is a plain,
JSON-serialisable struct, so a consumer can persist or transport it without
depending on the parser.

## Error Propagation

- A parse failure is **not** a Go error. It folds into the top element ⊤:
  `Surface.Top` is true, `Surface.Reason` explains why, `Surface.ErrPos` carries
  the failure position when the parser reported one, and `Segments` is empty.
  This mirrors the frontend's degrade-to-⊤ rule.
- An unknown shell variant passed to `bash.ParseSurface` degrades the same way
  (`Reason: unknown shell variant "…"`).
- An unknown or non-shell dialect passed to `api.Parse` is a *caller* error:
  it returns `nil` and an error wrapping `api.ErrParseUnsupportedLang`.
- Deeply nested parentheses degrade to ⊤ (`input nesting too deep`) rather than
  exhausting the stack. The parser never panics; an internal panic is recovered
  into a ⊤ surface.

## Surface Semantics

**Segments.** One `Segment` per simple command — `syntax.CallExpr` and
`syntax.DeclClause` — in source order, including commands nested in pipelines,
`&&`/`||`, blocks, subshells, `if`/`while`/`for`/`select`/`case`, function
bodies and command/process substitutions. Substitutions are walked wherever a
word can appear: the condition words of `[[ … ]]`, the expression of `(( … ))`
and `let`, the `case` subject and item patterns, the `for`/`select` in-list
words and C-style `for` header arithmetic, parameter-expansion index, slice and
value words (`${x:-$(cmd)}`, `${x/pat/$(cmd)}`, `${x:$(cmd):1}`), assignment
subscripts and array literals (`a[$(cmd)]=v`, `arr=($(cmd))`), and redirection
targets and here-document bodies. A redirection-only command (`> file`) is a
segment with no fields; a compound statement that carries redirections emits
such a redirect-only segment after the commands inside it (see RedirectOps).
Control keywords and the `[[ … ]]` / `(( … ))` / `let` constructs are
traversed, not emitted: they invoke no program. `Segment.Text` is the raw
source slice of the command (wrappers and redirections included).

**Fields.** The words the command receives, in source order: leading
environment assignments first, then the argv words. Redirect targets are not
fields; they are `RedirectOp.Target`. A field is quote-removed and
escape-applied but never expanded; `Quote` reports the quoting kind (`Quoted`
also covers a word quoted only by backslash escapes, which has kind `none`).
`LiteralDollar` marks a `$` that arrived through a `'…'` span, a `$'…'` part or
an escape pair — the shell does not expand it. `Fields` is unchanged in v2: it
remains the raw word list of the segment (leading assignments plus argv).

**RedirectOps.** `Op` is the operator as written (`>`, `>>`, `>|`, `<`, `<>`,
`&>`, `&>>`, `>&`, `<<`, `<<-`, `<<<`); `Fd` is the file-descriptor prefix
when one was lexed (`2>`); `Target` is the target word with quoting removed
(the delimiter for `<<`/`<<-`, the delivered data for `<<<`). For a
here-document, `Body` is the body text between the command line and the
terminator **excluding the terminator line**, exactly as written (`<<-` keeps
its leading tabs; the operator signals the strip). `Body` is empty for every
other operator. A segment carries the redirections of the statement whose
command it is; a redirection attached to a compound statement (`{ …; } > file`,
a subshell, a loop, an `if`/`case`, a function definition) is not attributed to
the commands inside it, but the surface emits it as its own redirect-only
`Segment` (no `Fields`, empty `Invoked`/`Name`/`Binary`) after those commands.

**Scope path (`Segment.Scope`).** Every `Segment` carries `Scope []int`, always
non-empty with `Scope[0] == 0`. It is derived in the same AST walk that emits
the segments, independently of the lexical parser: entering exactly one of
`syntax.Subshell` (`( … )`), `syntax.CmdSubst` (`$( … )` and the backtick
form), or `syntax.ProcSubst` (`<( … )` / `>( … )`) pushes a frame and leaving
it pops the frame. A new frame receives a fresh group number from a monotonic
per-depth counter that starts at 1 (the root frame is 0) and never reuses a
number after the frame closes, so two sibling groupings at the same depth have
different paths. The depth of a segment is `len(Scope)-1`. Nodes that do not
open a shell grouping — blocks `{ …; }`, functions, loops, `if`/`case`,
pipelines, arithmetic or case-pattern parentheses — push no frame. Segments
emitted while walking a scope-opening node's body (including its word parts,
redirection targets and here-document bodies) carry the extended path. Because
the per-depth counter is global to the walk, a later grouping at a depth is
numbered after every earlier grouping at that depth: `(x=1); echo $(cmd)` gives
`x=1` `[0,1]` and `cmd` `[0,2]`. A compound statement's own redirection is
emitted as a redirect-only segment after the scope-opening node closes and
carries the enclosing path: `( echo hi ) > out` emits `echo hi` `[0,1]` and
`> out` `[0]`.

| Source | `Scope` of emitted segments (in emission order) |
| ------ | ----------------------------------------------- |
| `true; echo hi` | `true` `[0]`, `echo` `[0]` |
| `(x=1); (x=2)` | `x=1` `[0,1]`, `x=2` `[0,2]` |
| `echo $(cmd)` | `echo` `[0]`, `cmd` `[0,1]` |
| `(echo $(cmd))` | `echo` `[0,1]`, `cmd` `[0,1,1]` |
| `{ echo a; }` | `echo` `[0]` |

Because the path is AST-derived, syntax parentheses that are not groupings
(case patterns, arithmetic `( … )`) never mint a scope frame; the grouping
contract is the one a consumer needs to keep sibling subshells and command
substitutions apart (assignments inside one grouping do not leak to a sibling).

**Peeled command view (`Segment.Args`, `Segment.Env`, `Segment.Wrappers`).**
The view is derived from the same `newNormalizer(src).unwrap(args)` call that
already produces `Segment.Name`/`Binary` for a `CallExpr`; the same peel result
therefore agrees with the analysis.

- `Segment.Name`/`Segment.Binary` remain the effective peeled command name and
  its `path.Base` — the command the segment actually runs (`sudo rm …` names
  `rm`), static-only; empty when the effective word is dynamic or the peel
  consumed the whole command line.
- `Segment.Args []Field` is the **post-peel argument list**: the `Field`s of the
  words following the effective command word (`effArgs[idx+1:]` from the
  frontend peel). Leading assignments, wrapper options, wrapper fixed positional
  operands and wrapper-supplied environment assignments are removed; the
  effective command's own flags and operands (including a shell's `-c` and its
  operand) remain. The command word itself is not repeated in `Args` — its name
  is `Segment.Name`. `Args` is empty when the peel leaves no effective command.
  Field quote provenance is the same as `Fields` (`Text`, `Quote`, `Quoted`,
  `LiteralDollar`, `Pos`, `End`).
- `Segment.Env []Field` is the **bound environment** of the effective command in
  peel order: the segment's leading assignments (`CallExpr.Assigns`) first, then
  the assignments contributed by peeled wrappers (`env`, `sudo`, … — the
  frontend peel's returned `Assign` words), as `Field`s. `Text` keeps the
  `NAME=VALUE` spelling with quoting removed and escapes applied; `Quote`,
  `Quoted` and `LiteralDollar` give the word's quote provenance, so
  `LiteralDollar` supplies the per-word "unexpanded dollar" flag for an
  environment word. Assignments after the command word are arguments, not
  environment, and never appear in `Env`.
- `Segment.Wrappers []WrapperSummary` is the optional wrapper chain summary: one
  entry per wrapper the frontend peel actually consumed, outermost first, each
  with the wrapper's basename (`Name`), its recorded option list (`Options`,
  mirroring `front/bash` `Wrapper.Options`: option tokens with the literal value
  after a value-taking option and `@` for a dynamically spelled value), and the
  wrapper's fixed positional operands as `Field`s (`Args`). Empty when no
  wrapper was peeled.
- A `DeclClause` segment (`export`, `local`, `declare`, …) has `Name`/`Binary`
  equal to the declaration keyword, `Args` equal to its argument fields after
  the keyword (the assignment fields), and empty `Env`/`Wrappers`. A
  redirect-only segment has empty `Args`/`Env`/`Wrappers` (and empty
  `Name`/`Binary`). Every segment has its `Scope`.

**ShellPayloads.** `Surface.Payloads` lists every payload, outermost first in
source order, each followed by its nested descendants (pre-order), with nested
payloads included and bounded to eight levels of recursion. A payload is
surfaced only from a statically known operand (every word that contributes to
the payload text must be fully static — no expansion part); a dynamic payload
(`bash -c "$X"`) yields nothing: the surface reports syntax it can bound, never
a guess. At most one direct payload is emitted per segment.

Each `ShellPayload` carries:

- `Text` — the code the next shell level will interpret, with the quoting that
  delivered it removed (the payload's own quoting stays intact).
- `Via` — the binary name of the runner that carried it: the shell for
  `shell-c`, the wrapper name for `command-string` (`su`, `runuser`, `script`,
  `flock`), `eval` for `eval`, `env` for `env-s`, `watch` for `watch`.
- `Depth` — 0 for a payload of a top-level segment, `Depth(parent)+1` for a
  nested payload.
- `Kind` — the runner form (table below).
- `SegmentIndex` / `ParentIndex` — association: for a top-level payload emitted
  by segment `s`, `SegmentIndex == s` (an index into `Surface.Segments`) and
  `ParentIndex == -1`; for a nested payload produced by parsing payload `p`,
  `ParentIndex == p` (an index into `Surface.Payloads`) and `SegmentIndex == -1`.

`Segment.Payloads []int` lists the indices into `Surface.Payloads` of the direct
payloads the segment handed to a nested shell, in emission order. It contains
only payloads at the segment's own level (`Depth == 0` for a top-level surface);
a nested payload is reached by re-parsing its parent's `Text` (or by following
`ParentIndex`). Invariants: `i` is in `Segments[s].Payloads` iff
`Payloads[i].SegmentIndex == s` and `ParentIndex == -1`; `Payloads[j].ParentIndex
== p` implies `Depth(j) == Depth(p)+1` and `SegmentIndex == -1`.

| `Kind` constant | JSON value | Runner form | Execution context |
| --------------- | ---------- | ----------- | ----------------- |
| `PayloadKindShellC` | `shell-c` | a shell's `-c` operand (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`, `ksh93`) | child shell |
| `PayloadKindCommandString` | `command-string` | a command-string wrapper's `-c`/`--command`/`--session-command` value (`su`, `runuser`, `script`, `flock`), scanned only in the wrapper's own option prefix | child shell |
| `PayloadKindEval` | `eval` | `eval`'s argument list, joined with single spaces | **same shell** |
| `PayloadKindEnvS` | `env-s` | `env -S`/`--split-string` split string plus trailing operands (rules below) | child shell |
| `PayloadKindWatch` | `watch` | `watch`'s operand (handed to `sh -c`; rules below) | child shell |

**Child-shell vs same-shell.** A consumer derives it directly from `Kind`: a
payload of kind `eval` executes in the current shell (state changes persist like
a direct command's); every other kind — `shell-c`, `command-string`, `env-s`,
`watch` — executes in a child shell or process (state changes die with it). A
command surfaced by descending into a child-shell payload therefore has the
child-shell property relative to its caller, while one descended from an `eval`
payload does not. Leading `Segment.Env` assignments bound by the runner are the
caller's to propagate to nested segments; the surface does not copy them into
the payload text.

Payload extraction rules carried over from v1:

- a shell's `-c` operand: option words are parsed with the exec-side shell
  grammar — cluster letters are processed one by one with `c` a plain flag (so
  `-ce`/`-ec` work, but a shell never attaches the command string to the option
  — `bash -c'ls'` is the single word `-cls` and yields no payload), `-o`/`-O`
  consume an attached remainder or the next word, `--rcfile`/`--init-file`
  consume the next word, `+`-prefixed words are shell options too, `--` ends the
  options, and the payload is the first operand after all option words (`bash -c
  -- CMD`, `bash -c -e CMD`);
- the `-c`/`--command`/`--session-command` value of a command-string wrapper the
  frontend already models (`su`, `runuser`, `script`, `flock`), scanned only in
  the wrapper's own option prefix: the wrapper's fixed positional operands
  (user/file) may precede the option, but the scan stops at the first positional
  command operand or `--`, so `su postgres psql -c 'SELECT 1'` surfaces no
  payload while `su root -c 'id'` surfaces `id`;
- `eval`'s argument list, joined with single spaces.

Leading wrappers are peeled with the frontend's own wrapper model, so
`sudo env FOO=1 bash -c '…'` surfaces the `bash` payload. Positional wrapper
payloads (`su root cat …`) are not `-c` payloads and are not surfaced. When
more than one form could match, the outermost peeled wrapper's command-string
value wins, then the effective command's own form.

**`env -S`/`--split-string` payload extraction.** When the invocation reaches
`env` (basename `env`, whether as the effective command or a wrapper consumed by
the peel), scan env's own option prefix of the invocation's words (starting
after the `env` word):

- The scan ends at `--`, a lone `-`, or the first word that is neither an
  option nor an option's value — that word is the command env runs (a
  `NAME=VALUE` assignment included), so a `-S` after it belongs to the wrapped
  command, not to env.
- Value-taking options consume their value while scanning: `-u`/`--unset`,
  `-C`/`--chdir`, `-P`, `-a`/`--argv0`, `--env0-from` (separated or attached;
  long forms with `=` carry their value in the same word).
- Long options are resolved the way GNU env's `getopt_long` resolves them: an
  unambiguous prefix of a long option names that option. `--s=VALUE`,
  `--split-s VALUE` and `--split-str VALUE` are therefore the split string (no
  other env long option starts with `s`), and `--un NAME` is `--unset NAME`. A
  long spelling that names no env option (`--foo`), or more than one (`--d` is
  `--debug` or `--default-signal`; `--i` is `--ignore-environment` or
  `--ignore-signal` — real env reports it ambiguous), is not understood: the
  scan ends there and no payload is surfaced for the invocation.
- Short-option clusters decompose left-to-right: each letter is a flag; a
  value-taking letter (`S`, `u`, `C`, `P`, `a`) consumes the rest of the cluster
  as its value, or the next word when it is the last letter (so `-iS CMD` is
  `-i` plus `-S CMD`, and `-Scmd` carries `cmd`). Other letters are boolean
  flags.
- The split string is found as `-S VALUE`, `-SVALUE`, `--split-string VALUE`, or
  `--split-string=VALUE`, in any of the abbreviations above. With no split
  string in env's own prefix, no payload is surfaced. The scan stops at the
  split string: every word after its value is a trailing operand (including a
  `-`-prefixed word such as `-c`), not a further env option.

If the split string is empty or any contributing word is dynamic, no payload is
surfaced. Otherwise `Text` is the split string's performed text (the value as
env receives it, quote-removed with its own quoting intact), followed — when
words remain after the value — by one space and each trailing operand re-quoted
as one POSIX single-quoted word (interior `'` written `'\''`, the word wrapped
in `'…'`), joined with single spaces. Re-parsing `Text` therefore yields exactly
the argv env passes to the command: `env -S 'sqlite3' t.db 'DROP TABLE y'`
surfaces `sqlite3 't.db' 'DROP TABLE y'`; `env -S 'sh' -c 'npm install x'`
surfaces `sh '-c' 'npm install x'`. `Kind` is `env-s`, `Via` is `env`; it is a
child-shell payload.

**`watch` operand payload extraction.** When the invocation reaches `watch`
(basename `watch`, whether as the effective command or a wrapper consumed by
the peel), skip watch's own option prefix using the frontend's `watch` wrapper
spec: `-n`/`--interval` consume the next word as their value (attached
`--interval=…` carries it in the same word; a longer short token such as `-n5`
is treated as a flag word, matching the frontend peel and `watch(1)`'s option
scan), every other `-`-prefixed word before the operand is a flag word, and
`--` (or a lone `-`, matching the frontend peel) ends the option run. The
payload is the remaining operand words joined
with single spaces, using each word's performed (quote-removed) text. All
operand words must be static; a blank operand yields no payload. `Kind` is
`watch`, `Via` is `watch`; `watch` hands its operand to `sh -c`, so it is a
child-shell payload.

**QuoteStepper.** A byte-level state machine with four states. `Advance`
consumes one unit and returns the next index plus the states entering and
leaving it; a two-byte unit is either the `$'` opener or a backslash escape
pair, a one-byte unit with `left != entered` is a quote delimiter, and a
one-byte unit entered in `QuoteNone` is live shell syntax. The stepper is
lexical and independent of the AST; it is the model the surface's `QuoteKind`
mirrors and is exported so a consumer can classify text the AST does not retain
verbatim.

## Flawgate `shellparse` Capability Mapping

This contract is the surface a downstream shell-gate consumer (Flawgate's
`internal/shellparse`) maps onto; every capability it needs is supplied by v2:

| Flawgate `shellparse` capability | v2 field / rule that supplies it |
| -------------------------------- | -------------------------------- |
| `Commands(cmd)` — peeled command view (`Command.Name`, `Command.Args`) | `Segment.Name`/`Segment.Binary` (effective command), `Segment.Invoked` (first word as written), `Segment.Args []Field` (post-peel argument words with `Field.Text`/`Quote`/`Quoted`/`LiteralDollar`). |
| `Command.Env` + `Command.EnvUnexpanded` | `Segment.Env []Field` — leading assignments followed by wrapper-supplied assignments in peel order; `Field.Text` is the quote-removed `NAME=VALUE` word and `Field.LiteralDollar` is the per-word unexpanded-dollar flag. |
| `Command.ChildShell` | Derived from the payload kind used to reach a segment: segments reached through a `Segment.Payloads` entry whose `ShellPayload.Kind` is `shell-c`, `command-string`, `env-s` or `watch` are child-shell; a payload of kind `eval` is same-shell; top-level segments are not child-shell. |
| `ScopedSegments(cmd)` / `ScopedSegment.Path` (subshell grouping; sibling scopes distinct) | `Segment.Scope []int` — AST-derived path (`[0]` at root, a fresh group number per depth, siblings distinct). |
| `ScopedSegment.Start` / `End` byte extents | Existing `Segment.Pos`/`Segment.End` (`Offset` fields are byte offsets). |
| `CommandsLevel(cmd)` per-level payload association (`LevelCommand.Payloads`; callers recurse themselves) | `Segment.Payloads []int` → `Surface.Payloads` indices; each payload's `Kind`, `Depth`, `SegmentIndex`/`ParentIndex` associate and link nested payloads. |
| `ShellPayloads(cmd)` / `Commands` recursion into shell `-c` | `ShellPayload.Kind == "shell-c"`, `Text`, `Via` = shell binary; reached through `Segment.Payloads`. |
| `env -S` split-string payload (and its trailing operands) | `ShellPayload.Kind == "env-s"`, `Text` = split string + re-quoted trailing operands, `Via` = `env`; child-shell. |
| `watch` operand payload | `ShellPayload.Kind == "watch"`, `Text` = operand words joined, `Via` = `watch`; child-shell. |
| `eval` payload (same-shell state) | `ShellPayload.Kind == "eval"`, `Text` = joined args, `Via` = `eval`; same-shell. |
| `Fields(seg)` / `Word.HasLiteralDollar` / `QuoteStepper` | Existing v1 `Segment.Fields []Field`, `Field.Quote`/`Quoted`/`LiteralDollar`, `api.QuoteStepper`. |

## Versioning

`SurfaceVersion` (`"parse-surface/v2"`) tags the parse-surface contract and is
stamped into every non-top and top `Surface.Version`. It is independent of the
report tags (`ToolVersion` `flowsh/v3`, `SchemaVersion` `effect-ir/v2`): a
parse-surface revision never bumps the report contract and vice versa.

Bump `SurfaceVersion` when a `Surface`/`Segment`/`Field`/`RedirectOp`/
`ShellPayload`/`WrapperSummary` field or a `QuoteKind`/`QuoteState`/
`PayloadKind` value is added, removed, renamed or changes meaning, and when a
derivation rule (scope path, peeled command view, payload association or
extraction) changes. Additive fields that a consumer can ignore still bump the
tag, because the surface is consumed as a document (like the report contract)
rather than through a compatibility layer.

**v2 changes (this revision).** `SurfaceVersion` goes `parse-surface/v1` →
`parse-surface/v2`. All v1 fields keep their names and JSON tags; v2 adds:

- `Segment.Scope []int` (`scope`), `Segment.Args []Field` (`args`),
  `Segment.Env []Field` (`env`), `Segment.Wrappers []WrapperSummary`
  (`wrappers`), `Segment.Payloads []int` (`payloads`);
- `ShellPayload.Kind PayloadKind` (`kind`), `ShellPayload.SegmentIndex`
  (`segmentIndex`), `ShellPayload.ParentIndex` (`parentIndex`);
- types `PayloadKind` and `WrapperSummary`;
- constants `PayloadKindShellC`, `PayloadKindCommandString`, `PayloadKindEval`,
  `PayloadKindEnvS`, `PayloadKindWatch`;
- `env -S`/`--split-string` and `watch` payload extraction, and `Via` naming
  the runner binary for every kind.

## Breaking Change Checklist

If you change… | you MUST also update…
--- | ---
A surface type's field set or JSON tag (`Surface`, `Segment`, `Field`, `RedirectOp`, `ShellPayload`, `WrapperSummary`) | `front/bash/testdata/surface.golden.json`, this contract, `SurfaceVersion`, and `docs/embedding.md` (`Exported surface` table and the parse-surface section)
A `QuoteKind`/`QuoteState` value | the surface encoder/decoder (`front/bash/surface.go`), this contract, `SurfaceVersion`, and `front/bash/testdata/surface.golden.json`
A `PayloadKind` value or the child-shell/same-shell classification | the surface encoder (`front/bash/surface.go`), this contract, `SurfaceVersion`, `front/bash/testdata/surface.golden.json`, and `docs/embedding.md`
The set of dialects `Parse` accepts | `api.Parse`, `ErrParseUnsupportedLang`, this contract, and `docs/embedding.md`
The wrapper peel the surface uses for `Segment.Name`/`Binary`, `Args`, `Env` or `Wrappers` | the [`bash` frontend](../domains/bash-frontend/README.md) wrapper model, this contract, `SurfaceVersion`, `front/bash/testdata/surface.golden.json`, and `docs/embedding.md`
The scope-path derivation (`Segment.Scope`) | this contract, `SurfaceVersion`, `front/bash/testdata/surface.golden.json`, and `docs/embedding.md`
The payload extraction rules (shell `-c`, command-string wrapper, `eval`, `env -S`, `watch`) or payload association | this contract, the payload tests, `SurfaceVersion`, `front/bash/testdata/surface.golden.json`, and `docs/embedding.md`
`SurfaceVersion` | this contract, `docs/embedding.md` (versioning table), and every golden fixture carrying the version (`front/bash/testdata/surface.golden.json`)

**For the `parse-surface/v2` revision** the checklist is satisfied as follows:

- `SurfaceVersion` is bumped `parse-surface/v1` → `parse-surface/v2` in this
  contract and must be bumped in `front/bash/surface.go` (`SurfaceVersion`);
- `front/bash/testdata/surface.golden.json` must be regenerated with
  `"version": "parse-surface/v2"` and the new fields when the `front/bash`
  implementation lands (this revision changes no production code);
- `docs/embedding.md` is updated: the parse-surface section documents the new
  fields/kinds, the `Exported surface` table lists `PayloadKind` and
  `WrapperSummary` plus the `PayloadKind*` constants, and the versioning table
  shows `parse-surface/v2`;
- `api` re-exports the new types/constants as aliases/copies with no behaviour
  added ([ADR-0023](../decisions/0023-parse-surface-v2-peeled-scope-payloads.md)).

## Related Specs

- [Analysis Facade](../domains/analysis-report.md) — the composition facade the surface is re-exported through
- [bash Frontend](../domains/bash-frontend/README.md) — the parser and wrapper model the surface uses
- [Command Wrappers](../domains/bash-frontend/wrappers.md) — the wrapper inventory, peel rules and command-string wrappers the peeled view and payload kinds project
- [ADR-0021](../decisions/0021-public-parse-surface.md) — why a public parse surface exists
- [ADR-0023](../decisions/0023-parse-surface-v2-peeled-scope-payloads.md) — why v2 adds the peeled command view, scope path, payload kinds/association and `env -S`/`watch` extraction
- [ADR-0010](../decisions/0010-public-embedding-api.md) — the alias/forwarding embedding contract
- [Report Contract](report-json.md) — the sibling `flowsh/vN` contract
