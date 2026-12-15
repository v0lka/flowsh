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
| `type Surface`, `type Variant`, `type Segment`, `type Field`, `type RedirectOp`, `type ShellPayload`, `type QuoteKind`, `type QuoteState`, `type QuoteStepper` | `front/bash` (`surface.go`) | `internal/analysis` (aliased), `api` (aliased) | The surface value types and the byte-level quote tracker. |
| `const SurfaceVersion = "parse-surface/v1"` | `front/bash` (`surface.go`) | `internal/analysis`, `api`, CI | Tags the surface contract; stamped into `Surface.Version`. |
| `func Parse(lang Lang, src string) (*Surface, error)` | `internal/analysis` (`parse.go`) | `api` (forwarded) | Dispatches bash/posix to `bash.ParseSurface`; errors for other dialects. |
| `var ErrParseUnsupportedLang` | `internal/analysis` (`parse.go`) | `api` (re-exported) | Sentinel for a dialect without a shell surface; match with `errors.Is`. |
| `func Parse(lang Lang, src string) (*Surface, error)` + aliases | `api` (`parse.go`) | external embedders | The public parse entry point, beside `Analyze`. |

### Surface types

| Type | Fields | Meaning |
| ---- | ------ | ------- |
| `Surface` | `Version string`; `Variant Variant`; `File string`; `Top bool`; `Reason string`; `ErrPos *Pos`; `Segments []Segment`; `Payloads []ShellPayload` | The whole parse view. `Version` is `SurfaceVersion`. `Top` marks an unparseable source; `Segments` is then empty and `Reason` explains why. |
| `Segment` | `Text string`; `Pos`, `End Pos`; `Invoked string`; `Name string`; `Binary string`; `Fields []Field`; `Redirects []RedirectOp` | One simple command. `Text` is the raw source slice (wrappers included); `Invoked` is the first command word as written; `Name` is the command after the frontend's wrapper peel (`sudo rm …` → `rm`), static-only; `Binary` is `path.Base(Name)`. |
| `Field` | `Text string`; `Quote QuoteKind`; `Quoted bool`; `LiteralDollar bool`; `Pos`, `End Pos` | One word. `Text` has quoting removed and escapes applied, with expansions left in their written form (`$v`, `$(cmd)`, `$((x+1))`, `<(cmd)`). |
| `RedirectOp` | `Op string`; `Fd string`; `Target string`; `TargetQuote QuoteKind`; `Body string`; `Pos Pos` | One redirection. `Body` carries the here-document body for `<<`/`<<-` only. |
| `ShellPayload` | `Text string`; `Via string`; `Depth int` | One nested-shell payload: a `-c` operand, a command-string wrapper's `-c`/`--command` value, or `eval`'s joined argument list. `Depth` 0 is a top-level segment's payload. |
| `Variant` | `VariantBash`, `VariantPOSIX` | The shell dialect a `Surface` was parsed as (`bash`/`posix`). |
| `QuoteKind` | `QuoteKindNone`, `QuoteKindSingle`, `QuoteKindDouble`, `QuoteKindANSI`, `QuoteKindMixed` (string values `none`, `single`, `double`, `ansi`, `mixed`) | A word's quoting provenance. |
| `QuoteState` | `QuoteNone`, `QuoteSingle`, `QuoteDouble`, `QuoteANSIC` | The lexical context `QuoteStepper` walks. |
| `QuoteStepper` | `State() QuoteState`; `Advance(s string, i int) (next int, entered, left QuoteState)` | Byte-level quote state machine. The zero value starts outside any quote; `Advance` consumes one quoting unit (byte, `$'` opener, or escape pair) and panics only when `i` is outside `s`. |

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
      │  walk simple commands, words, redirections
      ▼
  *bash.Surface  ──alias──▶  *analysis.Surface  ──alias──▶  *api.Surface
      │                                                        │
      │  segments, fields(+quote kind), redirect ops(+body),   │
      │  shell payloads, QuoteStepper                          ▼
      └───────────────────────────────────────▶  embedding consumer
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
an escape pair — the shell does not expand it.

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

**ShellPayloads.** `Surface.Payloads` lists every payload, outermost first,
with nested payloads included and bounded to eight levels of recursion. A
payload is surfaced only from a statically known operand:

- a shell's `-c` operand (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`, `ksh93` —
  the same set the analysis walks as shell programs). Option words are parsed
  with the exec-side shell grammar: cluster letters are processed one by one
  with `c` a plain flag (so `-ce`/`-ec` work, but a shell never attaches the
  command string to the option — `bash -c'ls'` is the single word `-cls` and
  yields no payload), `-o`/`-O` consume an attached remainder or the next word,
  `--rcfile`/`--init-file` consume the next word, `+`-prefixed words are shell
  options too, `--` ends the options, and the payload is the first operand
  after all option words (`bash -c -- CMD`, `bash -c -e CMD`);
- the `-c`/`--command`/`--session-command` value of a command-string wrapper
  the frontend already models (`su`, `runuser`, `script`, `flock`), scanned
  only in the wrapper's own option prefix: the wrapper's fixed positional
  operands (user/file) may precede the option, but the scan stops at the first
  positional command operand or `--`, so `su postgres psql -c 'SELECT 1'`
  surfaces no payload while `su root -c 'id'` surfaces `id`;
- `eval`'s argument list, joined with single spaces.

Leading wrappers are peeled with the frontend's own wrapper model, so
`sudo env FOO=1 bash -c '…'` surfaces the `bash` payload. A dynamic payload
(`bash -c "$X"`) yields nothing: the surface reports syntax it can bound, never
a guess. Positional wrapper payloads (`su root cat …`) are not `-c` payloads
and are not surfaced.

**QuoteStepper.** A byte-level state machine with four states. `Advance`
consumes one unit and returns the next index plus the states entering and
leaving it; a two-byte unit is either the `$'` opener or a backslash escape
pair, a one-byte unit with `left != entered` is a quote delimiter, and a
one-byte unit entered in `QuoteNone` is live shell syntax. The stepper is
lexical and independent of the AST; it is the model the surface's `QuoteKind`
mirrors and is exported so a consumer can classify text the AST does not retain
verbatim.

## Versioning

`SurfaceVersion` (`"parse-surface/v1"`) tags the parse-surface contract and is
stamped into every non-top and top `Surface.Version`. It is independent of the
report tags (`ToolVersion` `flowsh/v3`, `SchemaVersion` `effect-ir/v2`): a
parse-surface revision never bumps the report contract and vice versa.

Bump `SurfaceVersion` when a `Surface`/`Segment`/`Field`/`RedirectOp`/
`ShellPayload` field or a `QuoteKind`/`QuoteState` value is added, removed,
renamed or changes meaning. Additive fields that a consumer can ignore still
bump the tag, because the surface is consumed as a document (like the report
contract) rather than through a compatibility layer.

## Breaking Change Checklist

If you change… | you MUST also update…
--- | ---
A surface type's field set or JSON tag | `front/bash/testdata/surface.golden.json`, this contract, and `SurfaceVersion`
A `QuoteKind`/`QuoteState` value | the surface encoder/decoder (`surface.go`), this contract, and `SurfaceVersion`
The set of dialects `Parse` accepts | `api.Parse`, `ErrParseUnsupportedLang`, this contract, and `docs/embedding.md`
The wrapper peel the surface uses for `Segment.Name` | the [`bash` frontend](../domains/bash-frontend/README.md) wrapper model and this contract
The payload extraction rules | this contract, the payload tests, and `docs/embedding.md`
`SurfaceVersion` | this contract and every golden fixture carrying the version

## Related Specs

- [Analysis Facade](../domains/analysis-report.md) — the composition facade the surface is re-exported through
- [bash Frontend](../domains/bash-frontend/README.md) — the parser and wrapper model the surface uses
- [ADR-0021](../decisions/0021-public-parse-surface.md) — why a public parse surface exists
- [ADR-0010](../decisions/0010-public-embedding-api.md) — the alias/forwarding embedding contract
- [Report Contract](report-json.md) — the sibling `flowsh/vN` contract
