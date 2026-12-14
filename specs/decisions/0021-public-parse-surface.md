# ADR-0021: Public parse surface beside the analysis report

## Status

Accepted

Extends [ADR-0010](./0010-public-embedding-api.md): `api` remains a thin
alias/forwarding layer, and the parse surface is a second, additive public
value surface beside the report.

## Context

`api` exposes the analyse → `Report` operation: effects, scoring, the why-trace
and the per-command resolution. That answers "what does this command do?" but
not "what is this command line made of?". An embedding consumer that must
inspect the syntax itself — which words a segment received, whether a word was
quoted, which redirection operator carried a here-document and what its body
was, whether a shell invocation hides a `-c` payload — currently has to
re-implement a shell splitter of its own. A byte-level splitter is easy to get
wrong (quotes, `$'…'` ANSI-C words, escape pairs, redirection adjacency,
heredoc bodies) and drifts from the frontend's own understanding of the same
text.

The repository already owns both halves of the answer: `front/bash` parses with
`mvdan.cc/sh/v3/syntax` into a position-preserving tree, and its normalizer
knows the wrapper peel (`sudo`, `env`, `timeout`, `xargs`, …). What is missing
is a small, stable, serialisable projection of that tree that an external
module may import without importing `internal/` and without depending on the
`mvdan` node types.

The question is therefore: *should the syntax the frontend sees be a public
surface, and if so in what shape and under what version?*

## Decision

Publish a **parse surface** beside the analysis report:

- `api.Parse(lang, src) (*api.Surface, error)` is the entry point, sitting next
  to `api.Analyze`. It accepts `LangBash` and `LangPOSIX`; for any other
  dialect it returns `ErrParseUnsupportedLang`, because PowerShell and
  JavaScript have no shell surface.
- The surface covers the five facts a consumer needs: **segments** (the simple
  commands, with their raw text), **fields with quote provenance** (quote kind,
  `Quoted`, `LiteralDollar`), **redirect operators with bodies** (including the
  here-document body), **shell payloads** (`sh -c`, command-string wrapper
  `-c`, `eval`, nested), and a **`QuoteStepper`** byte-level state machine for
  text the AST does not retain verbatim.
- The surface is implemented in `front/bash` (`surface.go`) over the `mvdan`
  tree plus the existing wrapper model, re-exported as aliases by
  `internal/analysis` (`parse.go`), and aliased/forwarded by `api`
  (`parse.go`) — so `api` stays behaviourless and the single definition of
  every type lives in the frontend.
- The surface is **versioned independently**: `SurfaceVersion =
  "parse-surface/v1"` is stamped into `Surface.Version`, orthogonal to
  `ToolVersion` (`flowsh/v3`) and `SchemaVersion` (`effect-ir/v2`).
- The surface **degrades to ⊤** on a parse failure (never panics, never returns
  an error for bad shell input), like every other frontend boundary.
- The surface leaks **no `mvdan` type**: every value is a plain JSON-serialisable
  struct, so a consumer can persist or transport it without the parser as a
  dependency.

The full interface, semantics and breaking-change rules are in
[`specs/contracts/parse.md`](../contracts/parse.md).

## Consequences

- Positive: a consumer gets the frontend's own quote-aware view instead of
  re-implementing a shell splitter that can drift from it.
- Positive: the alias chain keeps one definition of every type; there is no
  parallel public model to synchronise, and the surface cannot disagree with
  `front/bash` about what a word or redirection is.
- Positive: the surface is a document with its own tag, so a parse-surface
  change cannot silently break report consumers and vice versa.
- Positive: the surface is cheap and pure — no knowledge base, no effects, no
  I/O — so it is safe to call concurrently and in a policy-free context.
- Negative: the alias gives no encapsulation barrier. Reshaping `bash.Surface`
  or its member types *is* a public API change; discipline and the version tag
  hold the contract, not the type system (the same trade-off ADR-0010 records
  for the report).
- Negative: the surface is shell-only. A consumer wanting a comparable
  PowerShell or JavaScript syntax view has to wait for a separate decision; the
  error sentinel makes that boundary explicit rather than silently empty.
- Negative: payload extraction reports only statically bound `-c`/`eval`
  operands and does not model positional wrapper payloads or `env -S`; the
  contract documents that limit so it is not mistaken for completeness.
- Negative: growing the surface constrains `front/bash` refactoring, because
  its syntax types now carry an external contract.

## Alternatives Considered

- **Expose the normalized `bash.Program`.** Rejected: the normalized AST is an
  analysis artefact — it unwraps wrappers from the words, drops the raw segment
  text, attaches analysis metadata (`Taint`, `Dir`, `Root`) and exists to feed
  the interpreter, not a consumer. It is unstable by design and would freeze
  the interpreter's internals.
- **Export the `mvdan` syntax tree directly.** Rejected: it leaks a third-party
  dependency and its version into the public API, gives no quote-kind
  abstraction (a consumer would re-derive quoting from node types), and makes
  every `mvdan` upgrade a breaking public change.
- **Write a standalone byte-level splitter in `api` (the shape other tools
  use).** Rejected: it duplicates parsing that already exists, drifts from the
  frontend's tree on the hard cases (quotes, ANSI-C words, escapes, heredocs),
  and would put real behaviour in the alias-only package.
- **Do nothing; let consumers parse for themselves.** Rejected: it is the
  status quo problem — duplicated, drifting splitters — and the frontend
  already holds the exact information needed.
- **A separate module for the parse surface.** Rejected: the single-module
  decision ([ADR-0008](./0008-single-go-module.md)) holds; the alias chain
  inside one module is enough.

## Related Specs

- [Parse Surface Contract](../contracts/parse.md) — the interface and semantics this decision creates
- [ADR-0010: Public embedding API](./0010-public-embedding-api.md) — the alias/forwarding model the parse surface follows
- [bash Frontend](../domains/bash-frontend/README.md) — the parser and wrapper model the surface projects
- [Analysis Facade](../domains/analysis-report.md) — the re-exporting facade
- [ADR-0008: Single Go Module](./0008-single-go-module.md) — the module the surface lives in
