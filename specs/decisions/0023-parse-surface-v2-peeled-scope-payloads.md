# ADR-0023: Parse surface v2 — peeled command view, scope path and typed payloads

## Status

Accepted

Extends [ADR-0021](./0021-public-parse-surface.md) and keeps
[ADR-0010](./0010-public-embedding-api.md)'s alias/forwarding model: the parse
surface stays a public syntax projection defined in `front/bash`, re-exported by
`internal/analysis` and aliased by `api`; this decision grows it to
`parse-surface/v2`.

## Context

[ADR-0021](./0021-public-parse-surface.md) published the first public parse
surface (`parse-surface/v1`): segments with raw fields and quote provenance,
redirect operators with here-document bodies, a flat list of nested-shell
payloads, and the `QuoteStepper`. It deliberately left four facts to consumers.

A downstream shell-gate consumer (Flawgate's `internal/shellparse`) that wants
to replace its own byte-level shell splitter with the frontend's parse surface
needs exactly those facts:

1. **Peeled command view.** `v1` exposes `Segment.Name`/`Binary` after the
   frontend wrapper peel, but `Segment.Fields` is still the raw word list
   (leading assignments and wrapper prefixes included). A consumer cannot see
   the effective command's post-peel arguments, the environment bound to it
   (direct assignments plus assignments a wrapper such as `env`/`sudo`
   supplied), or which wrappers were peeled — nor the quote provenance of those
   argument and environment words (e.g. whether an environment word carries a
   literal, non-expanding `$`).
2. **Subshell / command-substitution scope path.** A segment inside `( … )` or
   `$( … )` must be distinguishable from a sibling grouping, because a shell
   assignment inside one grouping does not leak to the other. The consumer's
   `ScopedSegments.Path` numbers open groupings per depth for exactly this.
3. **Segment-to-payload association and payload kind.** `Surface.Payloads` is a
   flat list with `Text`, `Via` and `Depth`. It does not say which segment
   handed a payload on, nor what kind of runner produced it. Without the kind a
   consumer cannot distinguish code a **child shell** executes (`sh -c`, a
   command-string wrapper, `env -S`, `watch`) from code the **current shell**
   executes (`eval`) — which matters because shell-state changes persist only
   for the same-shell form. A level-by-level walk also needs each segment's
   direct payloads and the parent link of nested payloads.
4. **`env -S` and `watch` payloads.** ADR-0021 recorded as a known limit that
   payload extraction did not model `env -S`; `watch` was not modelled either.
   Both execute shell code: `env -S`/`--split-string` splits its value (with
   quoting) into words and appends trailing operands before running the
   command, and `watch` hands its operand to `sh -c`. Leaving them unextracted
   would keep a consumer blind to commands those runners execute.

The question is how to add these facts while holding two invariants already
fixed by ADR-0021: the surface stays a **syntax-only** view (no expansion,
resolution, environment read or effects), and `api` stays **alias-only** (every
type is a type alias, every constant a copy, every function a forwarder; the
single definition lives in `front/bash`). The change also needs an explicit
surface-version decision because the contract is consumed as a document.

## Decision

Extend the parse surface to **`parse-surface/v2`** (`SurfaceVersion =
"parse-surface/v2"`). The change is additive: every v1 field keeps its name and
JSON tag, and the new facts are new fields, two new types and five new
constants. The full interface, JSON shape, semantics and breaking-change rules
are in [`specs/contracts/parse.md`](../contracts/parse.md);
[`docs/embedding.md`](../../docs/embedding.md) documents the exported symbols
and version table.

- **Peeled command view.** On `Segment`, add:
  - `Args []Field` — the post-peel argument words following the effective
    command word (`effArgs[idx+1:]` from the frontend's
    `newNormalizer(src).unwrap` peel). Leading assignments, wrapper options,
    wrapper fixed positional operands and wrapper-supplied assignments are
    removed; the command's own flags and operands remain. The command word is
    not repeated (`Segment.Name`/`Binary` already name it).
  - `Env []Field` — the environment bound to the effective command in peel
    order: the segment's leading assignments first, then the assignments
    supplied by peeled wrappers, as `Field`s with quote provenance
    (`LiteralDollar` is the per-word unexpanded-dollar flag).
  - `Wrappers []WrapperSummary` — the optional outer-to-inner wrapper chain
    summary (`Name`, recorded `Options`, fixed positional `Args` as `Field`s),
    derived from the same frontend peel that produces `Name`/`Binary`.
  Add the `WrapperSummary` type. `Segment.Name`/`Binary` keep their meaning and
  all four values derive from the same `unwrap` result, so the peeled view
  cannot disagree with the analysis.
- **Scope path.** Add `Segment.Scope []int`: always non-empty with
  `Scope[0] == 0`; derived during the same AST walk by pushing a frame on
  exactly `syntax.Subshell`, `syntax.CmdSubst` and `syntax.ProcSubst` and
  popping on exit. A fresh group number is minted from a monotonic per-depth
  counter (starting at 1) and never reused, so sibling groupings get distinct
  paths. Because it is AST-derived, syntax parentheses that are not groupings
  (case patterns, arithmetic) never mint a scope frame.
- **Payload kinds, association and nesting.** Add:
  - `PayloadKind` (a string type) with constants `PayloadKindShellC`
    (`"shell-c"`), `PayloadKindCommandString` (`"command-string"`),
    `PayloadKindEval` (`"eval"`), `PayloadKindEnvS` (`"env-s"`) and
    `PayloadKindWatch` (`"watch"`).
  - `ShellPayload.Kind PayloadKind`, `ShellPayload.SegmentIndex int` (index
    into `Surface.Segments`, `-1` for a nested payload) and
    `ShellPayload.ParentIndex int` (index into `Surface.Payloads`, `-1` for a
    top-level payload).
  - `Segment.Payloads []int` — indices into `Surface.Payloads` of the direct
    payloads the segment handed to a nested shell. `Surface.Payloads` stays the
    flat pre-order list (`Depth`, `Via`, `Text` unchanged); nested payloads are
    linked to their containing payload by `ParentIndex`.
  - Child-shell vs same-shell is derived from `Kind`: only `eval` runs in the
    current shell (`eval` executes in the invoking shell); `shell-c`,
    `command-string`, `env-s` and `watch` run in a child shell. No redundant
    boolean is added.
- **`env -S` and `watch` extraction.** Define payload extraction for both, from
  statically known operands only:
  - `env -S`/`--split-string` is found in `env`'s own option prefix (scan stops
    at `--`, a lone `-`, or the first operand, including a `NAME=VALUE`
    assignment); value-taking options and short-option clusters are honoured.
    Its `Text` is the split-string value plus every trailing operand, each
    re-quoted as one POSIX single-quoted word and joined with single spaces, so
    re-parsing reproduces the argv env runs. `Kind` is `env-s`, `Via` is `env`.
  - `watch`'s own option prefix is skipped (`-n`/`--interval` take a value;
    other options are flags; `--` ends options); its operand words are joined
    with single spaces. `Kind` is `watch`, `Via` is `watch`.
- **Version bump.** `SurfaceVersion` goes `parse-surface/v1` →
  `parse-surface/v2`. The tag is independent of `ToolVersion` and
  `SchemaVersion`, so only parse-surface consumers re-check.
- **Invariants restated.** The surface stays syntax-only: the new fields are
  syntax projections of the parsed source (quote-removed word text with
  expansions left written, an AST scope path, the frontend peel's own wrapper
  summary, and statically spelled payload text). No expansion, alias/function
  resolution, environment read or effect production is introduced, and a
  dynamic operand still yields no payload. `api` stays alias-only: the new
  types stay defined in `front/bash` and are aliased by `internal/analysis` and
  `api`, the new constants are copied, no method or behaviour is added, no
  `mvdan` node type leaks, and every added value is a plain JSON-serialisable
  struct or scalar.

## Consequences

- Positive: a gating consumer can retire its own shell splitter. Commands
  `Args`/`Env`/`ChildShell`, `ScopedSegments.Path`, per-level payload
  association and `env -S`/`watch` payloads are all supplied by the frontend's
  own tree and peel, so quote and wrapper semantics cannot drift from analysis.
- Positive: sibling-subshell isolation is available directly (`Scope`), and
  same-shell (`eval`) vs child-shell execution follows from `Kind` without a
  consumer re-deriving runner semantics.
- Positive: payloads remain a flat, transportable document; the additive
  association indices (`Segment.Payloads`, `SegmentIndex`, `ParentIndex`) keep
  existing flat consumers working while enabling level-by-level traversal.
- Positive: the change is versioned independently (`parse-surface/v2`) and
  documented in the contract and embedding guide; v1 fields are unchanged.
- Negative: v2 is a breaking tag bump for a document consumer. Every golden
  fixture carrying the version
  (`front/bash/testdata/surface.golden.json`) and the embedding documentation
  must be updated; consumers must re-check their integration.
- Negative: the surface grows further and constrains `front/bash` refactoring —
  `Segment`, `ShellPayload`, `unwrap`, the wrapper model and payload extraction
  now carry an external contract.
- Negative: `env -S` and `watch` add runner-specific option grammars to the
  surface that must track the frontend's wrapper model. Dynamic operands still
  yield no payload, so a consumer must fail closed on a dynamic split string or
  watch command rather than expect a bounded payload.
- Negative: `Scope` is AST-derived, not byte-lexical, so it can differ from a
  byte-level grouping walk on edge constructs the parser treats specially. That
  is intended — the AST is the parser's own grouping — but a migration test
  should pin the equivalence on the consumer's corpus.

## Alternatives Considered

- **Keep v1 and let each consumer derive the peeled view, scope and payload
  kinds itself.** Rejected: it re-implements the frontend's wrapper peel and
  quote provenance in every consumer — the exact duplication and drift
  ADR-0021 set out to remove.
- **Add the fields without bumping `SurfaceVersion`.** Rejected: the surface is
  consumed as a document; the contract's rule is that any added field or
  changed derivation bumps the tag, and additive fields are still a shape
  change a pinned consumer should re-check.
- **Expose the normalized `bash.Program` or the `mvdan` AST to supply scope and
  peel.** Rejected for the same reasons as in ADR-0021: the normalized AST is an
  analysis artefact with taint/dir metadata, and the `mvdan` tree leaks a
  third-party dependency and gives no quote-kind abstraction.
- **Track scope lexically like `ScopedSegments` instead of from the AST.**
  Rejected: the surface is built from the parsed tree; a parallel lexical
  paren walk would duplicate parsing and could disagree with the tree on case
  patterns and arithmetic. Pushing frames only on `Subshell`/`CmdSubst`/
  `ProcSubst` gives the same isolation contract from one source of truth.
- **Replace the flat `Surface.Payloads` with a tree nested under segments.**
  Rejected: it breaks the v1 flat-document shape. Additive indices and a parent
  index preserve both the flat list and level-by-level traversal.
- **Add an explicit `ChildShell bool` to `ShellPayload` or `Segment`.**
  Rejected: it is derivable from `PayloadKind` (only `eval` is same-shell), so
  a stored boolean would be redundant state that can disagree with `Kind`.
- **Publish `env -S`/`watch` through a separate helper or package.** Rejected:
  the parse surface is one document and `api` adds no behaviour; the extraction
  belongs in `front/bash` beside the existing payload rules.
- **Do nothing; record `env -S`/`watch` as permanently out of scope.** Rejected:
  both are shell-code runners a gate must see; the extraction rules are small
  and static-only, matching the existing payload invariant.

## Related Specs

- [Parse Surface Contract](../contracts/parse.md) — the v2 interface, semantics, mapping table and breaking-change rules
- [ADR-0021: Public parse surface](./0021-public-parse-surface.md) — the v1 decision this ADR extends
- [ADR-0010: Public embedding API](./0010-public-embedding-api.md) — the alias/forwarding model
- [bash Frontend](../domains/bash-frontend/README.md) — the parser and wrapper model the surface projects
- [Command Wrappers](../domains/bash-frontend/wrappers.md) — wrapper peel and command-string wrappers
- [Analysis Facade](../domains/analysis-report.md) — the re-exporting facade
- [Embedding guide](../../docs/embedding.md) — the public consumer documentation updated with v2
