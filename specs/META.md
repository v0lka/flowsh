# Specification System

This document defines the format, rules, and procedures for creating and maintaining project specifications. It is the source of truth for how specs are structured.

## Purpose

Specifications provide AI coding agents with deterministic context about system behavior, interfaces, and architectural decisions. They enable agents to make safe, informed changes without extensive codebase exploration.

## Principles

1. **Self-standing documents** — specs are NOT generated from code. They describe intended behavior; a discrepancy between spec and code indicates a bug (in the code or the spec — determine by context).
2. **Agent-optimized** — predictable structure, explicit cross-references, no filler prose. Every section has a purpose.
3. **Living documents** — updated after code changes that alter documented behavior. Never silently drifting.
4. **Domain-based** — organized by conceptual domains, NOT by file/directory structure.
5. **Contracts are first-class** — cross-boundary interfaces deserve their own documents.

## File Organization

The tree below is the concrete structure for flowsh (`github.com/v0lka/flowsh`). It covers the frozen core (`engine`), the knowledge base, command binding, the frontends (`bash-frontend`, `powershell-frontend`, `javascript-frontend`), the analysis facade, and the CLI.

```
specs/
├── META.md                         this file
├── INDEX.md                        navigation: task -> spec file(s)
├── WORKFLOW.md                     reference guide for spec system usage
│
├── architecture/                   system-level (layers, flows, conservatism)
│   ├── layers.md                   layer hierarchy, one-way import rules, the resolver seam
│   ├── data-flow.md                the end-to-end analysis pipeline
│   └── conservatism.md             what each layer does when it cannot bound an input (⊤)
│
├── domains/                        by concept (NOT by file structure)
│   ├── engine/                     core: the frozen effect IR (engine package)
│   │   ├── README.md               domain overview (entry point)
│   │   ├── effect-ir.md            Effect / EffectKind / EffectMode / Report detail
│   │   ├── lattices.md             Certainty, Destructiveness, Scope, Taint, Breadth, ...
│   │   └── scoring.md              Score composition, exfil detection, why-traces
│   ├── knowledge-base.md           the effect knowledge base (kb package)
│   ├── binding.md                  bind: resolution chain + flag/operand binding
│   ├── bash-frontend/              the bash frontend (front/bash)
│   │   ├── README.md               bash frontend overview
│   │   ├── parse-normalize.md      parse + normalize detail
│   │   ├── wrappers.md             the wrapper inventory + peel rules
│   │   └── abstract-exec.md        abstract execution detail
│   ├── bun-cli.md                 Bun CLI dispatch and command matrix
│   ├── javascript-bun.md           Bun API acceptance matrix and shell composition
│   ├── javascript-filesystem.md    filesystem API acceptance matrix (front/js + kb JS models)
│   ├── javascript-frontend.md      bounded JavaScript values/control flow (front/js)
│   ├── powershell-frontend.md      the PowerShell frontend (front/ps)
│   ├── analysis-report.md          composition facade + report + corpus harness
│   ├── policy.md                   configurable report decisions
│   └── cli.md                      the CLI (cmd/flowsh)
│
├── contracts/                      interfaces between layers
│   ├── frontend-engine.md          frontends -> engine boundary
│   ├── bind-kb.md                  bind <-> kb boundary
│   ├── exec-resolver.md            front/bash <-> caller resolver seam
│   └── report-json.md              analyzer <-> CLI/CI JSON report boundary
│
└── decisions/                      Architecture Decision Records
    ├── _template.md                ADR template
    ├── 0001-frozen-effect-ir.md
    ├── 0002-one-way-dependency.md
    ├── 0003-conservative-top.md
    ├── 0004-embedded-versioned-kb.md
    ├── 0005-two-separate-frontends.md
    ├── 0006-bounded-abstract-execution.md
    ├── 0007-lattice-based-effect-model.md
    ├── 0008-single-go-module.md
    ├── 0009-rename-identity-to-flowsh.md
    ├── 0010-public-embedding-api.md
    ├── 0011-ci-tolerant-load-budget.md
    ├── 0012-race-advisory-parse-budget.md
    ├── 0013-windows-clock-tick-parse-budget.md
    ├── 0014-ps-abstract-state.md
    ├── 0015-per-host-latency-reference.md
    ├── 0016-kb-load-budget-release-headroom.md
    ├── 0017-report-policy-package.md
    ├── 0018-javascript-semantic-kernel.md
    ├── 0019-determinism-gate-parse-budget-trip.md
    ├── 0020-javascript-filesystem-models.md
    ├── 0021-public-parse-surface.md
    ├── 0022-parse-budget-trip-tolerant-tests.md
    ├── 0023-parse-surface-v2-peeled-scope-payloads.md
    ├── 0024-abandoned-parse-ledger.md
    ├── 0025-bun-javascript-models.md
    ├── 0026-bun-shell-composition.md
    ├── 0027-bun-cli-effects.md
    └── 0028-ps-bun-handler.md
```

Specs are organized by domain, never by this layout. The mapping of a domain to the source packages it documents is:

| Domain spec | Source packages |
| ----------- | --------------- |
| `domains/engine/` | `engine/` |
| `domains/knowledge-base.md` | `kb/` (including `kb/data/*.yaml`) |
| `domains/binding.md` | `bind/` |
| `domains/bash-frontend/` | `front/bash/` |
| `domains/powershell-frontend.md` | `front/ps/` |
| `domains/javascript-frontend.md` | `front/js/` |
| `domains/bun-cli.md` | `front/bash/bun_cli.go`, `front/bash/builtins.go` |
| `domains/javascript-bun.md` | `front/js/`, `bind/js*.go`, `kb/js*.go`, `kb/data/js-bun.yaml`, `internal/analysis/javascript_bun.go` |
| `domains/javascript-filesystem.md` | `front/js/`, `bind/js*.go`, `kb/js*.go`, `kb/data/js-filesystem.yaml`, `kb/data/js-path.yaml` |
| `domains/analysis-report.md` | `internal/analysis/`, `internal/corpus/`, `api/` |
| `domains/policy.md` | `policy/` |
| `domains/cli.md` | `cmd/flowsh/` |

## Naming Conventions

- Files: `kebab-case.md`
- Directories within `domains/`: created when a domain requires multiple files
- `README.md` inside a domain directory: overview and entry point for that domain
- `_template.md` prefix: template files (not actual specs)
- ADR files: `NNNN-kebab-case-slug.md` (four-digit number, kebab-case slug)

## Document Formats

### Domain README (`domains/*/README.md` or `domains/*.md`)

Required sections in order:

```markdown
# [Domain Name]

## Purpose

1-3 sentences. What this domain does in the system.

## Key Files

- `path/from/repo/root/file.ext` — role description

## Core Types

Key type definitions (code blocks) with brief explanations.

## Flow

ASCII diagram or numbered sequence showing the primary happy path.

## Invariants

Bullet list of properties that ALWAYS hold. Use affirmative phrasing.

## Configuration

Key parameters from configuration with defaults and valid values.

## Extension Points

How to add new behavior without breaking existing functionality.

## Related Specs

- [link](relative/path.md) — context of relationship
```

### Domain Detail (`domains/*/<name>.md`)

For individual components within a domain:

```markdown
# [Component Name]

## Role

1 sentence: what this component does within its domain.

## Key Files

- `path/to/file.ext` — description

## Behavior

Detailed description. May include:
- State machines (ASCII)
- Decision tables
- Pseudocode
- Sequence diagrams

## Error Handling

How this component handles and propagates errors.

## Invariants

Properties that always hold for this component.

## Related Specs

- [link](relative/path.md) — relationship context
```

### Contract (`contracts/*.md`)

```markdown
# Contract: [Layer A] <-> [Layer B]

## Boundary Rule

One sentence: direction of dependency and what is NOT allowed.

## Interfaces

| Interface | Package | Consumed By | Purpose |
| --------- | ------- | ----------- | ------- |

## Initialization

How components are wired together at startup.

## Data Flow Across Boundary

What data crosses the boundary, in what form, in which direction.

## Error Propagation

Rules for wrapping/transforming errors at this boundary.

## Breaking Change Checklist

If you change X, you MUST also update Y.
```

### Architecture (`architecture/*.md`)

```markdown
# [Topic]

## Context

Why this architectural aspect matters.

## [Main Content]

Diagrams, rules, descriptions. Structure varies by topic.

## Invariants

Architectural rules that must never be violated.

## Anti-Patterns

What NOT to do, with brief explanation of why.
```

### ADR (`decisions/NNNN-slug.md`)

```markdown
# ADR-NNNN: [Title]

## Status

Accepted | Superseded by [NNNN](./NNNN-slug.md)

## Context

The problem or question that required a decision.

## Decision

What was decided.

## Consequences

Positive and negative impacts on the codebase.

## Alternatives Considered

What was evaluated and why it was rejected.
```

## Cross-References

- Always use relative paths from `specs/` directory
- Format: `[display text](relative/path.md)`
- For intra-file section references: `[display text](relative/path.md#section-name)` (lowercase, hyphens)
- When referencing source code: backtick path from repo root, e.g. `front/bash/exec.go`

## Update Protocol

### When to update specs

- After any change that alters documented behavior
- After adding/removing/renaming interfaces that appear in a contract
- After changing architectural boundaries or invariants
- After making a new architectural decision (create ADR)

### How to update

1. Read the current spec fully before modifying
2. Preserve the document format (sections, ordering) defined in this META.md
3. Update cross-references if file paths changed
4. After adding or removing a spec file, update `INDEX.md`
5. ADRs with `Status: Accepted` are immutable; create a new ADR to supersede
6. An accepted ADR that contains a claim reading as current but drifted from the code is amended with a `> **Historical record.**` note at the relevant section — the decision text itself is never rewritten (the notes in ADR-0001/0009/0010 are the precedent)
7. References inside accepted ADRs to pre-rename artefacts (the `cmdscope` paths) and superseded version tags (`flowsh/v1`, `effect-ir/v1`, `effect-kb/v2`) are immutable history rather than live identity (ADR-0009) and are exempt from path-existence checks

### Validation checklist

- [ ] All sections from the template are present
- [ ] Cross-references point to existing files
- [ ] Code paths in Key Files are accurate
- [ ] Invariants are stated affirmatively
- [ ] INDEX.md reflects the current file set
