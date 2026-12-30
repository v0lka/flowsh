# Specification Index

Navigation entry point for the `flowsh` specification system. Start here: find your task in the table, then open the listed spec.

For formats and update rules, see [META.md](META.md). For how to use the system, see [WORKFLOW.md](WORKFLOW.md).

## Task -> Specs

| Task | Read |
| ---- | ---- |
| Add a command or parameter to the knowledge base | [Knowledge Base](domains/knowledge-base.md), [bind <-> kb Contract](contracts/bind-kb.md) |
| Add or change a destructive flag/class | [Knowledge Base](domains/knowledge-base.md) |
| Add an effect kind or mode | [Effect IR](domains/engine/effect-ir.md), [frontend <-> engine Contract](contracts/frontend-engine.md), [ADR-0001](decisions/0001-frozen-effect-ir.md) |
| Add or change JavaScript filesystem APIs, builtin aliases, or path/home helpers | [Filesystem Models](domains/javascript-filesystem.md), [ADR-0020](decisions/0020-javascript-filesystem-models.md), [JS Frontend](domains/javascript-frontend.md), [Binding](domains/binding.md) |
| Add or change a value lattice | [Lattices](domains/engine/lattices.md), [ADR-0007](decisions/0007-lattice-based-effect-model.md) |
| Tweak scoring / destructiveness / exfil | [Scoring](domains/engine/scoring.md), [Report Contract](contracts/report-json.md) |
| Add a frontend (new language) | [Layer Architecture](architecture/layers.md), [frontend <-> engine Contract](contracts/frontend-engine.md), [Analysis Facade](domains/analysis-report.md) |
| Change bash parsing / abstract execution | [bash Frontend](domains/bash-frontend/README.md), [Parse & Normalize](domains/bash-frontend/parse-normalize.md), [Abstract Execution](domains/bash-frontend/abstract-exec.md) |
| Add or change a command wrapper, peel rule, or find(1) exec payload | [Command Wrappers](domains/bash-frontend/wrappers.md), [Parse & Normalize](domains/bash-frontend/parse-normalize.md) |
| Change JavaScript parsing / values / control flow | [JavaScript Frontend](domains/javascript-frontend.md), [Analysis Facade](domains/analysis-report.md), [frontend <-> engine Contract](contracts/frontend-engine.md) |
| Change PowerShell parsing / lowering | [PowerShell Frontend](domains/powershell-frontend.md), [ADR-0014](decisions/0014-ps-abstract-state.md) |
| Change command resolution or flag binding | [Binding](domains/binding.md), [bind <-> kb Contract](contracts/bind-kb.md) |
| Add a NetEgress parameter or change the egress-target grammar | [Binding](domains/binding.md) (egress target gate), [Knowledge Base](domains/knowledge-base.md), [SECURITY.md](../SECURITY.md) (known risks) |
| Change the frontend/binder seam (`Resolver`) | [Resolver Contract](contracts/exec-resolver.md), [Layer Architecture](architecture/layers.md) |
| Add a CLI flag or change output | [CLI](domains/cli.md), [Report Contract](contracts/report-json.md) |
| Bump the report/tool version tag (`flowsh/vN`) or add `--version` | [Report Contract](contracts/report-json.md), [CLI](domains/cli.md) |
| Embed the analyser in another Go program | [Analysis Facade](domains/analysis-report.md), [ADR-0010](decisions/0010-public-embedding-api.md), [ADR-0017](decisions/0017-report-policy-package.md) |
| Parse a shell command line into segments, fields, peeled command view, scope path, redirections or nested-shell payloads | [Parse Surface](contracts/parse.md), [ADR-0021](decisions/0021-public-parse-surface.md), [ADR-0023](decisions/0023-parse-surface-v2-peeled-scope-payloads.md), [bash Frontend](domains/bash-frontend/README.md) |
| Configure report decisions in an embedding application | [Report Policy](domains/policy.md), [ADR-0017](decisions/0017-report-policy-package.md) |
| Add or change a corpus case | [Analysis Facade](domains/analysis-report.md) |
| Change the CI latency/recall gate or its baseline | [Engine](domains/engine/README.md), [ADR-0015](decisions/0015-per-host-latency-reference.md) |
| Change the knowledge-base load-budget gate | [Knowledge Base](domains/knowledge-base.md), [ADR-0016](decisions/0016-kb-load-budget-release-headroom.md) |
| Change how a test tolerates a PowerShell parse-budget trip | [PowerShell Frontend](domains/powershell-frontend.md), [ADR-0019](decisions/0019-determinism-gate-parse-budget-trip.md), [ADR-0022](decisions/0022-parse-budget-trip-tolerant-tests.md) |
| Change the abandoned-parse ledger (the bound on parse goroutines still running after their deadline) or its refusal reason | [PowerShell Frontend](domains/powershell-frontend.md), [ADR-0024](decisions/0024-abandoned-parse-ledger.md) |
| Understand the end-to-end pipeline | [Data Flow](architecture/data-flow.md) |
| Understand the layering / import rules | [Layer Architecture](architecture/layers.md) |
| Understand degrade-to-⊤ semantics | [Conservatism](architecture/conservatism.md) |
| Understand why the IR is frozen / the KB is embedded / ⊤ is used / one module / the tool is named `flowsh` / public analysis and policy packages exist / abandoned parses are bounded by a ledger | [Decisions](decisions/_template.md) (ADR-0001 … ADR-0028) |
| Change PowerShell external Bun handling | [PowerShell Frontend](domains/powershell-frontend.md), [Frontend Contract](contracts/frontend-engine.md), [ADR-0028](decisions/0028-ps-bun-handler.md) |
| Change Bun CLI dispatch or aliases | [Bun CLI](domains/bun-cli.md), [ADR-0027](decisions/0027-bun-cli-effects.md) |
| Change Bun JavaScript models | [Bun Models](domains/javascript-bun.md), [Knowledge Base](domains/knowledge-base.md), [ADR-0025](decisions/0025-bun-javascript-models.md), [ADR-0026](decisions/0026-bun-shell-composition.md) |
| Add a new spec document | [META.md](META.md), [WORKFLOW.md](WORKFLOW.md) |

## Dependency Graph

Spec-level view of the layered system (arrows point from a layer to what it depends on):

```
  META.md ── INDEX.md ── WORKFLOW.md        (governance / navigation)

  architecture/layers.md ── architecture/data-flow.md ── architecture/conservatism.md
        │                        │
        │  describe               │  trace
        v                        v
  ┌──────────────────────────────────────────────────────────┐
  │ domains/                                                 │
  │                                                          │
  │  analysis-report.md, cli.md   (L4/L5: facade + CLI +      │
  │        │                       corpus)                    │
  │        │ compose                                          │
  │        v                                                  │
  │  binding.md  (L3)                                        │
  │        │ bind                                             │
  │        v                                                  │
  │  knowledge-base.md            bash-frontend/,            │
  │    (L2)                       powershell-frontend.md,     │
  │        │                      javascript-frontend.md     │
  │        │                    │     (L2)                    │
  │        └────────┬───────────┘                             │
  │                 v                                         │
  │        engine/  (L1 core)                                 │
  │          README, effect-ir.md, lattices.md, scoring.md    │
  └──────────────────────────────────────────────────────────┘
        │                    │                    │
        v                    v                    v
  contracts/           contracts/           contracts/
   frontend-engine.md   bind-kb.md           report-json.md
   exec-resolver.md

  decisions/  0001 frozen-IR   0002 one-way-dep   0003 conservative-top
              0004 embedded-KB 0005 two-frontends 0006 bounded-exec
              0007 lattice-model 0008 single-module 0009 rename-identity
              0010 public-api 0011 ci-load-budget 0012 race-parse-budget
              0013 windows-clock-tick 0014 ps-abstract-state
              0015 per-host-latency 0016 kb-load-budget
              0017 report-policy-package 0018 javascript-semantic-kernel
              0019 determinism-gate 0020 js-filesystem-models 0021 public-parse-surface
              0022 parse-budget-test-tolerance 0023 parse-surface-v2
              0024 abandoned-parse-ledger 0025 bun-javascript-models
              0026 bun-shell-composition 0027 bun-cli-effects 0028 ps-bun-handler
```

## Directory Listing

```
specs/
├── META.md                                    spec formats, rules, update protocol
├── INDEX.md                                   this file
├── WORKFLOW.md                                how to use the spec system
│
├── architecture/
│   ├── layers.md                              layer hierarchy + import rules
│   ├── data-flow.md                           end-to-end analysis pipeline
│   └── conservatism.md                        degrade-to-⊤ (top element) semantics
│
├── domains/
│   ├── engine/
│   │   ├── README.md                          the frozen core (domain overview)
│   │   ├── effect-ir.md                       Effect / EffectKind / EffectMode / Report
│   │   ├── lattices.md                        certainty/destructiveness/scope/taint/...
│   │   └── scoring.md                         score composition, exfil, why-traces
│   ├── knowledge-base.md                      KB types, loading, YAML document schema
│   ├── binding.md                             resolution chain + flag/operand binding
│   ├── bash-frontend/
│   │   ├── README.md                          bash frontend (domain overview)
│   │   ├── parse-normalize.md                 parse + normalize detail
│   │   ├── wrappers.md                        the wrapper inventory + peel rules
│   │   └── abstract-exec.md                   abstract execution detail
│   ├── bun-cli.md                 Bun CLI dispatch and command matrix
│   ├── javascript-bun.md                      Bun API acceptance matrix
│   ├── javascript-filesystem.md               filesystem API acceptance matrix
│   ├── javascript-frontend.md                 Bounded JavaScript values/control flow (front/js)
│   ├── powershell-frontend.md                 PowerShell parse (tree-sitter) + Σ lowering
│   ├── analysis-report.md                     composition facade + report + corpus
│   ├── policy.md                              configurable report decisions
│   └── cli.md                                 CLI behavior
│
├── contracts/
│   ├── frontend-engine.md                     frontends -> engine boundary
│   ├── bind-kb.md                             bind <-> kb boundary
│   ├── exec-resolver.md                       front/bash <-> caller resolver seam
│   ├── parse.md                               parse surface <-> embedding consumer boundary
│   └── report-json.md                         analyzer <-> CLI/CI JSON report boundary
│
└── decisions/
    ├── _template.md                           ADR template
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

## Full File List

Every spec file, by path relative to `specs/`:

- `META.md`
- `INDEX.md`
- `WORKFLOW.md`
- `architecture/conservatism.md`
- `architecture/data-flow.md`
- `architecture/layers.md`
- `contracts/bind-kb.md`
- `contracts/exec-resolver.md`
- `contracts/frontend-engine.md`
- `contracts/parse.md`
- `contracts/report-json.md`
- `decisions/_template.md`
- `decisions/0001-frozen-effect-ir.md`
- `decisions/0002-one-way-dependency.md`
- `decisions/0003-conservative-top.md`
- `decisions/0004-embedded-versioned-kb.md`
- `decisions/0005-two-separate-frontends.md`
- `decisions/0006-bounded-abstract-execution.md`
- `decisions/0007-lattice-based-effect-model.md`
- `decisions/0008-single-go-module.md`
- `decisions/0009-rename-identity-to-flowsh.md`
- `decisions/0010-public-embedding-api.md`
- `decisions/0011-ci-tolerant-load-budget.md`
- `decisions/0012-race-advisory-parse-budget.md`
- `decisions/0013-windows-clock-tick-parse-budget.md`
- `decisions/0014-ps-abstract-state.md`
- `decisions/0015-per-host-latency-reference.md`
- `decisions/0016-kb-load-budget-release-headroom.md`
- `decisions/0017-report-policy-package.md`
- `decisions/0018-javascript-semantic-kernel.md`
- `decisions/0019-determinism-gate-parse-budget-trip.md`
- `decisions/0020-javascript-filesystem-models.md`
- `decisions/0021-public-parse-surface.md`
- `decisions/0022-parse-budget-trip-tolerant-tests.md`
- `decisions/0023-parse-surface-v2-peeled-scope-payloads.md`
- `decisions/0024-abandoned-parse-ledger.md`
- `decisions/0025-bun-javascript-models.md`
- `decisions/0026-bun-shell-composition.md`
- `decisions/0027-bun-cli-effects.md`
- `decisions/0028-ps-bun-handler.md`
- `domains/analysis-report.md`
- `domains/bash-frontend/README.md`
- `domains/bash-frontend/abstract-exec.md`
- `domains/bash-frontend/parse-normalize.md`
- `domains/bash-frontend/wrappers.md`
- `domains/binding.md`
- `domains/bun-cli.md`
- `domains/cli.md`
- `domains/engine/README.md`
- `domains/engine/effect-ir.md`
- `domains/engine/lattices.md`
- `domains/engine/scoring.md`
- `domains/javascript-bun.md`
- `domains/javascript-filesystem.md`
- `domains/javascript-frontend.md`
- `domains/knowledge-base.md`
- `domains/policy.md`
- `domains/powershell-frontend.md`
