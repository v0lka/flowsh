# ADR-0027: Preserve known Bun CLI effects alongside unknown execution

## Status

Accepted

## Context

A [Bun invocation](../domains/bun-cli.md) can have observable package or filesystem effects and also execute project scripts, plugins or fetched code. The analyser cannot inspect the workspace to disambiguate these cases.

## Decision

Separate syntactic dispatch from effect binding. Preserve justified effects and their derivations alongside conservative `CodeExec(⊤)` with a reason when execution remains unbounded. A precise target does not discharge the unknown part. Keep whole-analysis failure distinct from local uncertainty. Use the existing [resolver boundary](../contracts/exec-resolver.md) and frozen IR.

## Consequences

Consumers must consider both effects and conservative status. The same invocation can contribute multiple findings. Project-dependent dispatch may overestimate execution, but requires no host access or new dependency from Bash to the binder.

## Alternatives Considered

- Report only ⊤: loses evidence such as a known output path.
- Report only the recognized operation: hides unbounded lifecycle or project code.
- Consult manifests and installed binaries: violates offline, input-only analysis and binds the result to the analyser's host.
