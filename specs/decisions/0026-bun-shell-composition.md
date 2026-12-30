# ADR-0026: Compose Bun shell tags with Bash at the analysis facade

## Status

Accepted

## Context

The [Bun model](0025-bun-javascript-models.md) identifies a reached shell tag and reports CodeExec. That alone does not identify a deletion target or the destructive flags inside the command. Neither frontend should depend on the other.

## Decision

`internal/analysis/javascript_bun.go` passes the exact folded string, not projected report arguments, as one quoted operand of synthetic `bash -c` source to the existing static analyzer. Nothing is executed. The tag consumes payload level one of four. The parent charges interpreter setup, encoded bytes and child results; Bash keeps its own step and nesting guards.

Keep the original CodeExec. Add child effects with their modes and joined taint through the validated JS resolver, citing the tag site. Join severity and carry destructive findings and notes under JS metadata limits. Unknown execution remains ⊤. Commands and resolution describe JS calls, not the synthetic wrapper.

## Consequences

Wrapper peeling, command models and depth degradation follow Bash without new IR or report types. Bash is an approximation of Bun shell syntax and interpolation, not a runtime emulator. Shell promise methods do not trigger another analysis.

## Alternatives Considered

Splitting on spaces loses quoting and pipelines. An independent top-level Bash walk would reset payload depth. Calling Bash from the JS evaluator would couple frontends and bypass facade enrichment.
