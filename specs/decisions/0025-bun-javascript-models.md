# ADR-0025: Bun models in the JavaScript namespace

## Status

Accepted

## Context

The module/export identities in [ADR-0020](0020-javascript-filesystem-models.md) do not by themselves distinguish a lazy BunFile from its contents, a property read from a call, or construction from ordinary invocation. Bun also exposes process, execution, network, environment and stream effects already represented in the effect IR.

## Decision

Resolve an unshadowed global `Bun` through the same offline namespace as `bun`. Lexical bindings take precedence. Do not infer a runtime from the host or grant builtin identity to unrelated objects with matching method names.

Extend the injected JavaScript resolver boundary to convey the receiver and invocation form, including construction, property access and tagged templates. Keep abstract file references and environment identity in the frontend; keep API-specific effects and option handling in the binder. Creating a lazy file reference is not a read. Unsupported execution or a lost receiver must remain conservative.

Widen the closed values of [effect-kb/v4](../domains/knowledge-base.md#javascript-models), not its YAML keys. In particular `internal: env` denotes a property-only environment namespace, and `target: receiver` uses `arg: -1`. Validate operation-specific styles, selectors, options and effects at load time.

Pass every JavaScript `NetEgress` target through `engine.FilterEgressTargets` before emission, including DNS and connect. Preserve unresolved scope ⊤; do not emit an egress effect for a rejected literal. Keep unsupported execution conservative independently of the gate.

## Consequences

Node documents remain valid without migration. Older readers reject unfamiliar enum values, so ship models with their matching loader. The binder must distinguish a standard stream from a filesystem path and must not consult the live environment, filesystem or network. No new effect kinds or report fields are needed.

## Alternatives Considered

- Matching source spellings in the frontend would bypass shadowing and lose aliases.
- Eagerly reading `Bun.file` would invent effects, while treating every method as a free function would lose the target.
- A new document version or Bun-only fields would duplicate selectors already expressible in v4. Unrestricted effect strings or a separate host grammar would bypass existing validation.
