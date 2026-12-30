# ADR-0028: A literal argv boundary for external Bun in PowerShell

## Status

Accepted

## Context

PowerShell binds cmdlet parameters separately from positional words. That view loses the interleaving needed by the [Bun CLI](../domains/bun-cli.md). Only PowerShell knows which spellings are shadowed and which words redirect streams.

## Decision

The [PowerShell frontend](../domains/powershell-frontend.md) retains an ordered literal argument vector from command elements. After PowerShell alias, dynamic-call and function checks, only direct, case-insensitive `bun`, `bunx`, `bun.exe` and `bunx.exe` calls qualify. The optional [BunHandler](../contracts/frontend-engine.md) receives the canonical name, arguments and command position. PowerShell owns redirects. The handler describes effects statically and retains unknown execution alongside known effects.

## Consequences

The frontend keeps its import boundaries and default behavior. A dynamic or ambiguous argument prevents dispatch of the whole vector. A missing or declining handler leaves the normal conservative external-command result in place. Even a variable with a known assignment is outside this literal subset.

## Alternatives Considered

- Joining and reparsing words as shell source changes quoting and can turn data into syntax.
- Importing Bash or the binder into PowerShell couples sibling layers and bypasses PowerShell resolution.
- Stripping arbitrary executable suffixes could select an unrelated alias or function.
