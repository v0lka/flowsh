# ADR-0022: Parse-budget trip tolerance in the parse and corpus tests

## Status

Accepted

## Context

[ADR-0006](0006-bounded-abstract-execution.md) bounds one PowerShell parse with a
wall clock — `front/ps.DefaultTimeoutMicros = 250_000` (250 ms) — and a parse
that trips it becomes ⊤ (the sound direction, [ADR-0003](0003-conservative-top.md)).
As [ADR-0019](0019-determinism-gate-parse-budget-trip.md) records for the
determinism gate, whether the bound fires is a property of how much wall-clock
time the host gives the parse goroutine, not of the source.

On 2026-12-15 the `v0.10.0` release run (`49496718810`, job `152376486733`) failed
in its `gates` step — `go test ./... -count=1` on `ubuntu-latest` — in
`tests/ps`:

```
--- FAIL: TestOfficialPoshCorpusParseStatus (0.53s)
    --- FAIL: TestOfficialPoshCorpusParseStatus/install-powershell.ps1 (0.25s)
        official_corpus_test.go:89: full parse failure: parse exceeded its 250000 µs budget: treating source as ⊤
--- FAIL: TestOfficialPoshDownloadsReportNetEgress (0.58s)
    official_corpus_test.go:120: install-powershell.ps1: full parse failure: parse exceeded its 250000 µs budget: treating source as ⊤
FAIL	github.com/v0lka/flowsh/tests/ps	2.181s
```

`install-powershell.ps1` is 17,680 bytes and parses in ~31 ms on a developer
machine (10 runs: max 32.2 ms, avg 30.8 ms, darwin/arm64) — about 8x headroom
under the 250 ms budget. The same run's sibling test binaries were
`tests/engine` (111.9 s) and `tests/cli` (55.0 s), so the shared runner was
saturated and the parse goroutine was simply not scheduled for a quarter of a
second. The other five fixtures (1.3–13 ms) passed in the same run. No code got
slower; the assertion tested the runner's schedule, not the parser.

The same class of false alarm had already been ruled on four times:
[ADR-0011](0011-ci-tolerant-load-budget.md), [ADR-0013](0013-windows-clock-tick-parse-budget.md),
[ADR-0016](0016-kb-load-budget-release-headroom.md) and
[ADR-0019](0019-determinism-gate-parse-budget-trip.md). ADR-0019 gave the
determinism gate a narrow tolerance; the parse/corpus/policy/CLI suites that
call the same `front/ps.Parse` still asserted the first result directly, so the
next loaded runner could fail any of them — and any test whose source takes
tens of milliseconds to parse (the official installers, and the 32 KB
`wide-script` precision case) is at realistic risk.

The fix cannot be on the production side: the parse budget is a security
contract, and [SECURITY.md](../../SECURITY.md) forbids removing, raising or
bypassing the analysis bounds, including as a test convenience.

## Decision

Extend ADR-0019's classification and retry to every test suite that parses
PowerShell source, through one shared definition in the test-only package
`internal/testutil`:

- `ParseBudgetReasonFragment = "µs budget"` — the fragment of the production
  reason `parse exceeded its %d µs budget: treating source as ⊤`;
- `ParseBudgetTop(top, reason)` — true only for a ⊤ whose reason carries that
  fragment (a panic, a grammar failure, an unresolvable source and every other
  ⊤ stay mismatches);
- `RetryParseBudget(attempt)` — calls the attempt up to `ParseBudgetAttempts`
  (4) times **only** while its outcome is a parse-budget ⊤, returning the last
  outcome and the number of calls. A concrete result, an error, or a ⊤ for any
  other reason is returned on the first call.

> **Historical record.** As of [ADR-0024](0024-abandoned-parse-ledger.md) the
> attempts are spaced: `RetryParseBudget` sleeps `ParseBudgetRetryPause`
> (50 ms) between calls. The budget-⊤ class also gained a second member — a
> parse the abandoned-parse ledger refused, carried by the same `µs budget`
> fragment — and such a refusal clears only as the abandoned goroutines drain,
> so a dense loop would spend every attempt against the same full ledger.

Each suite wraps its parse/analysis entry point in a small tolerance helper
that uses this classifier:

- a non-budget outcome on any attempt is the result used (the recovered trip is
  logged, so a green run still records that the host was busy);
- a concrete report that differs, an analysis failure, or a ⊤ for any other
  reason is **never** tolerated — it is the assertion's own verdict;
- if all four sequential attempts trip the budget (the host cannot give a
  ~30 ms parse 250 ms of CPU at all), the assertion is unmeasurable and the
  test calls `t.Skip` with a message naming the reason and attempt count.

> **Historical record.** Since [ADR-0024](0024-abandoned-parse-ledger.md) the
> skip has a second trigger: the assertion is likewise unmeasurable when every
> spaced attempt is refused by a full abandoned-parse ledger — the budget's
> consequence under the same load, classified by the same fragment — and not
> only when each attempt itself trips the budget.

Applied at:

- `tests/ps` — `parseTolerant` (used by `parseOK`, the two official-corpus
  gates and the direct parse pins);
- `front/ps` — the package's `parseOK`/`parseTolerant` helper and
  `TestParseGenerousTimeoutParses`;
- `tests/analysis` — `analyzePS`/`analyzePSWith` and the corpus `analyzeCase`;
- `tests/policy` — `analyzeOK`;
- `tests/cli` — the harness's embedding path and its CLI path (single and
  batch);
- `api/api_test.go` — the determinism gate's `parseBudgetTop` and
  `retrySequentially` now delegate to the shared classifier.

Deliberately **not** applied where a ⊤ is the expected outcome and retrying
would weaken the gate: `front/ps` `TestParseTimeoutYieldsTop` (explicit 1 µs
budget), and `tests/analysis` `TestPSParseBound` (structural refusal) and
`TestPSParseDeadlineEnforced` (must be able to observe the budget firing).

Other wall-clock dependencies were audited and left unchanged because they are
not this artifact:

- `kb` `TestLoadUnderBudget` is a deliberate timing gate with a CI-tolerant
  constant (150 ms; 7.1 ms measured here, 52.3 ms worst observed on the release
  runner, ADR-0016) — no production budget produces its result;
- `tests/engine` `TestPerCommandLatencyBudget` measures the p95 of 200 samples
  after 25 warmups against a per-host reference (ADR-0015); a single
  parse-budget trip is one 250 ms sample and only moves the p95 when at least
  11 of the 200 samples trip;
- the "did not hang" ceilings (2 s / 5 s / 10 s / 20 s) sit 5–100x above the
  measured costs (0.01–0.32 s);
- the JavaScript parse timeout is 2 s in every build and the largest JavaScript
  corpus input is 136 bytes (≥1000x headroom);
- bash and posix budgets are deterministic step counts, not a wall clock.

No production behaviour changes: `Parse` keeps `DefaultTimeoutMicros`, a trip
still reports ⊤/conservative, and the shipped binary's DoS backstop is
untouched.

## Consequences

- Positive: a loaded runner no longer fails the release gate because a 30 ms
  parse did not get 250 ms of CPU, matching the ADR-0019 treatment of the
  determinism gate.
- Positive: the classifier has one definition (internal/testutil) and one
  producer-side wording pin (`front/ps` `TestParseTimeoutYieldsTop`), so the
  suites cannot drift apart about which ⊤ is a host artifact.
- Positive: the tolerance is narrow and fail-closed — it requires the budget
  reason, and it retries only that outcome; a changed wording makes a trip
  fail as a mismatch rather than pass silently.
- Negative: on a very busy host, a test can skip instead of running its
  assertion (four sequential 250 ms trips ≈ 1 s of starvation for one source
  that normally parses in tens of milliseconds). The skip is visible in the
  test output and names the reason; the `-race` step, where the budget is
  disabled (ADR-0012), still asserts unconditionally.
- Negative: the tolerance is another place tied to the production diagnostic
  wording — mitigated by the single shared constant and the producer-side pin.

## Alternatives Considered

- **Raise `DefaultTimeoutMicros` or pass a larger budget via `ParseTimeout` in
  tests.** Rejected: SECURITY.md forbids raising or routing around the parse
  budget, and ADR-0012/ADR-0019 already rejected a larger budget as a
  flakiness fix — it lowers the probability without removing the host
  dependence. A test that bypasses the shipped bound also stops testing the
  bound the binary ships.
- **Disable the budget in test builds.** Rejected in ADR-0019: a test-only
  escape hatch in the production parse path is a DoS bypass by another name.
- **Allow any ⊤ to pass, or treat a budget ⊤ as an expected result.** Rejected:
  it would hide a panic, a grammar regression or a structural-bound regression
  behind the tolerance.
- **Apply the tolerance to the budget-firing tests as well.** Rejected: those
  tests exist to observe ⊤/the deadline; retrying would turn a regression of
  the structural refusal into a skipped test.
- **Serialise CI (`go test -p 1`).** Rejected in ADR-0019: slower on every
  platform and only lowers the probability of the trip.
- **Leave the flake and re-run the release.** Rejected: the release gate is a
  security gate; a red run it cannot distinguish from a real regression is a
  false alarm, not a signal.

## Related Specs

- [PowerShell Frontend](../domains/powershell-frontend.md) — the parse budget and its ⊤ reason
- [Analysis Facade](../domains/analysis-report.md) — the determinism gate and the corpus harness
- [ADR-0019](0019-determinism-gate-parse-budget-trip.md) — the determinism gate's own tolerance, which this decision generalises
- [ADR-0012](0012-race-advisory-parse-budget.md) — the budget is disabled under `-race`
- [ADR-0016](0016-kb-load-budget-release-headroom.md) — the same false-alarm class for the KB load gate
- [ADR-0003](0003-conservative-top.md) — the ⊤ contract the budget degrades toward
