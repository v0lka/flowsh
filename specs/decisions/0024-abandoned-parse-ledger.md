# ADR-0024: Bound outstanding abandoned parses with a ledger

## Status

Accepted

## Context

[ADR-0006](0006-bounded-abstract-execution.md) bounds one PowerShell parse
with a wall clock, and `front/ps.parseWithBudget` enforces it from the
outside: the parse runs on its own goroutine, and when the deadline expires
the caller returns a timeout ⊤ immediately and raises the parser's
cancellation flag. gotreesitter's own `SetTimeoutMicros` is advisory-only —
its deadline is polled every 1024 checks, and the recursive
tree-materialisation paths a nested or long single-line source drives can run
for seconds between polls — so the abandoned goroutine keeps running, and
burning CPU, until it reaches its next poll. The function's comment called
this "never leaks": true in the channel sense (the result channel is buffered,
so the goroutine never blocks and its tree is dropped), but not in the sense
that matters under load.

Whether the budget fires is a property of the host's schedule, not of the
source: [ADR-0022](0022-parse-budget-trip-tolerant-tests.md) records a
17,680-byte installer that parses in ~31 ms tripping the 250 ms budget on a
saturated release runner, and the embedding determinism gate
(`api/api_test.go`) runs 32 analyses concurrently and tolerates budget trips
on benign 30-byte sources as host artifacts. Each trip leaves a goroutine
that is still parsing — competing for the very CPU the host is short of — and
nothing bounds how many of them may be outstanding at once. A host that is
merely slow therefore makes itself slower, with no ceiling: a stream of
analyses under sustained load accumulates abandoned parses for as long as the
load lasts, and the goroutine each one holds is the parser's own, not a cheap
parked one.

The degradation also has to stay distinguishable from a parse the analyser
actually decided about. A refused parse must carry a reason a consumer can
classify as a host-load artifact and retry, never a verdict about the source.

## Decision

Add a process-wide **abandoned-parse ledger** to `front/ps` and refuse
budgeted parses while it is full.

- **`maxAbandonedParses = 3`, counting abandonments only.** A budgeted parse
  that returns inside its budget never takes a slot, so the ledger is
  invisible on an unloaded host however many analyses run concurrently. When
  the deadline abandons a parse, the caller takes a slot; the abandoned
  goroutine gives it back when it exits. `parseWithBudget` consults the ledger
  before starting a goroutine and refuses the parse while three abandoned
  goroutines are outstanding.
- **The bound is exactly "3 plus what was already in flight".** The
  consultation is a plain read and the slot is taken later, by the deadline
  that abandons the parse, so parses that were already in flight when the
  third slot was taken may still be abandoned. The number of abandoned
  goroutines is therefore at most `maxAbandonedParses` plus the parses that
  were in flight at that moment, and it heals as they exit. The ledger is not
  a cap on concurrent parses and not a cumulative trip counter: a host that
  recovers parses normally again.
- **No phantom slots.** The deadline and the parse goroutine race to leave
  the running state of a `parseAttempt`: if the goroutine exits first, the
  deadline's abandonment takes no slot, because there is no outstanding
  goroutine to bound. Pinned by `front/ps`'s
  `TestParseAttemptDoesNotLeavePhantomSlot`.
- **A full ledger refuses the parse.** The next budgeted parse while three
  abandoned goroutines are outstanding degrades to ⊤ at once, without
  starting a goroutine, with the reason
  `parse refused: <N> parses abandoned after exceeding their µs budget are
  still running (limit 3): treating source as ⊤`. The reason deliberately
  carries the `µs budget` fragment: the refusal is the budget's consequence
  under load — it can only follow three abandonments — and every consumer
  that classifies a budget ⊤ by that fragment
  (`internal/testutil.ParseBudgetTop`, the determinism gate and the
  parse/corpus/policy/CLI suites of ADR-0019/ADR-0022) must treat it as the
  same host-load artifact: a ⊤ to retry, never a result the analyser decided
  about the source. The word "abandoned" keeps the two outcomes
  distinguishable for a reader.
- **The ledger is silent.** It writes no log, computes no digest and stores
  no source text. `SECURITY.md` forbids the analyser to log — its output is
  the report — and the refusal reason is the ledger's only observable output:
  it names the ledger, the count and the limit, so an embedding host can log
  the verdict it already receives. The ledger is the one sanctioned piece of
  mutable shared state on the analysis path (`SECURITY.md`, *Concurrency &
  Resource Bounds*): it holds a count and nothing else, and it only ever
  pushes a result toward ⊤.
- **The parser sits behind an interface.** `treeSitterParser` is the slice of
  `*gotreesitter.Parser` the budgeted path drives, and `newTreeSitterParser`
  is the package variable that builds it. Production never reassigns the
  variable; the ledger test substitutes a parser whose `Parse` blocks until
  released, which is the only way to hold three abandoned parses still long
  enough to show the fourth call refusing to start a goroutine.
- **Unchanged:** `timeoutMicros == 0` (the race-detector build, ADR-0012)
  parses in-line and never touches the ledger; `DefaultTimeoutMicros`, the
  structural bounds and the timeout ⊤'s wording are as before; a parse the
  parser's own advisory clock stops (`ParseStopTimeout`) returned normally and
  is not an abandonment.

## Consequences

- Positive: the number of parse goroutines still running after their deadline
  is bounded by construction — at most three plus the parses already in
  flight when the third slot was taken, however long the load lasts — and the
  bound heals the moment they exit.
- Positive: on an unloaded host the ledger never intervenes. A parse that
  finishes inside its budget holds no slot, so four or more concurrent
  PowerShell analyses answer normally and the determinism gate's
  byte-identity claim is unaffected by concurrency.
- Positive: the refusal is classified by the existing tolerance in every
  suite and in the determinism gate without any change to the classifier: the
  fragment match (`internal/testutil.ParseBudgetTop`) is the one ADR-0019 and
  ADR-0022 defined, because the refusal reuses the pinned budget fragment. What
  this decision changed around it is the retry helper — `RetryParseBudget` and
  the gate's `retrySequentially` now pause between attempts — and the gate's
  log wording and doc comment; its skip message still names only the parse
  budget. The classifier's behaviour is pinned on the producing side by
  `front/ps` `TestRefusedParseReasonIsABudgetTop`.
- Positive: the ledger adds no logging, no I/O and no digest; nothing about
  an analysed source leaves the process through it.
- Negative: on a host under sustained load, a further PowerShell analysis is
  refused ⊤ even when its own source is cheap, until the abandoned goroutines
  exit (milliseconds once scheduled). The sound direction (⊤, ADR-0003), and
  the tolerant suites retry it exactly as they retry a budget trip — with a
  pause between attempts, because the refusal clears only as the abandoned
  goroutines drain.
- Negative: the ledger is process-global state, so the ledger tests wait for
  it to drain before counting, and any future test that needs exact counts
  must do the same.

## Alternatives Considered

- **A cumulative trip counter (disable budgeted parsing after N trips).**
  Rejected: it turns three loaded moments into a permanent degradation for the
  life of the process — a long-running agent session would answer ⊤ to every
  later PowerShell command and escalate every one of them as unbounded
  analysis until restart. The harm the ledger addresses is goroutines that are
  outstanding now, and a ledger that never forgives bounds nothing the process
  can recover from.
- **Capping concurrent parses instead of abandoned ones.** Rejected: it would
  refuse the fourth concurrent analysis on an unloaded host, where every parse
  finishes in microseconds and nothing is abandoned — a benign command would
  turn ⊤ merely because the host analyses in parallel. The ledger counts only
  what actually costs CPU after its deadline.
- **Stop the abandoned goroutine.** Rejected: Go has no way to kill a
  goroutine, and the parser honours its cancellation flag only at its polls.
- **A fixed pool of parse workers with a hard timeout.** Rejected: a worker
  stuck in an abandoned parse would block the pool exactly as a ledger slot is
  held, so the pool is the ledger with more machinery — and a pool serialises
  parses that today run concurrently.
- **Lower the budget or tighten the structural bounds so fewer parses are
  abandoned.** Rejected: the budget and the bounds are calibrated security
  contracts (ADR-0006, ADR-0012, ADR-0013, ADR-0022; SECURITY.md forbids
  routing around them), and a trip is a property of the host's schedule, not
  of the source — a lower budget abandons more, not fewer, benign parses.
- **Logging the ledger's events, with the source reduced to a digest.**
  Rejected: the source is untrusted text that may carry credentials, and
  `SECURITY.md` forbids the analyser to log at all. The refusal reason on the
  report is the diagnostic channel; an embedding host records the verdict
  itself.
- **An injectable logger (`SetLogger`).** Rejected with the logging: no
  record is produced, so there is nothing to inject.

## Related Specs

- [PowerShell Frontend](../domains/powershell-frontend.md) — the parse budget, `parseWithBudget` and the ledger
- [Conservatism](../architecture/conservatism.md) — the ⊤ contract the refusal degrades toward
- [ADR-0006](0006-bounded-abstract-execution.md) — the parse timeout and the bounded analysis
- [ADR-0012](0012-race-advisory-parse-budget.md) — the budget is disabled under `-race`, and so is the ledger
- [ADR-0013](0013-windows-clock-tick-parse-budget.md) — the sub-tick budget the ledger test relies on firing
- [ADR-0019](0019-determinism-gate-parse-budget-trip.md) and [ADR-0022](0022-parse-budget-trip-tolerant-tests.md) — the budget-⊤ classification the refusal joins
- [ADR-0003](0003-conservative-top.md) — ⊤ is the sound outcome
