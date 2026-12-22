// Package testutil holds helpers shared by the module's test suites.
//
// Nothing in the analyser's runtime imports it: the package exists so the
// parse-budget classifier ADR-0019 introduced for the determinism gate is one
// definition rather than one per test package (ADR-0022).
package testutil

import (
	"strings"
	"time"
)

// ParseBudgetReasonFragment is the fragment of the ⊤ reason the PowerShell
// frontend emits when a parse exhausts its wall-clock budget
// (front/ps/parse.go):
//
//	parse exceeded its <N> µs budget: treating source as ⊤
//
// It is also carried — deliberately, so this classifier covers it — by the
// reason of a parse the abandoned-parse ledger refused to start while three
// abandoned parses were still outstanding (front/ps, ADR-0024):
//
//	parse refused: <N> parses abandoned after exceeding their µs budget are still running (limit 3): treating source as ⊤
//
// Both are the same host-load artifact one step apart.
//
// It is the key that classifies a ⊤ as a host-load artifact rather than a
// result the analyser decided (ADR-0019, ADR-0022). Matching a fragment keeps
// the tolerance fail-closed: if the production wording changes, a budget trip
// stops matching and is reported as a mismatch instead of being silently
// tolerated. The wording is pinned on the producing side by front/ps
// TestParseTimeoutYieldsTop, and the refusal's reuse of the fragment by
// TestRefusedParseReasonIsABudgetTop.
const ParseBudgetReasonFragment = "µs budget"

// ParseBudgetAttempts bounds the sequential re-attempts a test makes when the
// first attempt answered with a parse-budget ⊤. A lone attempt competes with no
// other goroutine inside its test binary, so the production budget is expected
// to hold on the first retry; the extra attempts cover a host so saturated that
// the first retries are starved too (ADR-0019), and a ledger refusal whose
// abandoned goroutines have not exited yet (ADR-0024).
const ParseBudgetAttempts = 4

// ParseBudgetRetryPause is the pause between the sequential re-attempts. A
// ledger refusal clears only when the abandoned goroutines exit — up to seconds
// on the grammar's super-linear paths (ADR-0024) — so a dense retry loop would
// spend every attempt against the same full ledger; the pause gives those
// goroutines time to leave.
const ParseBudgetRetryPause = 50 * time.Millisecond

// ParseBudgetTop reports whether a ⊤ outcome is the PowerShell parse-budget
// expiry rather than any other degradation (a panic, a grammar failure, an
// unresolvable source, …). Only this outcome is a host-load artifact: a
// timeout, and the ledger refusal that can follow it once three abandoned
// parses are outstanding (ADR-0024).
func ParseBudgetTop(top bool, reason string) bool {
	return top && strings.Contains(reason, ParseBudgetReasonFragment)
}

// RetryParseBudget calls attempt until it returns an outcome that is not a
// parse-budget ⊤, or until ParseBudgetAttempts calls have been made, sleeping
// ParseBudgetRetryPause between calls. It returns the last outcome and the
// number of calls made; a still-budget-⊤ outcome after the last call means
// every attempt tripped (the host cannot give the source its budget, or the
// abandoned-parse ledger stayed full, so the assertion is unmeasurable there).
//
// Callers decide what a persistent trip means for their gate — every suite
// skips the assertion with a message naming the reason, mirroring ADR-0019.
// Nothing else is ever retried: a concrete result, a failure, or a ⊤ carrying
// any other reason is returned untouched on the first call.
func RetryParseBudget(attempt func() (top bool, reason string)) (top bool, reason string, calls int) {
	for {
		calls++
		top, reason = attempt()
		if !ParseBudgetTop(top, reason) || calls >= ParseBudgetAttempts {
			return top, reason, calls
		}
		time.Sleep(ParseBudgetRetryPause)
	}
}
