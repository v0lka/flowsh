package testutil

import (
	"testing"
	"time"
)

// TestParseBudgetTop pins the fail-closed classifier: only a ⊤ whose reason
// carries the production budget wording is a host-load artifact. Everything
// else — a concrete result, a ⊤ from a grammar failure or a panic, a ⊤ with no
// reason — is not tolerated (ADR-0019, ADR-0022).
func TestParseBudgetTop(t *testing.T) {
	cases := []struct {
		name   string
		top    bool
		reason string
		want   bool
	}{
		{"budget trip", true, "parse exceeded its 250000 µs budget: treating source as ⊤", true},
		{"ledger refusal", true, "parse refused: 3 parses abandoned after exceeding their µs budget are still running (limit 3): treating source as ⊤", true},
		{"concrete result", false, "", false},
		{"concrete with budget wording", false, "parse exceeded its 250000 µs budget: treating source as ⊤", false},
		{"grammar failure", true, "a command could not be parsed from the source", false},
		{"panic", true, "internal parser panic: boom", false},
		{"no reason", true, "", false},
		{"javascript timeout wording", true, "JavaScript parse timeout", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseBudgetTop(tc.top, tc.reason); got != tc.want {
				t.Errorf("ParseBudgetTop(%v, %q) = %v, want %v", tc.top, tc.reason, got, tc.want)
			}
		})
	}
}

// TestRetryParseBudget pins the retry contract: an attempt is repeated only
// while its outcome is a parse-budget ⊤, the first non-budget outcome is
// returned untouched, the loop is bounded by ParseBudgetAttempts, and the
// attempts are spaced by ParseBudgetRetryPause so a ledger refusal can clear as
// the abandoned goroutines drain (ADR-0024).
func TestRetryParseBudget(t *testing.T) {
	const budgetReason = "parse exceeded its 250000 µs budget: treating source as ⊤"

	t.Run("concrete result is not retried", func(t *testing.T) {
		calls := 0
		top, reason, got := RetryParseBudget(func() (bool, string) {
			calls++
			return false, ""
		})
		if top || reason != "" || got != 1 || calls != 1 {
			t.Errorf("concrete result: top=%v reason=%q calls=%d invocations=%d, want no retry", top, reason, got, calls)
		}
	})

	t.Run("a non-budget top is not retried", func(t *testing.T) {
		calls := 0
		top, reason, got := RetryParseBudget(func() (bool, string) {
			calls++
			return true, "a command could not be parsed from the source"
		})
		if !top || reason != "a command could not be parsed from the source" || got != 1 || calls != 1 {
			t.Errorf("non-budget ⊤: top=%v reason=%q calls=%d invocations=%d, want no retry", top, reason, got, calls)
		}
	})

	t.Run("a transient trip is retried until a concrete result", func(t *testing.T) {
		calls := 0
		top, reason, got := RetryParseBudget(func() (bool, string) {
			calls++
			if calls == 1 {
				return true, budgetReason
			}
			return false, ""
		})
		if top || reason != "" || got != 2 || calls != 2 {
			t.Errorf("transient trip: top=%v reason=%q calls=%d invocations=%d, want one retry", top, reason, got, calls)
		}
	})

	t.Run("every trip stops at the attempt bound", func(t *testing.T) {
		calls := 0
		top, reason, got := RetryParseBudget(func() (bool, string) {
			calls++
			return true, budgetReason
		})
		if !top || reason != budgetReason || got != ParseBudgetAttempts || calls != ParseBudgetAttempts {
			t.Errorf("persistent trip: top=%v reason=%q calls=%d invocations=%d, want %d attempts", top, reason, got, calls, ParseBudgetAttempts)
		}
		if !ParseBudgetTop(top, reason) {
			t.Error("a persistent trip must still be classifiable as a parse-budget ⊤ for the caller to skip on")
		}
	})

	t.Run("attempts are spaced by the retry pause", func(t *testing.T) {
		calls := 0
		start := time.Now()
		_, _, _ = RetryParseBudget(func() (bool, string) {
			calls++
			if calls == 1 {
				return true, budgetReason
			}
			return false, ""
		})
		// time.Sleep never returns early, so one retry must cost at least the
		// pause; this pins the spacing without asserting an upper bound.
		if elapsed := time.Since(start); elapsed < ParseBudgetRetryPause {
			t.Errorf("one retry took %s, want at least the %s pause", elapsed, ParseBudgetRetryPause)
		}
	})
}
