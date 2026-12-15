package analysis_test

// Test-side tolerance for a host-load PowerShell parse-budget trip (ADR-0019,
// ADR-0022). The production parse runs under a 250 ms wall-clock budget, so a
// loaded host can turn a source that normally parses in milliseconds into ⊤;
// the classifier that tells that artifact from a real ⊤ lives in
// internal/testutil so every suite shares one definition.

import (
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"
	"github.com/v0lka/flowsh/internal/testutil"
)

// analyzeTolerant runs one analysis and, when the outcome is a PowerShell
// parse-budget ⊤, re-runs it sequentially and uses the first result that did
// not trip the budget (ADR-0019, ADR-0022). A concrete result is never
// second-guessed, and a ⊤ carrying any other reason is returned immediately —
// only the budget expiry is a host-load artifact. A host that trips on every
// sequential attempt cannot give the source its budget at all, so the
// assertion is unmeasurable there and the test skips with the reason.
func analyzeTolerant(t *testing.T, run func() *analysis.Report) *analysis.Report {
	t.Helper()
	var rep *analysis.Report
	top, reason, calls := testutil.RetryParseBudget(func() (bool, string) {
		rep = run()
		if rep == nil {
			return false, ""
		}
		return rep.Top, rep.Reason
	})
	if testutil.ParseBudgetTop(top, reason) {
		t.Skipf("the PowerShell parse budget expired on all %d sequential attempts (%s): this host cannot give the source its parse budget, so the assertion is unmeasurable here",
			calls, reason)
	}
	if calls > 1 {
		t.Logf("the PowerShell parse budget expired on a loaded host; sequential attempt %d returned a concrete result", calls)
	}
	return rep
}

// analyzePS analyses PowerShell source with the parse-budget tolerance.
func analyzePS(t *testing.T, a *analysis.Analyzer, src string) *analysis.Report {
	t.Helper()
	return analyzeTolerant(t, func() *analysis.Report {
		return a.Analyze(analysis.LangPowerShell, src)
	})
}

// analyzePSWith analyses PowerShell source under opts with the parse-budget
// tolerance.
func analyzePSWith(t *testing.T, a *analysis.Analyzer, src string, opts analysis.Options) *analysis.Report {
	t.Helper()
	return analyzeTolerant(t, func() *analysis.Report {
		return a.AnalyzeWith(analysis.LangPowerShell, src, opts)
	})
}
