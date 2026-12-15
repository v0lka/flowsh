package policy_test

// Shared helpers for the policy-decision pin sets: every set drives the public
// embedding surface (api.Analyze) and asserts the decision policy.New(cfg)
// reaches, so a change that reopens a pinned decision fails here.

import (
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/testutil"
	"github.com/v0lka/flowsh/policy"
)

// analyzeOK analyses src through the public embedding surface.
//
// A PowerShell parse that exhausts its wall-clock budget is a host-load
// artifact (ADR-0019, ADR-0022): the source is re-analysed sequentially and the
// first report that did not trip the budget is used. A concrete report or a ⊤
// for any other reason is returned untouched; only a host that trips on every
// sequential attempt skips, because the decision is unmeasurable there.
func analyzeOK(t *testing.T, lang api.Lang, src string) *api.Report {
	t.Helper()
	var rep *api.Report
	var err error
	top, reason, calls := testutil.RetryParseBudget(func() (bool, string) {
		rep, err = api.Analyze(lang, src)
		if err != nil {
			return false, ""
		}
		return rep.Top, rep.Reason
	})
	if err != nil {
		t.Fatalf("analyze %q: %v", src, err)
	}
	if testutil.ParseBudgetTop(top, reason) {
		t.Skipf("analyze %q: the PowerShell parse budget expired on all %d sequential attempts (%s): this host cannot give the source its parse budget, so the decision is unmeasurable here",
			src, calls, reason)
	}
	if calls > 1 {
		t.Logf("analyze %q: the PowerShell parse budget expired on a loaded host; sequential attempt %d returned a concrete report", src, calls)
	}
	return rep
}

// mustDecide evaluates rep under cfg and requires the given action.
func mustDecide(t *testing.T, cfg policy.Config, rep *api.Report, want policy.Action, what string) {
	t.Helper()
	p, err := policy.New(cfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	if got := p.Evaluate(rep); got.Action != want {
		t.Errorf("%s: decision %s, want %s (matches=%v, effects=%v)",
			what, got.Action, want, got.Matches, rep.Effects)
	}
}

// matchCodes collects the match codes a decision carries.
func matchCodes(t *testing.T, cfg policy.Config, rep *api.Report) []string {
	t.Helper()
	p, err := policy.New(cfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	dec := p.Evaluate(rep)
	codes := make([]string, 0, len(dec.Matches))
	for _, m := range dec.Matches {
		codes = append(codes, m.Code)
	}
	return codes
}

// contains reports whether codes includes want.
func contains(codes []string, want string) bool {
	for _, c := range codes {
		if c == want {
			return true
		}
	}
	return false
}

// effectOn reports whether rep carries an effect of kind on target.
func effectOn(rep *api.Report, kind engine.EffectKind, target string) bool {
	for _, e := range rep.Effects {
		if e.Kind == kind && e.Target.Contains(target) {
			return true
		}
	}
	return false
}
