package policy_test

// Shared helpers for the policy-decision pin sets: every set drives the public
// embedding surface (api.Analyze) and asserts the decision policy.New(cfg)
// reaches, so a change that reopens a pinned decision fails here.

import (
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/policy"
)

// analyzeOK analyses src through the public embedding surface.
func analyzeOK(t *testing.T, lang api.Lang, src string) *api.Report {
	t.Helper()
	rep, err := api.Analyze(lang, src)
	if err != nil {
		t.Fatalf("analyze %q: %v", src, err)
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

// report builds a minimal api.Report carrying one direct effect per kind.
func report(kinds ...engine.EffectKind) *api.Report {
	r := &api.Report{
		Tool: api.ToolName, ToolVersion: api.ToolVersion,
		SchemaVersion: api.SchemaVersion, Lang: string(api.LangBash),
	}
	for _, kind := range kinds {
		r.Effects = append(r.Effects, engine.Effect{
			Kind: kind, Mode: engine.ModeDirect, Target: engine.ScopeOf("/work/file"),
		})
	}
	return r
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
