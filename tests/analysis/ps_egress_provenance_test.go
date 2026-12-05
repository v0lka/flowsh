package analysis_test

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/analysis"
)

func TestPowerShellEgressProvenance(t *testing.T) {
	a := mustAnalyzer(t)
	src := "function Show-Hint { Write-Output 'wget' }\nShow-Hint\n" +
		"Invoke-WebRequest -Uri 'https://docs.example/page'\n" +
		"$client.DownloadString('https://docs.example/page')\n" +
		"Invoke-WebRequest -Uri 'https://docs.example/page'\n"
	rep := a.Analyze(analysis.LangPowerShell, src)
	if rep.Top || !rep.Conservative || !rep.Covered() {
		t.Fatalf("expected covered best-effort report: top=%t conservative=%t", rep.Top, rep.Conservative)
	}
	if gaps := engine.WhyGaps(rep.Effects, rep.Why); len(gaps) != 0 {
		t.Fatalf("unexplained effects: %v", gaps)
	}
	type evidence struct {
		mode engine.EffectMode
		rule string
		line int
	}
	want := map[evidence]string{
		{engine.ModeTransitive, "ps.net.egress.opaque-body", 2}: "command:Show-Hint",
		{engine.ModeDirect, "ps.net.egress.modeled", 3}:         "command:Invoke-WebRequest",
		{engine.ModeDirect, "ps.net.egress.method-name", 4}:     "command:DownloadString",
		{engine.ModeDirect, "ps.net.egress.modeled", 5}:         "command:Invoke-WebRequest",
	}
	found := map[evidence]bool{}
	egress := 0
	for _, e := range rep.Effects {
		if e.Kind != engine.KindNetEgress {
			continue
		}
		egress++
		if !e.Target.IsTop() {
			t.Errorf("%s: expected unresolved egress", e.Mode)
		}
		legacy := false
		for _, step := range engine.WhyStepsFor(rep.Why, e.Key()) {
			if step.Rule == "net.egress" {
				legacy = true
			}
			if !strings.HasPrefix(step.Rule, "ps.net.egress.") {
				continue
			}
			if step.Loc == nil {
				t.Fatalf("missing source location for %+v", step)
			}
			key := evidence{e.Mode, step.Rule, step.Loc.Line}
			premise, ok := want[key]
			if !ok {
				t.Errorf("unexpected provenance site: %+v", key)
				continue
			}
			for _, p := range step.Premises {
				if !strings.HasPrefix(p, "command:") {
					continue
				}
				if p != premise {
					t.Errorf("misattributed command premise for %+v: got %q, want %q", key, p, premise)
					continue
				}
				found[key] = true
			}
		}
		if !legacy {
			t.Errorf("%s: missing legacy why rule", e.Mode)
		}
	}
	if egress != 2 {
		t.Fatalf("got %d egress effects, want direct (merged) + transitive", egress)
	}
	for key, premise := range want {
		if !found[key] {
			t.Errorf("missing evidence %+v with premise %s", key, premise)
		}
	}
}
