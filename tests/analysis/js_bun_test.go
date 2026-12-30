package analysis_test

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/js"
	"github.com/v0lka/flowsh/internal/analysis"
	"github.com/v0lka/flowsh/policy"
)

func TestBunReportConsumers(t *testing.T) {
	p, err := policy.New(policy.Config{
		Unknown: policy.Deny,
		Effects: map[engine.EffectKind]policy.Action{
			engine.KindFSWrite:   policy.Allow,
			engine.KindStdio:     policy.Allow,
			engine.KindCodeExec:  policy.Review,
			engine.KindNetEgress: policy.Review,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src, key, reason string
		action           policy.Action
	}{
		{`Bun.write('/tmp/f', 'ok')`, "FSWrite|Direct|[/tmp/f]", "", policy.Allow},
		{`Bun.write('/tmp/f', data)`, "CodeExec|Direct|*;FSWrite|Direct|[/tmp/f]", "unsupported Bun write data", policy.Deny},
		{"import {$} from 'bun'; $`echo hi`", "CodeExec|Direct|[echo hi];Stdio|Direct|[hi]", "", policy.Review},
		{"Bun.$`echo ${cmd}`", "CodeExec|Direct|*", "JavaScript object-to-string conversion is unmodelled", policy.Deny},
		{`Bun.connect({hostname:'x'})`, "NetEgress|Direct|[x]", "", policy.Review},
		{`Bun.connect({hostname:'not an address'})`, "CodeExec|Direct|*", "unsupported JavaScript network destination", policy.Deny},
	} {
		t.Run(tc.src, func(t *testing.T) {
			r, err := api.Analyze(api.LangJavaScript, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			if r.ToolVersion != "flowsh/v3" || r.SchemaVersion != api.SchemaVersion || r.Canonical == nil || r.Canonical.Key != tc.key {
				t.Fatalf("unexpected report: %+v", r)
			}
			unknown := tc.reason != ""
			if r.Top || r.Conservative != unknown || r.HasTop() != unknown || r.Reason != tc.reason {
				t.Fatalf("unexpected degradation: %+v", r)
			}
			if got := p.Evaluate(r); got.Action != tc.action {
				t.Fatalf("decision %+v, want %v", got, tc.action)
			}
		})
	}
}

func TestBunMetadataLimit(t *testing.T) {
	a := mustAnalyzer(t)
	// Lazy handles exercise the metadata budget without filling the effect log.
	for _, n := range []int{1024, 1025} {
		r := a.Analyze(analysis.LangJavaScript, strings.Repeat(`Bun.file('a');`, n))
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		if r.Commands != 1024 || len(r.CommandCalls) != 1 || r.Conservative != (n > 1024) || r.HasTop() != (n > 1024) {
			t.Fatalf("%d sites: commands=%d calls=%d reason=%q", n, r.Commands, len(r.CommandCalls), r.Reason)
		}
		if n > 1024 && r.Reason != "JavaScript report metadata limit reached" {
			t.Fatalf("unexpected reason: %q", r.Reason)
		}
	}
}

func TestJavaScriptResolverDegradation(t *testing.T) {
	for _, tc := range []struct {
		effect engine.Effect
		reason string
	}{
		{engine.Effect{}, "invalid JavaScript resolver effect"},
		{engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeTop(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}, "JavaScript resolver reported unknown execution"},
	} {
		r := js.AnalyzeWith("input.js", "$`echo hi`", func(js.Call) js.Resolution {
			return js.Resolution{Handled: true, Effects: []engine.Effect{tc.effect}}
		})
		if !r.Conservative || r.Reason != tc.reason || len(r.Effects) == 0 {
			t.Fatalf("unexpected degradation: %+v", r)
		}
		for _, e := range r.Effects {
			if e.Validate() != nil || e.Kind != engine.KindCodeExec || !e.Target.IsTop() {
				t.Fatalf("invalid fallback: %+v", e)
			}
		}
	}
}
