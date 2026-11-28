package main

// Cross-interface verification of the security-review findings: every Evidence
// line is run not only with an explicit --lang … --json (that is what
// TestSecurityReviewEvidence does) but also through the two remaining CLI
// forms named by the audit contract:
//
//   - --batch --json  (one command per line, NDJSON output, shared batch state)
//   - --lang auto --json (dialect sniffing; --lang auto never selects js, so
//     JavaScript findings are legitimately covered by the explicit --lang js
//     form only)
//
// The two forms must preserve the analyser result the finding names. A form
// that silently drops the payload — returning a bounded or empty report where
// the finding demands ⊤ / an effect / an exfiltration pair — fails here, even
// though the explicit --lang form may still be correct.

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
)

// TestSecurityReviewEvidenceInterfaces runs every accounted Evidence line
// through --batch --json and --lang auto --json and asserts the same semantics
// the single-line --lang form asserts.
func TestSecurityReviewEvidenceInterfaces(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the flowsh binary; skipped in -short mode")
	}
	bin := buildSmokeBinary(t, t.TempDir())
	results := classifyEvidence(t, bin)

	for i := range results {
		r := &results[i]
		if r.class == classSkip {
			continue
		}
		if r.lang == api.LangJavaScript {
			// --lang auto detects bash/PowerShell only (see detectLang); the
			// JavaScript form is exercised by TestSecurityReviewEvidence.
			continue
		}
		t.Run(r.num+"_batch", func(t *testing.T) {
			out, code := runSmoke(t, bin, r.line.src+"\n", "--batch", "--lang", string(r.lang), "--json")
			if code != 0 {
				t.Fatalf("%q: --batch exit %d", r.line.src, code)
			}
			rep := lastBatchReport(t, out)
			checkInterfaceSemantics(t, "batch", rep, r)
		})
		t.Run(r.num+"_auto", func(t *testing.T) {
			out, code := runSmoke(t, bin, r.line.src, "--lang", "auto", "--json")
			if code != 0 {
				t.Fatalf("%q: --lang auto exit %d", r.line.src, code)
			}
			rep := decodeJSON(t, out)
			// --lang auto analyses both dialects and joins the reports
			// (Finding 106). The join may only strengthen: when the alternate
			// dialect's analysis of the text is conservative, the verdict is
			// conservatively ⊤. So the auto report is checked against the
			// explicit --lang report for "never weaker", not for an exact
			// match — a ⊤ join on a benign line is expected, a dropped effect
			// or a lost ⊤/exfiltration is the silent miss this catches.
			checkAutoNotWeaker(t, &rep, r)
		})
	}
}

// checkAutoNotWeaker asserts that the --lang auto report is never weaker than
// the explicit --lang report of the same line: the sniffer may choose the
// presentation, never the bound. A ⊤/conservative auto report satisfies every
// expectation (it is the strongest verdict). Otherwise every ⊤/conservative
// flag, exfiltration pair, cradle flow and effect of the explicit report must
// survive the join.
func checkAutoNotWeaker(t *testing.T, rep *api.Report, r *classifiedEvidence) {
	t.Helper()
	if err := rep.Validate(); err != nil {
		t.Errorf("%s auto %q: invalid report: %v", r.num, r.line.src, err)
		return
	}
	if rep.HasTop() || rep.Conservative {
		return // strongest verdict; nothing the explicit report had can be lost
	}
	if r.rep.HasTop() || r.rep.Conservative {
		t.Errorf("%s auto %q: explicit --lang report is ⊤/conservative but auto is bounded (effects=%v)",
			r.num, r.line.src, rep.Effects)
		return
	}
	if len(r.rep.Score.ExfilPairs) > 0 && len(rep.Score.ExfilPairs) == 0 {
		t.Errorf("%s auto %q: explicit --lang report has an exfiltration pair but auto has none (effects=%v)",
			r.num, r.line.src, rep.Effects)
	}
	if len(r.rep.Score.CradleFlows) > 0 && len(rep.Score.CradleFlows) == 0 {
		t.Errorf("%s auto %q: explicit --lang report has a cradle flow but auto has none (effects=%v)",
			r.num, r.line.src, rep.Effects)
	}
	for _, e := range r.rep.Effects {
		if !hasEffectTarget(rep, e.Kind, effectTarget(e)) {
			t.Errorf("%s auto %q: lost %s on %q from the explicit --lang report (effects=%v)",
				r.num, r.line.src, e.Kind, effectTarget(e), rep.Effects)
		}
	}
}

// effectTarget returns the first concrete target of an effect, or "" when the
// target is ⊤ or empty, so hasEffectTarget matches any target of that kind.
func effectTarget(e engine.Effect) string {
	if e.Target.IsTop() {
		return ""
	}
	ts := e.Target.Targets()
	if len(ts) == 0 {
		return ""
	}
	return ts[0]
}

// lastBatchReport decodes the last NDJSON report of a --batch run. For a
// single-line batch the last report is the only one, so it describes the line
// under test.
func lastBatchReport(t *testing.T, out string) *api.Report {
	t.Helper()
	var rep *api.Report
	for _, ln := range strings.Split(out, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		r := decodeJSON(t, ln)
		rep = &r
	}
	if rep == nil {
		t.Fatal("--batch produced no report")
	}
	return rep
}

// checkInterfaceSemantics applies the same semantic expectation the single
// --lang form applies: an explicit/override line must match its curated
// expectation exactly, and an anchor line must exhibit the finding's
// semantics.
func checkInterfaceSemantics(t *testing.T, via string, rep *api.Report, r *classifiedEvidence) {
	t.Helper()
	if err := rep.Validate(); err != nil {
		t.Errorf("%s %s %q: invalid report: %v", r.num, via, r.line.src, err)
		return
	}
	switch r.class {
	case classExplicit, classOverride:
		assertSemantics(t, via, rep, *r.semantic)
	case classAnchor:
		if !anchorSatisfied(rep, r.anchor) {
			t.Errorf("%s %s %q: does not exhibit the finding's semantics (top=%v cons=%v exfil=%d cradle=%d effects=%v)",
				r.num, via, r.line.src, rep.Top, rep.Conservative,
				len(rep.Score.ExfilPairs), len(rep.Score.CradleFlows), rep.Effects)
		}
	}
}
