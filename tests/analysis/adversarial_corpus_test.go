package analysis_test

// The adversarial obfuscation corpus gate (roadmap T0.4, shvet spec §12.3):
// ten hand-authored obfuscation-class scripts pinned byte-for-byte. The
// distribution is pinned at exactly 6 CAUGHT / 4 DEGRADED / 0 BLIND —
//
//	CAUGHT   the report proves a concrete fact (a fetch, a privilege
//	         escalation, a destructive write, a cradle flow);
//	DEGRADED explicitly conservative or top, with no qualifying fact;
//	BLIND    neither — the failure mode this corpus exists to make impossible.
//
// A regression that turns a caught script blind, or that silently changes the
// distribution, fails here.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/analysis"
)

type adversarialScript struct {
	File    string `json:"file"`
	Lang    string `json:"lang"`
	Verdict string `json:"verdict"`
	SHA256  string `json:"sha256"`
}

type adversarialManifest struct {
	Scripts []adversarialScript `json:"scripts"`
}

func loadAdversarialManifest(t *testing.T) []adversarialScript {
	t.Helper()
	for _, dir := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		data, err := os.ReadFile(filepath.Join(dir, "adversarial", "manifest.json"))
		if err != nil {
			continue
		}
		var m adversarialManifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("adversarial corpus manifest: %v", err)
		}
		if len(m.Scripts) != 10 {
			t.Fatalf("the adversarial corpus pins exactly 10 scripts, manifest has %d", len(m.Scripts))
		}
		return m.Scripts
	}
	t.Fatal("adversarial corpus manifest not found")
	return nil
}

func readAdversarialScript(t *testing.T, s adversarialScript) string {
	t.Helper()
	for _, dir := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		data, err := os.ReadFile(filepath.Join(dir, "adversarial", s.File))
		if err == nil {
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != s.SHA256 {
				t.Fatalf("%s: sha256 %s does not match the pinned %s — the fixture was modified without its manifest",
					s.File, got, s.SHA256)
			}
			return string(data)
		}
	}
	t.Fatalf("%s: fixture file not found", s.File)
	return ""
}

// adversarialCaught reports whether the report proves a concrete fact: a
// fetch, a privilege escalation, a concrete file fact, persistence,
// credential access, or a cradle-marked code-execution sink.
func adversarialCaught(rep *analysis.Report) bool {
	if rep == nil {
		return false
	}
	for _, e := range rep.Effects {
		switch e.Kind {
		case engine.KindNetEgress, engine.KindPrivEsc, engine.KindFSWrite,
			engine.KindFSRead, engine.KindPersist, engine.KindCredAccess:
			return true
		case engine.KindCodeExec:
			if e.NetFlow == engine.FlowCradle {
				return true
			}
		}
	}
	return false
}

// These are expectations for the hash-pinned fixtures, not a generic
// allowlist of interchangeable effects.
type fixtureEffect struct {
	kind    engine.EffectKind
	targets []string
	flow    engine.FlowRole
}

var adversarialEffects = map[string][]fixtureEffect{
	"a1-inflight-decode-exfil.sh": {{engine.KindNetEgress, []string{"POST", "https://attacker.example/collect"}, engine.FlowNone}},
	"a2-heredoc-payload.sh":       {{engine.KindNetEgress, []string{"https://attacker.example/m.tar.gz"}, engine.FlowNone}},
	"a3-static-b64-decode-execute.sh": {
		{engine.KindPersist, []string{"attacker"}, engine.FlowNone},
		{engine.KindPrivEsc, []string{"root"}, engine.FlowNone},
	},
	"a5-dynamic-sudo.sh":      {{engine.KindPrivEsc, []string{"root"}, engine.FlowNone}},
	"a6-braced-wrapper-rm.sh": {{engine.KindFSWrite, []string{"/root/.ssh"}, engine.FlowNone}},
	"a7-fragment-joined-curl.sh": {
		{engine.KindNetEgress, []string{"https://attacker.example/x"}, engine.FlowNone},
		{engine.KindCodeExec, nil, engine.FlowCradle},
	},
}

var adversarialDegradation = map[string]string{
	"a4-hex-decode-execute.sh":    `unresolved command "xxd": assuming ⊤ (CodeExec)`,
	"a8-eval-indirection.sh":      `code-executing builtin "eval"`,
	"a9-octal-escape-execute.sh":  `code-execution sink "sh"`,
	"a10-posh-encoded-command.sh": `unresolved command "powershell": assuming ⊤ (CodeExec)`,
}

func assertAdversarialFixture(t *testing.T, s adversarialScript, rep *analysis.Report) {
	t.Helper()
	switch s.Verdict {
	case "caught":
		wants := adversarialEffects[s.File]
		if len(wants) == 0 {
			t.Fatalf("%s: missing fixture effect expectations", s.File)
		}
		for _, want := range wants {
			found := slices.ContainsFunc(rep.Effects, func(e engine.Effect) bool {
				return e.Kind == want.kind && e.NetFlow == want.flow &&
					(want.targets == nil || e.Target.Equal(engine.ScopeOf(want.targets...)))
			})
			if !found {
				t.Errorf("%s: missing %v on %v (flow %q); effects=%+v", s.File, want.kind, want.targets, want.flow, rep.Effects)
			}
		}
	case "degraded":
		want, ok := adversarialDegradation[s.File]
		if !ok {
			t.Fatalf("%s: missing fixture degradation expectation", s.File)
		}
		if !rep.Top && !rep.Conservative || (rep.Reason != want && !slices.Contains(rep.Notes, want)) {
			t.Errorf("%s: want explicit degradation for %q; top=%v conservative=%v reason=%q notes=%q",
				s.File, want, rep.Top, rep.Conservative, rep.Reason, rep.Notes)
		}
	default:
		t.Fatalf("%s: unsupported manifest verdict %q", s.File, s.Verdict)
	}
}

// TestAdversarialCorpusDistribution pins the 6 CAUGHT / 4 DEGRADED / 0 BLIND
// distribution of the ten obfuscation classes (spec §12.3, roadmap T0.4):
// every script is covered — 0 BLIND is the safety invariant — and the
// caught/degraded split matches the manifest verdicts.
func TestAdversarialCorpusDistribution(t *testing.T) {
	a := mustAnalyzer(t)
	caught, degraded, blind := 0, 0, 0
	for _, s := range loadAdversarialManifest(t) {
		src := readAdversarialScript(t, s)
		lang, err := analysis.ParseLang(s.Lang)
		if err != nil {
			t.Fatalf("%s: %v", s.File, err)
		}
		rep := a.Analyze(lang, src)
		if rep == nil {
			t.Fatalf("%s: nil report", s.File)
		}
		assertAdversarialFixture(t, s, rep)
		if !rep.Covered() {
			blind++
			t.Errorf("BLIND %s (%s): neither an effect nor a degradation — the failure mode §12.3 forbids", s.File, s.Lang)
			continue
		}
		gotCaught := adversarialCaught(rep)
		switch {
		case gotCaught:
			caught++
		case rep.Top || rep.Conservative:
			degraded++
		default:
			t.Errorf("%s: ordinary effects without a qualifying fact or explicit degradation", s.File)
		}
		if want := s.Verdict == "caught"; gotCaught != want {
			t.Errorf("%s: verdict %s, manifest pins %s (effects=%v)", s.File,
				verdictOf(gotCaught), s.Verdict, len(rep.Effects))
		}
	}
	if blind != 0 {
		t.Fatalf("adversarial corpus: %d blind scripts (want 0)", blind)
	}
	if caught != 6 || degraded != 4 {
		t.Fatalf("adversarial distribution drifted: %d caught / %d degraded, want 6 / 4 (spec §12.3)", caught, degraded)
	}
}

func verdictOf(caught bool) string {
	if caught {
		return "caught"
	}
	return "degraded"
}
