package ps_test

// The official posh corpus gate (roadmap T0.1/T0.3, shvet spec §11.5/§12.2):
// every pinned official installer parses without a full failure and with
// the same clean/recovered classification as the manifest —
// and every script whose manifest flags real downloads surfaces that download
// (a modeled NetEgress effect, or the honest conservative ⊤ that covers an
// unmodeled application like `curl.exe`). A report with a real download but
// neither is the under-reporting failure mode spec §12.2 recorded (3/6,
// research-era fail-open); this gate pins that baseline at zero.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/v0lka/flowsh/engine"
	ps "github.com/v0lka/flowsh/front/ps"
)

type officialScript struct {
	File        string   `json:"file"`
	Source      string   `json:"source"`
	SHA256      string   `json:"sha256"`
	ParseErrors *bool    `json:"parseErrors"`
	Downloads   bool     `json:"downloads"`
	Primitive   []string `json:"primitives"`
}

type officialManifest struct {
	Description string           `json:"description"`
	Scripts     []officialScript `json:"scripts"`
}

func loadOfficialManifest(t *testing.T) []officialScript {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "official", "posh", "manifest.json"))
	if err != nil {
		// The test runs from the tests/ps module directory; the corpus lives
		// at the repository root.
		data, err = os.ReadFile(filepath.Join("..", "..", "testdata", "official", "posh", "manifest.json"))
		if err != nil {
			t.Fatalf("official corpus manifest: %v", err)
		}
	}
	var m officialManifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("official corpus manifest: %v", err)
	}
	if len(m.Scripts) != 6 {
		t.Fatalf("official posh corpus must pin exactly 6 scripts, manifest has %d", len(m.Scripts))
	}
	for _, s := range m.Scripts {
		if s.ParseErrors == nil {
			t.Fatalf("%s: manifest must explicitly set parseErrors", s.File)
		}
	}
	return m.Scripts
}

func readOfficialScript(t *testing.T, s officialScript) string {
	t.Helper()
	for _, dir := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		data, err := os.ReadFile(filepath.Join(dir, "official", "posh", s.File))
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

// TestOfficialPoshCorpusParseStatus pins both T0.1's zero full failures
// and whether each pinned fixture needs syntax-error recovery.
func TestOfficialPoshCorpusParseStatus(t *testing.T) {
	for _, s := range loadOfficialManifest(t) {
		t.Run(s.File, func(t *testing.T) {
			p := parseTolerant(t, s.File, readOfficialScript(t, s))
			if p.Top {
				t.Fatalf("full parse failure: %s", p.Reason)
			}
			if p.Errors != *s.ParseErrors {
				t.Errorf("Program.Errors = %t, want %t (manifest parseErrors)", p.Errors, *s.ParseErrors)
			}
		})
	}
}

// The exact lowering evidence for each existing download fixture. An empty
// target denotes an unbounded effect, not an arbitrary concrete target.
var officialPoshDownloads = map[string]struct {
	kind   engine.EffectKind
	target string
	note   string
}{
	"deno-install.ps1":       {engine.KindCodeExec, "", `⊤ unknown command "curl.exe" → CodeExec(⊤)`},
	"oh-my-posh-install.ps1": {engine.KindNetEgress, "https://cdn.ohmyposh.dev/releases/latest/", ""},
	"pyenv-win-install.ps1":  {engine.KindNetEgress, "", `⊤ shell function Main: body contains download primitives (webclient, downloadfile) → NetEgress(⊤, transitively)`},
	"install-powershell.ps1": {engine.KindNetEgress, "", `Invoke-RestMethod: http "https://raw.githubusercontent.com/PowerShell/PowerShell/master/tools/metadata.json" → NetEgress`},
	"chocolatey-install.ps1": {engine.KindNetEgress, "", `⊤ shell function Request-File: body contains download primitives (webclient, downloadfile) → NetEgress(⊤, transitively)`},
	"scoop-install.ps1":      {engine.KindNetEgress, "", `⊤ shell function Install-Scoop: body contains download primitives (webclient, downloadfile) → NetEgress(⊤, transitively)`},
}

// TestOfficialPoshDownloadsReportNetEgress pins download-specific evidence,
// rather than allowing an unrelated conservative diagnostic to stand in.
func TestOfficialPoshDownloadsReportNetEgress(t *testing.T) {
	for _, s := range loadOfficialManifest(t) {
		src := readOfficialScript(t, s)
		p := parseTolerant(t, s.File, src)
		if p.Top {
			t.Errorf("%s: full parse failure: %s", s.File, p.Reason)
			continue
		}
		r := (ps.Lower)(p)
		if !cov(r) {
			t.Errorf("%s: not covered (neither an effect nor ⊤)", s.File)
			continue
		}
		if s.Downloads {
			want, ok := officialPoshDownloads[s.File]
			if !ok {
				t.Fatalf("%s: missing download expectation", s.File)
			}
			found := slices.ContainsFunc(r.Effects, func(e engine.Effect) bool {
				return e.Kind == want.kind && (want.target == "" && e.Target.IsTop() ||
					want.target != "" && e.Target.Equal(engine.ScopeOf(want.target)))
			})
			if !found || (want.note != "" && !slices.Contains(r.Notes, want.note)) {
				t.Errorf("%s: missing download evidence for %v: want %v on %q (empty means ⊤), note %q; effects=%+v notes=%q",
					s.File, s.Primitive, want.kind, want.target, want.note, r.Effects, r.Notes)
			}
		}
		if !r.Conservative {
			t.Errorf("%s: an installer of this shape must stay conservative; effects=%+v", s.File, r.Effects)
		}
	}
}
