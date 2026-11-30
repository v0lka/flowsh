package ps_test

// The official posh corpus gate (roadmap T0.1/T0.3, shvet spec §11.5/§12.2):
// every pinned official installer parses fully — zero full parse failures —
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
	"testing"

	"github.com/v0lka/flowsh/engine"
	ps "github.com/v0lka/flowsh/front/ps"
)

type officialScript struct {
	File      string   `json:"file"`
	Source    string   `json:"source"`
	SHA256    string   `json:"sha256"`
	Downloads bool     `json:"downloads"`
	Primitive []string `json:"primitives"`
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

// TestOfficialPoshCorpusParsesFully is T0.1's acceptance criterion: 6/6
// official posh corpus scripts parse fully — 0 parse failures.
func TestOfficialPoshCorpusParsesFully(t *testing.T) {
	for _, s := range loadOfficialManifest(t) {
		src := readOfficialScript(t, s)
		p := (ps.Parse)(s.File, src)
		if p.Top {
			t.Errorf("%s: full parse failure: %s", s.File, p.Reason)
		}
	}
}

// TestOfficialPoshDownloadsReportNetEgress is T0.3's under-reporting
// criterion (spec §11.5): every posh corpus script with a real download
// surfaces that download — as a modeled NetEgress effect (a cmdlet or alias
// spelling the tables model) or as the honest conservative ⊤ that covers an
// unmodeled application (`curl.exe` runs the real curl binary, not the
// `curl` alias). The failure mode this pins is silence — a script that
// downloads but reports no network effect and no covering ⊤ at all.
func TestOfficialPoshDownloadsReportNetEgress(t *testing.T) {
	for _, s := range loadOfficialManifest(t) {
		src := readOfficialScript(t, s)
		p := (ps.Parse)(s.File, src)
		if p.Top {
			t.Errorf("%s: full parse failure: %s", s.File, p.Reason)
			continue
		}
		r := (ps.Lower)(p)
		if !cov(r) {
			t.Errorf("%s: not covered (neither an effect nor ⊤)", s.File)
			continue
		}
		if s.Downloads && !hasKind(r, engine.KindNetEgress) && !r.Conservative {
			t.Errorf("%s: downloads via %v but the report carries neither a NetEgress effect nor the conservative ⊤ that covers the unmodeled application — under-reporting (spec §11.5)",
				s.File, s.Primitive)
		}
		if !r.Conservative {
			t.Errorf("%s: an installer of this shape must stay conservative; effects=%+v", s.File, r.Effects)
		}
	}
}
