package bash_test

// The official bash installer corpus gate (roadmap T0.4, shvet spec §12.1):
// the seven installers are pinned byte-for-byte and asserted against the
// criteria that hold per §12.1 — every script is covered (an effect present
// or a sound degradation, never silence), concrete facts survive beside the
// degradation (a script is never wiped to a bare ⊤), nvm reports its real
// PrivEsc, and the scripts whose fetches the analysis reaches pin NetEgress.
// The scripts that download through function-local indirection are the
// documented residual (see manifest.json knownResidual): their
// no-under-reporting criterion is the shvet-side parity pin (§11.5).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/v0lka/flowsh/engine"
	bash "github.com/v0lka/flowsh/front/bash"
)

type bashScript struct {
	File      string `json:"file"`
	Source    string `json:"source"`
	SHA256    string `json:"sha256"`
	Downloads bool   `json:"downloads"`
	PrivEsc   bool   `json:"privEsc"`
	NetEgress bool   `json:"netEgress"`
}

type bashManifest struct {
	Description string       `json:"description"`
	Scripts     []bashScript `json:"scripts"`
}

func loadBashManifest(t *testing.T) []bashScript {
	t.Helper()
	for _, dir := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		data, err := os.ReadFile(filepath.Join(dir, "official", "bash", "manifest.json"))
		if err != nil {
			continue
		}
		var m bashManifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("official bash corpus manifest: %v", err)
		}
		if len(m.Scripts) != 7 {
			t.Fatalf("official bash corpus must pin exactly 7 scripts, manifest has %d", len(m.Scripts))
		}
		return m.Scripts
	}
	t.Fatal("official bash corpus manifest not found")
	return nil
}

func readBashScript(t *testing.T, s bashScript) string {
	t.Helper()
	for _, dir := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		data, err := os.ReadFile(filepath.Join(dir, "official", "bash", s.File))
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

// Pin one surviving concrete target per installer. For the documented
// download residuals, also pin an observed analysis limit for that fixture;
// the Bash report does not attribute those limits to a particular fetch.
var officialBashFacts = map[string]struct {
	kind         engine.EffectKind
	target       string
	residualNote string
}{
	"rustup.sh":           {engine.KindProcSpawn, "head", "dynamically-named command"},
	"homebrew-install.sh": {engine.KindProcSpawn, "cat", "case subject is not statically decidable"},
	"docker-install.sh":   {engine.KindProcSpawn, "echo", "case subject is not statically decidable"},
	"uv-install.sh":       {engine.KindProcSpawn, "curl", ""},
	"deno-install.sh":     {engine.KindProcSpawn, "unzip", "for-loop over a dynamically-known word list"},
	"ohmyzsh-install.sh":  {engine.KindProcSpawn, "git", ""},
	"nvm-install.sh":      {engine.KindPrivEsc, "list", ""},
}

// TestOfficialBashCorpusCovered pins §12.1 stability: every installer is
// covered (an effect present or a sound degradation — never silence) and
// never wiped to a bare ⊤: concrete facts (a filesystem write, a process
// spawn) survive beside the degradation causes §12.1 records.
func TestOfficialBashCorpusCovered(t *testing.T) {
	r := newResolver(t)
	for _, s := range loadBashManifest(t) {
		src := readBashScript(t, s)
		res := bash.ExecBash(src, r)
		if len(res.Effects) == 0 {
			t.Errorf("%s: silent miss — an installer must report its effects", s.File)
			continue
		}
		want, ok := officialBashFacts[s.File]
		if !ok {
			t.Fatalf("%s: missing fixture expectation", s.File)
		}
		if !slices.ContainsFunc(res.Effects, func(e engine.Effect) bool {
			return e.Kind == want.kind && !e.Target.IsTop() && e.Target.Contains(want.target)
		}) {
			t.Errorf("%s: missing %v on %q; effects=%v", s.File, want.kind, want.target, effectKeys(res))
		}
		if !hasKindBash(res, engine.KindFSWrite) && !hasKindBash(res, engine.KindProcSpawn) && !hasKindBash(res, engine.KindFSRead) {
			t.Errorf("%s: no filesystem or process effect survived; effects=%v", s.File, effectKeys(res))
		}
		if s.PrivEsc && !hasKindBash(res, engine.KindPrivEsc) {
			t.Errorf("%s: the §12.1 real-PrivEsc fact is missing; effects=%v", s.File, effectKeys(res))
		}
		if !s.PrivEsc && hasKindBash(res, engine.KindPrivEsc) {
			t.Errorf("%s: unexpected PrivEsc — update the manifest when behavior changes; effects=%v", s.File, effectKeys(res))
		}
		if s.NetEgress && !slices.ContainsFunc(res.Effects, func(e engine.Effect) bool {
			return e.Kind == engine.KindNetEgress && !e.Target.IsBottom()
		}) {
			t.Errorf("%s: the pinned download fact is missing; effects=%v", s.File, effectKeys(res))
		}
		// A script the manifest flags as downloading but whose fetch the
		// analysis does not reach (the function-indirection residual
		// knownResidual documents) must still degrade loudly — a conservative
		// report with the sink's ⊤ — so the residual can never silently
		// sharpen into a confident no-download verdict.
		if s.Downloads && !s.NetEgress {
			if !res.Conservative || !res.HasTop() || want.residualNote == "" || !slices.Contains(res.Notes, want.residualNote) {
				t.Errorf("%s: want conservative + ⊤ with residual diagnostic %q; conservative=%v top=%v notes=%q",
					s.File, want.residualNote, res.Conservative, res.Top, res.Notes)
			}
		}
	}
}
