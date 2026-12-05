package bash_test

import (
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
)

func TestLddBinaryOperandStaysConservative(t *testing.T) {
	const binary = "/tmp/flowsh-example.bin"
	// Synthetic analyzer inputs only; no binary is opened or executed.
	for _, src := range []string{"ldd " + binary, "/usr/bin/ldd -v -- " + binary} {
		t.Run(src, func(t *testing.T) {
			r, err := api.Analyze(api.LangBash, src)
			if err != nil {
				t.Fatal(err)
			}
			var read, spawn, unknown bool
			for _, e := range r.Effects {
				switch e.Kind {
				case engine.KindFSRead:
					read = e.Mode == engine.ModeDirect && e.Target.Contains(binary)
				case engine.KindProcSpawn:
					spawn = e.Mode == engine.ModeDirect && e.Target.Contains(binary)
				case engine.KindCodeExec:
					unknown = unknown || e.Target.IsTop()
				}
			}
			if !r.Conservative || !unknown || !read || !spawn {
				t.Errorf("want conservative CodeExec(top) alongside direct read/spawn effects; got %+v", r.Effects)
			}
		})
	}
}

func TestLddVersionFlagsStayBounded(t *testing.T) {
	for _, src := range []string{"ldd --version", "ldd -V"} {
		t.Run(src, func(t *testing.T) {
			r, err := api.Analyze(api.LangBash, src)
			if err != nil {
				t.Fatal(err)
			}
			stdio := false
			for _, e := range r.Effects {
				switch e.Kind {
				case engine.KindStdio:
					stdio = true
				case engine.KindCodeExec, engine.KindFSRead:
					t.Errorf("version flag must not inspect or run a binary operand; got %+v", e)
				}
			}
			if r.Conservative || !stdio {
				t.Errorf("want a bounded Stdio effect; got %+v", r.Effects)
			}
		})
	}
}
