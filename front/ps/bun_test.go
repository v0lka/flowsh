package ps

import (
	"slices"
	"testing"

	"github.com/v0lka/flowsh/engine"
)

func TestBunArgv(t *testing.T) {
	for _, tc := range []struct {
		name, src, want string
		args            []string
	}{
		{"order", `bun fmt --no-script --check 'src dir' > log`, "bun", []string{"fmt", "--no-script", "--check", "src dir"}},
		{"paths", `BuN.EXE build "a b.ts" --outdir 'out dir' --minify 2> log`, "bun", []string{"build", "a b.ts", "--outdir", "out dir", "--minify"}},
		{"inline", `bunx --bun tool -x >log`, "bunx", []string{"--bun", "tool", "-x"}},
		{"empty", `bunx.exe tool '' '$literal' >> log`, "bunx", []string{"tool", "", "$literal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			r := LowerWith(parseOK(t, tc.src), Options{Bun: func(name string, args []string, pos Pos) *Result {
				calls++
				if name != tc.want || !slices.Equal(args, tc.args) || pos.Line != 1 {
					t.Errorf("Bun(%q) got %q %q at %+v, want %q %q on line 1", tc.src, name, args, pos, tc.want, tc.args)
				}
				return &Result{Effects: []engine.Effect{topEffect(engine.ModeDirect)}, Conservative: true, Notes: []string{"handled"}}
			}})
			if calls != 1 || !r.Conservative || !slices.Contains(r.Notes, "handled") || len(effectsOfKind(r, engine.KindFSWrite)) != 1 || len(effectsOfKind(r, engine.KindCodeExec)) != 1 {
				t.Errorf("LowerWith(%q) calls=%d result=%+v, want one handler effect and redirect write", tc.src, calls, r)
			}
		})
	}
}

func TestBunFallback(t *testing.T) {
	for _, src := range []string{`bun fmt $missing`, `bun build "$env:TEMP/a.ts"`, `bunx @args`, `function bun.exe { }; bun.exe fmt src`, `bun.cmd fmt src`, `./bun fmt src`, `Set-Alias b bun; b fmt src`, `Set-Alias bun bunx; bun fmt src`} {
		t.Run(src, func(t *testing.T) {
			r := LowerWith(parseOK(t, src), Options{Bun: func(string, []string, Pos) *Result {
				t.Errorf("LowerWith(%q) called Bun, want no dispatch", src)
				return nil
			}})
			if !r.Conservative || len(effectsOfKind(r, engine.KindCodeExec)) == 0 {
				t.Errorf("LowerWith(%q) = %+v, want conservative CodeExec", src, r)
			}
		})
	}
	for _, handler := range []BunHandler{nil, func(string, []string, Pos) *Result { return nil }} {
		r := LowerWith(parseOK(t, `bun pm hash > log`), Options{Bun: handler})
		if !r.Conservative || len(effectsOfKind(r, engine.KindCodeExec)) == 0 || len(effectsOfKind(r, engine.KindFSWrite)) == 0 {
			t.Errorf("LowerWith(bun pm hash > log) = %+v, want conservative CodeExec and write", r)
		}
	}
}
