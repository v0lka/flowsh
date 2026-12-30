package analysis_test

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/analysis"
)

func TestBunCLIEffects(t *testing.T) {
	a := mustAnalyzer(t)
	for _, tc := range []struct {
		name         string
		kind         engine.EffectKind
		target       string
		conservative bool
	}{
		{"bun app.ts", engine.KindFSRead, "app.ts", true},
		{"bun run --preload setup.ts dev", engine.KindFSRead, "setup.ts", true},
		{"bun x -p typescript tsc", engine.KindProcSpawn, "tsc", true},
		{"bun install", engine.KindFSRead, "package.json", true},
		{"bun i", engine.KindFSWrite, "node_modules", true},
		{"bun ci --ignore-scripts", engine.KindFSRead, "bun.lock", false},
		{"bun rm lib", engine.KindFSMeta, "lib", false},
		{"bun prune", engine.KindFSMeta, "node_modules", false},
		{"bun publish --registry=https://packages.example.org", engine.KindNetEgress, "https://packages.example.org", true},
		{"bun init --no-install", engine.KindFSWrite, "package.json", false},
		{"bun create starter project", engine.KindFSWrite, "project", true},
		{"bun test --coverage", engine.KindFSWrite, "coverage", true},
		{"bun test --coverage --coverage-dir=reports", engine.KindFSWrite, "reports", true},
		{"bun build a.ts --outdir dist", engine.KindFSWrite, "dist", true},
		{"bun build a.ts --outfile=b.js", engine.KindFSWrite, "b.js", true},
		{"bun compile --outfile app a.ts", engine.KindFSRead, "a.ts", true},
		{"bun check src", engine.KindFSRead, "src", true},
		{"bun fmt src", engine.KindFSWrite, "src", true},
		{"bun fmt --no-script --check src", engine.KindFSRead, "src", false},
		{"bun lint --fix src", engine.KindFSWrite, "src", true},
		{"bun pm pkg set x=y", engine.KindFSWrite, "package.json", false},
		{"bun pm hash", engine.KindFSRead, "bun.lock", false},
		{"bun build $src --outdir dist", engine.KindFSWrite, "dist", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := a.Analyze(analysis.LangBash, tc.name)
			mustEffect(t, r, tc.kind, tc.target, tc.name)
			if r.Top || r.Conservative != tc.conservative || topCodeExec(r) != tc.conservative {
				t.Errorf("Analyze(%q) = top %t conservative %t effects %v, want local uncertainty %t", tc.name, r.Top, r.Conservative, r.Effects, tc.conservative)
			}
		})
	}
}

func TestBunCLIBoundaries(t *testing.T) {
	a := mustAnalyzer(t)
	for _, src := range []string{"bun run build -- add pkg --outdir dist", "bun dev install lodash", "bun exec 'add pkg'", "bun -e add pkg", "bun --eval=add install", "bun run dev --watch --coverage", "bun fmt --check src", "bun lint src", "bun $cmd add pkg"} {
		t.Run(src, func(t *testing.T) {
			r := a.Analyze(analysis.LangBash, src)
			if !topCodeExec(r) || !r.Conservative {
				t.Errorf("Analyze(%q) = %v, want unknown execution", src, r.Effects)
			}
			for _, e := range r.Effects {
				if e.Kind == engine.KindFSWrite || e.Kind == engine.KindNetEgress {
					t.Errorf("Analyze(%q) = %v, want no write or install", src, r.Effects)
				}
			}
		})
	}
	r := a.Analyze(analysis.LangBash, "bunx tsc -b")
	if _, ok := callArgs(r, "tsc"); !ok {
		t.Errorf("Analyze(bunx tsc -b) = %v, want tsc", r.CommandCalls)
	}
}
