package analysis_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"
)

func TestPowerShellBunShellParity(t *testing.T) {
	a := mustAnalyzer(t)
	for _, tc := range []struct{ name, want string }{
		{name: "bun build 'src file.ts' --outfile 'out file.js'", want: "CodeExec|Direct|*;FSRead|Direct|[src file.ts];FSWrite|Direct|[out file.js]"},
		{name: "bun pm hash > result.txt", want: "FSRead|Direct|[bun.lock];FSWrite|Direct|[result.txt]"},
		{name: "bunx -p typescript tsc", want: "ProcSpawn|Direct|[tsc]"},
		{name: "bun x -p typescript tsc", want: "CodeExec|Direct|*;FSWrite|Direct|[typescript];NetEgress|Direct|[typescript];ProcSpawn|Direct|[tsc]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, lang := range []analysis.Lang{analysis.LangBash, analysis.LangPowerShell} {
				r := a.Analyze(lang, tc.name)
				if r.Canonical == nil || r.Canonical.Key != tc.want || r.Top || r.Conservative != strings.HasPrefix(tc.want, "CodeExec|Direct|*") {
					t.Errorf("Analyze(%s, %q) = %+v conservative=%t top=%t, want %q without whole-unit top", lang, tc.name, r.Canonical, r.Conservative, r.Top, tc.want)
				}
			}
		})
	}
}

func TestPowerShellBunBoundaries(t *testing.T) {
	a := mustAnalyzer(t)
	for _, tc := range []struct {
		name, want       string
		wantConservative bool
	}{
		{`bun build a.ts --outfile $missing`, "CodeExec|Direct|*", true},
		{`$p='src'; bun fmt $p`, "CodeExec|Direct|*", true},
		{`bunx @args`, "CodeExec|Direct|*", true},
		{`function bun { Get-Content local.txt }; bun pm hash`, "CodeExec|Transitive|*", true},
		{`Set-Alias bun Get-Content; bun pm hash`, "FSRead|Direct|[hash,pm]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := a.Analyze(analysis.LangPowerShell, tc.name)
			if r.Canonical == nil || r.Canonical.Key != tc.want || r.Conservative != tc.wantConservative || r.Top {
				t.Errorf("Analyze(posh, %q) = %+v conservative=%t top=%t, want %q conservative=%t top=false", tc.name, r.Canonical, r.Conservative, r.Top, tc.want, tc.wantConservative)
			}
		})
	}
}

func TestPowerShellBunReport(t *testing.T) {
	const src = `bun build a.ts --outfile 'out file.js'`
	r := mustAnalyzer(t).Analyze(analysis.LangPowerShell, src)
	const want = "CodeExec|Direct|*;FSRead|Direct|[a.ts];FSWrite|Direct|[out file.js]"
	if r.Canonical == nil || r.Canonical.Key != want || !r.Conservative || r.Top || len(r.Notes) == 0 || len(r.Why) == 0 {
		t.Errorf("Analyze(posh, %q) = %+v, want %q with local uncertainty, notes and evidence", src, r, want)
	}
	if r.Commands != 1 || r.Resolution.Kind != "" || len(r.CommandCalls) != 0 || len(r.Destructive) != 0 || r.Reason != "" {
		t.Errorf("Analyze(posh, %q) = %+v, want one command without binder metadata or program error", src, r)
	}
}

func TestBunCLIFrontends(t *testing.T) {
	a := mustAnalyzer(t)
	const unknown = "CodeExec|Direct|*"
	const read = "FSRead|Direct|[src]"
	const edit = read + ";FSWrite|Direct|[src]"
	for _, tc := range []struct {
		name, want string
	}{
		{"bun test src --coverage", unknown + ";" + read + ";FSWrite|Direct|[coverage]"},
		{"bun install", unknown + ";FSRead|Direct|[bun.lock,package.json];FSWrite|Direct|[bun.lock,node_modules];NetEgress|Direct|*"},
		{"bun check src", unknown + ";" + read},
		{"bun pm hash", "FSRead|Direct|[bun.lock]"},
		{"bun pm pkg set x=y", "FSRead|Direct|[package.json];FSWrite|Direct|[package.json]"},
		{"bun fmt --no-script --check src", read},
		{"bun fmt --check src", unknown + ";" + read},
		{"bun fmt src", unknown + ";" + edit},
		{"bun lint src", unknown + ";" + read},
		{"bun lint --fix src", unknown + ";" + edit},
		{"bun build a.ts --outdir dist", unknown + ";FSRead|Direct|[a.ts];FSWrite|Direct|[dist]"},
		{"bun run build add pkg", unknown + ";FSRead|Direct|[package.json]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// These fixtures use single, unquoted words only.
			argv, err := json.Marshal(strings.Fields(tc.name))
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range []struct {
				lang      analysis.Lang
				src, want string
			}{
				{analysis.LangBash, tc.name, tc.want},
				{analysis.LangJavaScript, "Bun.spawn(" + string(argv) + ")", tc.want + ";ProcSpawn|Direct|[bun]"},
				{analysis.LangPowerShell, tc.name, tc.want},
			} {
				r := a.Analyze(input.lang, input.src)
				if r.Canonical == nil || r.Canonical.Key != input.want || r.Conservative != strings.HasPrefix(input.want, unknown) || r.Top {
					t.Errorf("Analyze(%s, %q) = %+v conservative=%t top=%t, want %q without whole-unit top", input.lang, input.src, r.Canonical, r.Conservative, r.Top, input.want)
				}
			}
		})
	}
}
