// Package api_test is an EXTERNAL test package for the embedding surface. It
// imports the public api package through its module path — exactly as an
// external Go module would — and touches only exported symbols (Analyze,
// AnalyzeWith, ParseLang, Options, Report.Encode, …). If a symbol the embedding
// caller needs were unexported, this file would not compile.
package api_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/testutil"
)

// probeCase is one effect-producing invocation per dialect.
type probeCase struct {
	name string
	lang api.Lang
	src  string
}

// probe is one effect-producing invocation per dialect. Every source was chosen
// so the analysis yields at least one effect (a benign no-op such as bare `ls`
// would produce none), which keeps the "non-empty effects" assertion
// meaningful rather than vacuous.
var probe = []probeCase{
	{"bash write", api.LangBash, `echo hi > /tmp/flowsh-api-out`},
	{"bash read", api.LangBash, `cat /etc/passwd`},
	{"posix remove", api.LangPOSIX, `rm -rf /tmp/flowsh-api-check`},
	{"posix read", api.LangPOSIX, `cat /etc/passwd`},
	{"posh secret read", api.LangPowerShell, `Get-Content ~/.aws/credentials`},
	{"posh write", api.LangPowerShell, `Set-Content x y`},
	{"js unsupported call", api.LangJavaScript, `unknown();`},
	{"js filesystem read", api.LangJavaScript, `const fs=require('fs');fs.readFileSync('/etc/passwd','utf8')`},
}

func TestJavaScriptFilesystemPublicContract(t *testing.T) {
	src := `import fs from 'node:fs';import {readFile} from 'node:fs/promises';const data=await readFile('/etc/passwd','utf8');fs.writeFileSync('/tmp/copy',data)`
	rep, err := api.AnalyzeWith(api.LangJavaScript, src, api.Options{Root: "filesystem.js"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Conservative || rep.Top || rep.Commands != 2 || len(rep.CommandCalls) != 2 || rep.CommandCalls[0].Resolved != "fs/promises.readFile" || rep.CommandCalls[1].Resolved != "fs.writeFileSync" || len(rep.Canonical.Effects) != 2 {
		t.Fatalf("public filesystem metadata/precision: %+v", rep)
	}
	foundWrite := false
	for _, effect := range rep.Effects {
		if effect.Kind == engine.KindFSWrite {
			foundWrite = true
			if !strings.Contains(effect.Target.String(), "/tmp/copy") || !strings.Contains(effect.Taint.String(), engine.TaintFileSystem) {
				t.Fatalf("filesystem data flow lost: %+v", effect)
			}
		}
	}
	if !foundWrite {
		t.Fatal("missing modeled write")
	}
	rep, err = api.AnalyzeWith(api.LangJavaScript, `const fs=require('fs'),path=require('path');fs.readFileSync(path.resolve('input'))`, api.Options{JavaScript: &api.JavaScriptContext{Home: "/home/test", Cwd: "/workspace"}})
	if err != nil || rep.Conservative || !strings.Contains(rep.Effects[0].Target.String(), "/workspace/input") {
		t.Fatalf("public context lost: %+v / %v", rep, err)
	}
}

func TestJavaScriptCallArgumentBoundaries(t *testing.T) {
	src := `const fs=require('fs');fs.writeFileSync('/tmp/x','a\u0000utf8');fs.writeFileSync('/tmp/x','a','utf8');fs.writeFileSync('/tmp/x','a','utf8')`
	rep, err := api.Analyze(api.LangJavaScript, src)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Conservative || rep.Top || rep.Commands != 3 || len(rep.CommandCalls) != 2 {
		t.Fatalf("distinct arguments collapsed or identical calls failed to deduplicate: %+v", rep)
	}
	want := [][]string{{"/tmp/x", "a\x00utf8"}, {"/tmp/x", "a", "utf8"}}
	for i, call := range rep.CommandCalls {
		if !reflect.DeepEqual(call.Args, want[i]) {
			t.Errorf("call %d arguments = %q, want %q", i, call.Args, want[i])
		}
	}
}

// TestExportedSurfaceAnalyze drives Analyze for bash, posix, posh and js
// through the public package and pins the report contract an embedder relies
// on: non-empty covered effects, the tool/schema versions, the stamped
// language, and canonical valid JSON that round-trips through api.Report.
func TestExportedSurfaceAnalyze(t *testing.T) {
	for _, p := range probe {
		t.Run(p.name, func(t *testing.T) {
			rep, err := api.Analyze(p.lang, p.src)
			if err != nil {
				t.Fatalf("Analyze(%s, %q): %v", p.lang, p.src, err)
			}
			if rep == nil {
				t.Fatalf("Analyze(%s, %q): nil report", p.lang, p.src)
			}

			// Non-empty effects: the analysis said something concrete.
			if len(rep.Effects) == 0 {
				t.Fatalf("Analyze(%s, %q): no effects (want >= 1)", p.lang, p.src)
			}
			if !rep.Covered() {
				t.Fatalf("Analyze(%s, %q): report not covered", p.lang, p.src)
			}

			// Report-contract versions, both against the exported constant and
			// against the literal the contract pins.
			if rep.ToolVersion != api.ToolVersion {
				t.Errorf("ToolVersion = %q, want api.ToolVersion %q", rep.ToolVersion, api.ToolVersion)
			}
			if rep.ToolVersion != "flowsh/v3" {
				t.Errorf("ToolVersion = %q, want %q", rep.ToolVersion, "flowsh/v3")
			}
			if rep.SchemaVersion != api.SchemaVersion {
				t.Errorf("SchemaVersion = %q, want api.SchemaVersion %q", rep.SchemaVersion, api.SchemaVersion)
			}
			if rep.Tool != api.ToolName {
				t.Errorf("Tool = %q, want api.ToolName %q", rep.Tool, api.ToolName)
			}
			if rep.Lang != string(p.lang) {
				t.Errorf("Lang = %q, want %q", rep.Lang, string(p.lang))
			}

			// Encode validates and returns canonical valid JSON.
			data, err := rep.Encode()
			if err != nil {
				t.Fatalf("Encode(): %v", err)
			}
			if !json.Valid(data) {
				t.Fatalf("Encode() produced invalid JSON: %s", data)
			}

			// It round-trips back into the exported report type.
			var back api.Report
			if err := json.Unmarshal(data, &back); err != nil {
				t.Fatalf("Unmarshal(Encode()): %v", err)
			}
			if back.ToolVersion != rep.ToolVersion || back.Lang != rep.Lang {
				t.Errorf("round-trip header mismatch: got (%q,%q), want (%q,%q)",
					back.ToolVersion, back.Lang, rep.ToolVersion, rep.Lang)
			}
			if len(back.Effects) != len(rep.Effects) {
				t.Errorf("round-trip effects: got %d, want %d", len(back.Effects), len(rep.Effects))
			}
		})
	}
}

// TestExportedParseLang pins the public language mapping: the canonical
// spellings plus their aliases, case-insensitively and trimmed, while an
// unknown name is rejected.
func TestExportedParseLang(t *testing.T) {
	want := map[string]api.Lang{
		"bash":       api.LangBash,
		"SHELL":      api.LangBash,
		"  Bash  ":   api.LangBash,
		"posix":      api.LangPOSIX,
		"sh":         api.LangPOSIX,
		"posh":       api.LangPowerShell,
		"ps":         api.LangPowerShell,
		"pwsh":       api.LangPowerShell,
		"PowerShell": api.LangPowerShell,
		"js":         api.LangJavaScript,
		"JavaScript": api.LangJavaScript,
		"  NODE  ":   api.LangJavaScript,
		"nodejs":     api.LangJavaScript,
	}
	for in, exp := range want {
		got, err := api.ParseLang(in)
		if err != nil {
			t.Errorf("ParseLang(%q): unexpected error %v", in, err)
			continue
		}
		if got != exp {
			t.Errorf("ParseLang(%q) = %q, want %q", in, got, exp)
		}
	}
	if _, err := api.ParseLang("fish"); err == nil {
		t.Errorf("ParseLang(\"fish\") returned no error, want one")
	}

	// Every advertised dialect must round-trip through ParseLang.
	if len(api.Langs) == 0 {
		t.Fatal("api.Langs is empty")
	}
	for _, l := range api.Langs {
		got, err := api.ParseLang(string(l))
		if err != nil {
			t.Errorf("ParseLang(%q) (from api.Langs): %v", l, err)
			continue
		}
		if got != l {
			t.Errorf("ParseLang(%q) = %q, want %q", l, got, l)
		}
	}
}

// TestExportedAnalyzeWithOptions exercises the Options surface: Root is stamped
// into the report, the zero Options matches Analyze, and the tri-state Windows
// provider is honoured through Bool.
func TestExportedAnalyzeWithOptions(t *testing.T) {
	const src = `cat /etc/passwd`

	arg, err := api.AnalyzeWith(api.LangBash, src, api.Options{Root: api.RootArgument})
	if err != nil {
		t.Fatalf("AnalyzeWith(Root=argument): %v", err)
	}
	if arg.Root != api.RootArgument {
		t.Errorf("Root = %q, want api.RootArgument %q", arg.Root, api.RootArgument)
	}

	stdin, err := api.AnalyzeWith(api.LangBash, src, api.Options{Root: api.RootStdin})
	if err != nil {
		t.Fatalf("AnalyzeWith(Root=stdin): %v", err)
	}
	if stdin.Root != api.RootStdin {
		t.Errorf("Root = %q, want api.RootStdin %q", stdin.Root, api.RootStdin)
	}

	// The zero Options reproduces Analyze exactly.
	zero, err := api.AnalyzeWith(api.LangBash, src, api.Options{})
	if err != nil {
		t.Fatalf("AnalyzeWith(zero Options): %v", err)
	}
	plain, err := api.Analyze(api.LangBash, src)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	zb, err := zero.Encode()
	if err != nil {
		t.Fatalf("Encode(zero Options): %v", err)
	}
	pb, err := plain.Encode()
	if err != nil {
		t.Fatalf("Encode(Analyze): %v", err)
	}
	if string(zb) != string(pb) {
		t.Errorf("AnalyzeWith(Options{}) differs from Analyze:\n got=%s\nwant=%s", zb, pb)
	}

	// The Windows option selects the Registry provider's host reading; the
	// *effect* of a registry write is host-agnostic (the registry-write pin: a
	// control plane dispatching to Windows endpoints must not be told "no
	// effect"), so both settings report the persistence.
	const reg = `Set-ItemProperty -Path HKCU:\Software\x -Name y -Value z`
	on, err := api.AnalyzeWith(api.LangPowerShell, reg, api.Options{Windows: api.Bool(true)})
	if err != nil {
		t.Fatalf("AnalyzeWith(Windows=true): %v", err)
	}
	if len(on.Effects) == 0 {
		t.Errorf("AnalyzeWith(Windows=true): want >=1 effect, got none")
	}
	off, err := api.AnalyzeWith(api.LangPowerShell, reg, api.Options{Windows: api.Bool(false)})
	if err != nil {
		t.Fatalf("AnalyzeWith(Windows=false): %v", err)
	}
	if len(off.Effects) == 0 {
		t.Errorf("AnalyzeWith(Windows=false): a registry write is persistence on every host, got no effect")
	}
}

// TestExportedAnalyzeWithOptionsVars drives the host-table option through the
// public embedding surface: Options.Vars seeds host-known bindings (a session
// temp directory) that resolve later $name reads, turning an unresolved ⊤
// redirect target into the concrete session-root path. Without the table the
// same input keeps ⊤ — the option resolves, it never loosens.
func TestExportedAnalyzeWithOptionsVars(t *testing.T) {
	const sessTemp = "/sess/ebefdbe1-54b0-46eb-9b2b-3564ab1c928f/temp"
	const src = `git diff main...HEAD -- core/tools/registry.go > $D/registry.diff`

	bound, err := api.AnalyzeWith(api.LangBash, src, api.Options{Vars: map[string]string{"D": sessTemp}})
	if err != nil {
		t.Fatalf("AnalyzeWith(Vars): %v", err)
	}
	if bound.Top || bound.Conservative {
		t.Fatalf("host-bound input must stay bounded: top=%v conservative=%v", bound.Top, bound.Conservative)
	}
	found := false
	for _, e := range bound.Effects {
		if e.Kind != engine.KindFSWrite {
			continue
		}
		if targets := e.Target.Targets(); len(targets) == 1 && targets[0] == sessTemp+"/registry.diff" {
			found = true
		}
	}
	if !found {
		t.Errorf("Vars-bound redirect must write %s/registry.diff", sessTemp)
	}

	plain, err := api.Analyze(api.LangBash, src)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, e := range plain.Effects {
		if e.Kind == engine.KindFSWrite && !e.Target.IsTop() {
			t.Errorf("unbound $D must leave the write target ⊤, got %v", e.Target)
		}
	}
}

// TestAnalyzeConcurrentMatchesSequential is the load-bearing test for the race
// step: many goroutines call api.Analyze (which reaches the process-wide
// sync.OnceValues analyser singleton) concurrently, and every result must be a
// byte-for-byte match of the same input analysed sequentially, so the
// goroutines race the one-time knowledge-base load as well as the subsequent
// concurrent use of the shared analyser.
//
// One class of outcome is excluded from the byte-identity claim: a ⊤ the
// shared parse-budget classifier recognises (internal/testutil, ADR-0019). A
// PowerShell parse runs under a wall-clock budget (front/ps.DefaultTimeoutMicros),
// so on a loaded host the budget can expire for a benign 15-byte source and the
// analysis answers ⊤; under the same load the abandoned-parse ledger may refuse
// the next parse while three abandoned parses are outstanding (ADR-0024), with
// a reason that carries the same budget fragment. Both are the same host-load
// artifact one step apart and neither happens on an unloaded host. That is the
// *sound* direction — ⊤ is the top element, and the report stays covered and
// conservative — and it is a property of the host, not of the analyser's
// determinism, so it is classified separately: the input is re-analysed
// sequentially and the trip is tolerated only when the reference report comes
// back. A concrete result that still differs, or a ⊤ for any other reason (a
// panic, a grammar failure), stays a real mismatch and fails. Under -race the
// parse budget is disabled (ADR-0012), so the byte-identity claim holds
// unconditionally there.
//
// Run it under -race for the gate: `go test -race ./...`.
func TestAnalyzeConcurrentMatchesSequential(t *testing.T) {
	const (
		goroutines = 32
		rounds     = 4
		// tripRetries bounds the sequential re-analysis of a case whose
		// concurrent result degraded to ⊤ on the parse budget. A lone analysis
		// competes with no other goroutine, so the budget is expected to hold on
		// the first attempt; the retries only cover a host so saturated that
		// even that is starved.
		tripRetries = 4
	)

	// Phase 1: hammer the shared analyser concurrently. Each goroutine records
	// the canonical JSON of every (round, case) result; they are released
	// together by closing the gate to maximise real overlap.
	batches := make([][]concurrentResult, goroutines)
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			out := make([]concurrentResult, 0, rounds*len(probe))
			<-gate
			for r := 0; r < rounds; r++ {
				for _, p := range probe {
					rep, err := api.Analyze(p.lang, p.src)
					if err != nil {
						out = append(out, concurrentResult{json: fmt.Sprintf("analyze error: %v", err)})
						continue
					}
					data, err := rep.Encode()
					if err != nil {
						out = append(out, concurrentResult{json: fmt.Sprintf("encode error: %v", err)})
						continue
					}
					out = append(out, concurrentResult{json: string(data), top: rep.Top, reason: rep.Reason})
				}
			}
			batches[g] = out
		}(g)
	}
	close(gate)
	wg.Wait()

	// Phase 2: the sequential reference for the same inputs.
	want := make([]string, len(probe))
	for i, p := range probe {
		rep, err := api.Analyze(p.lang, p.src)
		if err != nil {
			t.Fatalf("sequential Analyze(%s, %q): %v", p.lang, p.src, err)
		}
		if len(rep.Effects) == 0 {
			t.Fatalf("sequential Analyze(%s, %q): no effects (want >= 1)", p.lang, p.src)
		}
		if rep.ToolVersion != "flowsh/v3" {
			t.Fatalf("sequential Analyze(%s, %q): ToolVersion = %q, want flowsh/v3", p.lang, p.src, rep.ToolVersion)
		}
		data, err := rep.Encode()
		if err != nil {
			t.Fatalf("sequential Encode(%s, %q): %v", p.lang, p.src, err)
		}
		want[i] = string(data)
	}

	// Phase 3: every concurrent result must equal its sequential counterpart,
	// except a parse-budget ⊤ on a loaded host, which is tolerated only when a
	// fresh sequential analysis reproduces the reference.
	mismatches, trips, starved := 0, 0, 0
	for g, out := range batches {
		if len(out) != rounds*len(probe) {
			t.Errorf("goroutine %d produced %d results, want %d", g, len(out), rounds*len(probe))
			continue
		}
		for r := 0; r < rounds; r++ {
			for i, p := range probe {
				got := out[r*len(probe)+i]
				if got.json == want[i] {
					continue
				}
				if !got.parseBudgetTop() {
					mismatches++
					if mismatches <= 5 {
						t.Errorf("goroutine %d round %d case %q: concurrent result != sequential\n got=%s\nwant=%s",
							g, r, p.name, got.json, want[i])
					}
					continue
				}
				switch retrySequentially(p, want[i], tripRetries) {
				case retryReproduced:
					trips++
					if trips <= 5 {
						t.Logf("goroutine %d round %d case %q: the concurrent analysis degraded to ⊤ on the parse budget or the abandoned-parse ledger (host load); the reference report is reproduced sequentially",
							g, r, p.name)
					}
				case retryStarved:
					starved++
				case retryDiverged:
					mismatches++
					if mismatches <= 5 {
						t.Errorf("goroutine %d round %d case %q: concurrent result != sequential, and the sequential re-analysis did not reproduce the reference either\n got=%s\nwant=%s",
							g, r, p.name, got.json, want[i])
					}
				}
			}
		}
	}
	if mismatches > 0 {
		t.Fatalf("concurrent analysis is nondeterministic: %d/%d results differed from the sequential run",
			mismatches, goroutines*rounds*len(probe))
	}
	if trips > 0 {
		t.Logf("concurrency: %d of %d analyses degraded to ⊤ on the PowerShell parse budget or the abandoned-parse ledger under host load (each reproduced the reference sequentially); every other result was byte-identical to the sequential run",
			trips, goroutines*rounds*len(probe))
	} else {
		t.Logf("concurrency: %d goroutines x %d rounds x %d cases = %d analyses, all byte-identical to sequential",
			goroutines, rounds, len(probe), goroutines*rounds*len(probe))
	}
	if starved > 0 {
		t.Skipf("%d cases exhausted the parse budget on every sequential retry too: this host cannot give a benign source its parse budget, so the byte-identity half of the gate is unmeasurable here",
			starved)
	}
}

// concurrentResult is one concurrent analysis outcome: the report's canonical
// JSON plus the ⊤ flag and reason, so a result that differs from the reference
// can be classified as the documented parse-budget degradation rather than as a
// nondeterminism.
type concurrentResult struct {
	json   string
	top    bool
	reason string
}

// parseBudgetTop reports whether the result is a ⊤ the parse budget produced.
// The classifier lives in internal/testutil (ADR-0019, ADR-0022) so the
// determinism gate and the parse/corpus suites cannot disagree about which ⊤ is
// a host artifact; every other ⊤ stays a mismatch.
func (r concurrentResult) parseBudgetTop() bool {
	return testutil.ParseBudgetTop(r.top, r.reason)
}

// retryOutcome classifies the sequential re-analysis of a case whose concurrent
// result degraded to ⊤ on the parse budget.
type retryOutcome int

const (
	// retryReproduced: a re-analysis produced the reference report, so the ⊤ was
	// a transient wall-clock artifact of the loaded host.
	retryReproduced retryOutcome = iota
	// retryDiverged: a re-analysis produced a concrete report that differs from
	// the reference, or failed outright — a genuine nondeterminism.
	retryDiverged
	// retryStarved: every re-analysis exhausted the budget too.
	retryStarved
)

// retrySequentially re-analyses p up to attempts times and classifies the
// outcome. It stops at the first reference match (the trip was transient) and at
// the first report that is not a parse-budget ⊤ (a real divergence). The
// attempts are spaced by testutil.ParseBudgetRetryPause: a ledger refusal clears
// only as the abandoned goroutines drain (ADR-0024), so a dense loop would spend
// every attempt against the same full ledger.
func retrySequentially(p probeCase, want string, attempts int) retryOutcome {
	for i := 0; i < attempts; i++ {
		if i > 0 {
			time.Sleep(testutil.ParseBudgetRetryPause)
		}
		rep, err := api.Analyze(p.lang, p.src)
		if err != nil {
			return retryDiverged
		}
		data, err := rep.Encode()
		if err != nil {
			return retryDiverged
		}
		if string(data) == want {
			return retryReproduced
		}
		if !testutil.ParseBudgetTop(rep.Top, rep.Reason) {
			return retryDiverged
		}
	}
	return retryStarved
}

// TestRetrySequentiallyClassification pins the classifier the concurrency gate
// relies on, in the direction that matters: only a parse-budget ⊤ may be
// tolerated as a host artifact, so a genuine divergence — or a ⊤ for any other
// reason — still fails the gate.
func TestRetrySequentiallyClassification(t *testing.T) {
	// A bash source runs under no wall-clock parse budget, so its report is
	// concrete and a re-analysis either reproduces it or diverges.
	p := probe[0]
	rep, err := api.Analyze(p.lang, p.src)
	if err != nil {
		t.Fatalf("Analyze(%s, %q): %v", p.lang, p.src, err)
	}
	want, err := rep.Encode()
	if err != nil {
		t.Fatalf("Encode(): %v", err)
	}
	if got := retrySequentially(p, string(want), 2); got != retryReproduced {
		t.Errorf("retrySequentially(reference) = %v, want retryReproduced", got)
	}
	if got := retrySequentially(p, "not the reference report", 2); got != retryDiverged {
		t.Errorf("retrySequentially(wrong reference) = %v, want retryDiverged", got)
	}

	if res := (concurrentResult{json: "…", top: true, reason: "parse exceeded its 250000 µs budget: treating source as ⊤"}); !res.parseBudgetTop() {
		t.Error("a parse-budget ⊤ must be classified as a host artifact")
	}
	if res := (concurrentResult{json: "…", top: true, reason: "parse refused: 3 parses abandoned after exceeding their µs budget are still running (limit 3): treating source as ⊤"}); !res.parseBudgetTop() {
		t.Error("a ledger refusal must be classified as the same host artifact as a budget trip")
	}
	for _, tc := range []struct {
		name string
		res  concurrentResult
	}{
		{"concrete difference", concurrentResult{json: "…"}},
		{"⊤ from a grammar failure", concurrentResult{json: "…", top: true, reason: "a command could not be parsed from the source"}},
		{"⊤ from a panic", concurrentResult{json: "…", top: true, reason: "internal parser panic: boom"}},
		{"⊤ without a reason", concurrentResult{json: "…", top: true}},
	} {
		if tc.res.parseBudgetTop() {
			t.Errorf("%s: must not be tolerated as a parse-budget trip", tc.name)
		}
	}
}

// TestExportedAnalyzerReuse drives the documented NewAnalyzer entry point — the
// second workflow in docs/embedding.md ("reuse the analyser to amortise the KB
// load"). It pins that NewAnalyzer returns a usable analyser whose report is
// byte-identical to the package-level Analyze for the same input (they run the
// same pipeline) and that a single analyzer may be reused across analyses.
func TestExportedAnalyzerReuse(t *testing.T) {
	a, err := api.NewAnalyzer()
	if err != nil {
		t.Fatalf("NewAnalyzer(): %v", err)
	}
	if a == nil {
		t.Fatal("NewAnalyzer() returned a nil analyzer")
	}

	for _, p := range probe {
		t.Run(p.name, func(t *testing.T) {
			reused := a.Analyze(p.lang, p.src)
			if reused == nil {
				t.Fatalf("Analyzer.Analyze(%s, %q): nil report", p.lang, p.src)
			}
			plain, err := api.Analyze(p.lang, p.src)
			if err != nil {
				t.Fatalf("Analyze(%s, %q): %v", p.lang, p.src, err)
			}
			rb, err := reused.Encode()
			if err != nil {
				t.Fatalf("Encode(NewAnalyzer report): %v", err)
			}
			pb, err := plain.Encode()
			if err != nil {
				t.Fatalf("Encode(Analyze report): %v", err)
			}
			if string(rb) != string(pb) {
				t.Errorf("NewAnalyzer report differs from Analyze for %q:\n got=%s\nwant=%s", p.src, rb, pb)
			}
		})
	}
}
