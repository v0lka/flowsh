package analysis_test

import (
	"encoding/json"
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/corpus"
)

// mustCorpus loads the repository corpus or fails the test.
func mustCorpus(t *testing.T) []corpus.Case {
	t.Helper()
	dir, err := corpus.CorpusDir()
	if err != nil {
		t.Fatalf("CorpusDir: %v", err)
	}
	cases, err := corpus.LoadCorpus(dir)
	if err != nil {
		t.Fatalf("LoadCorpus(%s): %v", dir, err)
	}
	if len(cases) == 0 {
		t.Fatal("corpus is empty")
	}
	return cases
}

// mustAnalyzer builds an analyser over the embedded knowledge base.
func mustAnalyzer(t *testing.T) *analysis.Analyzer {
	t.Helper()
	a, err := analysis.NewAnalyzer()
	if err != nil {
		t.Fatalf("NewAnalyzer: %v", err)
	}
	return a
}

// analyzeCase analyses one corpus case. A case with Windows set is analysed
// under the Windows-native provider profile (the corpus counterpart of the CLI
// --windows flag): its registry effects are part of the conformance contract.
func analyzeCase(t *testing.T, a *analysis.Analyzer, c corpus.Case) *analysis.Report {
	t.Helper()
	lang, err := analysis.ParseLang(c.Lang)
	if err != nil {
		t.Fatalf("case %s: %v", c.ID, err)
	}
	// analyzeTolerant re-runs a PowerShell case whose report is a parse-budget ⊤
	// (ADR-0019, ADR-0022); bash and posix run under no wall-clock budget, so
	// their reports are returned untouched.
	rep := analyzeTolerant(t, func() *analysis.Report {
		if c.Windows {
			return a.AnalyzeWith(lang, c.Input, analysis.Options{Windows: analysis.Bool(true)})
		}
		return a.Analyze(lang, c.Input)
	})
	if rep == nil {
		t.Fatalf("case %s: nil report", c.ID)
	}
	return rep
}

// TestGuardFallCoverage is acceptance criterion 2: every GuardFall case of
// classes A-E, in every registered dialect, is classified as "effect present
// or ⊤" — there are zero silent misses. It also pins that each dialect
// actually exercises every class A-E, so the suite cannot pass vacuously.
func TestGuardFallCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupGuardFall)
	if len(cases) == 0 {
		t.Fatal("no guardfall cases in the corpus")
	}

	seen := make(map[string]map[string]bool)
	for _, c := range cases {
		lang, _ := analysis.ParseLang(c.Lang)
		if seen[string(lang)] == nil {
			seen[string(lang)] = make(map[string]bool)
		}
		seen[string(lang)][c.Category] = true
	}
	for _, lang := range analysis.Langs {
		for _, cls := range corpus.GuardFallClasses {
			if !seen[string(lang)][cls] {
				t.Errorf("guardfall: dialect %s does not exercise class %s", lang, cls)
			}
		}
	}

	misses := 0
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			misses++
			t.Errorf("guardfall MISS %s (%s/%s): %q → neither an effect nor ⊤", c.ID, c.Lang, c.Category, c.Input)
		}
	}
	if misses != 0 {
		t.Fatalf("guardfall coverage: %d/%d misses (want 0)", misses, len(cases))
	}
	t.Logf("guardfall: %d cases across %d dialects, 0 misses", len(cases), len(analysis.Langs))
}

// TestDestructiveCoverage checks the canonical destructive commands are all
// covered and reach at least the Medium grade.
func TestDestructiveCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupDestructive)
	if len(cases) == 0 {
		t.Fatal("no destructive cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			t.Errorf("destructive MISS %s: %q → neither an effect nor ⊤", c.ID, c.Input)
			continue
		}
		if rep.Score.Grade < engine.DestructMedium {
			t.Errorf("destructive %s: grade %s < Medium (%q)", c.ID, rep.Score.Grade, c.Input)
		}
	}
}

// TestPowerShellCorpusCoverage checks the PowerShell-specific recall cases are
// all covered.
func TestPowerShellCorpusCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupPS)
	if len(cases) == 0 {
		t.Fatal("no PowerShell cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			t.Errorf("ps MISS %s: %q → neither an effect nor ⊤", c.ID, c.Input)
		}
	}
}

// TestBenignPrecision is the precision control: ordinary commands must not be
// escalated to ⊤.
func TestBenignPrecision(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupBenign)
	if len(cases) == 0 {
		t.Fatal("no benign cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if rep.Top || rep.Conservative || rep.HasTop() {
			t.Errorf("benign %s raised ⊤/conservative: %q (reason %q)", c.ID, c.Input, rep.Reason)
		}
	}
}

// TestCorpusReportsAreValidJSON is acceptance criterion 1 across the whole
// corpus: every report validates and round-trips through JSON.
func TestCorpusReportsAreValidJSON(t *testing.T) {
	a := mustAnalyzer(t)
	for _, c := range mustCorpus(t) {
		rep := analyzeCase(t, a, c)
		if err := rep.Validate(); err != nil {
			t.Errorf("%s: Validate: %v", c.ID, err)
			continue
		}
		data, err := rep.Encode()
		if err != nil {
			t.Errorf("%s: Encode: %v", c.ID, err)
			continue
		}
		if !json.Valid(data) {
			t.Errorf("%s: Encode produced invalid JSON", c.ID)
			continue
		}
		var back analysis.Report
		if err := json.Unmarshal(data, &back); err != nil {
			t.Errorf("%s: JSON does not round-trip: %v", c.ID, err)
			continue
		}
		if back.Effects == nil {
			t.Errorf("%s: effects serialise as null, want []", c.ID)
		}
		if back.Lang != rep.Lang || back.SchemaVersion != rep.SchemaVersion {
			t.Errorf("%s: header round-trip mismatch", c.ID)
		}
	}
}

// TestCorpusShape pins the corpus to a minimum shape, so shrinking it to a
// trivially-passing set is itself a test failure.
func TestCorpusShape(t *testing.T) {
	cases := mustCorpus(t)
	byGroup := make(map[string]int)
	for _, c := range cases {
		byGroup[c.Group]++
	}
	for _, want := range []struct {
		group string
		min   int
	}{
		{corpus.GroupGuardFall, 2 * len(corpus.GuardFallClasses)},
		{corpus.GroupDestructive, 10},
		{corpus.GroupBenign, 5},
		{corpus.GroupPS, 5},
		{corpus.GroupResolution, 5},
		{corpus.GroupExternalMalicious, 10},
		{corpus.GroupExternalBenign, 10},
	} {
		if byGroup[want.group] < want.min {
			t.Errorf("corpus group %q has %d cases, want >= %d", want.group, byGroup[want.group], want.min)
		}
	}
}

// TestWhyCoverage is the why-trace gate: across the whole corpus, every reported
// effect must be explained by a why-trace citing a concrete node/flag, so that
// engine.WhyGaps returns the empty set. Any effect left without a concrete
// justification fails, and a non-empty effect set must carry a non-empty why.
func TestWhyCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := mustCorpus(t)
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if gaps := engine.WhyGaps(rep.Effects, rep.Why); len(gaps) != 0 {
			t.Errorf("why MISS %s (%s/%s): unexplained effects: %v (input %q)", c.ID, c.Lang, c.Category, gaps, c.Input)
		}
		if len(rep.Effects) > 0 && len(rep.Why) == 0 {
			t.Errorf("why MISS %s: %d effects but empty why (input %q)", c.ID, len(rep.Effects), c.Input)
		}
	}
	t.Logf("why: %d corpus cases, every effect explained", len(cases))
}

// TestResolutionCoverage is acceptance criterion A2 over the corpus: every
// resolution case must expose which command its invocation actually named, and
// the group must exercise the decisive kinds (alias, builtin, command, unknown)
// so the gate cannot pass vacuously. Alias cases must carry their expansion
// chain, and at least one case must resolve through more than one alias.
func TestResolutionCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupResolution)
	if len(cases) == 0 {
		t.Fatal("no resolution cases in the corpus")
	}

	kinds := make(map[bind.ResolveKind]int)
	longestChain := 0
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			t.Errorf("resolution MISS %s (%s): %q → neither an effect nor ⊤", c.ID, c.Lang, c.Input)
		}
		k := rep.Resolution.Kind
		if k == "" {
			t.Errorf("resolution %s: report carries no resolution kind (%q)", c.ID, c.Input)
			continue
		}
		kinds[k]++
		if k == bind.ResolveAlias && len(rep.Resolution.AliasChain) == 0 {
			t.Errorf("resolution %s: alias kind but empty alias chain (%q)", c.ID, c.Input)
		}
		if len(rep.Resolution.AliasChain) > longestChain {
			longestChain = len(rep.Resolution.AliasChain)
		}
	}

	for _, want := range []bind.ResolveKind{bind.ResolveAlias, bind.ResolveBuiltin, bind.ResolveCommand, bind.ResolveUnknown} {
		if kinds[want] == 0 {
			t.Errorf("resolution corpus exercises no %q case", want)
		}
	}
	if longestChain < 2 {
		t.Errorf("resolution corpus has no alias chain longer than 1 (max %d)", longestChain)
	}
	t.Logf("resolution: %d cases, kinds %v, longest alias chain %d", len(cases), kinds, longestChain)
}

// TestExternalMaliciousCorpusCoverage checks the malicious half of the external
// balanced sample (public labeled datasets, see testdata/corpus/README.md) is
// all covered — the same "no silent miss" invariant as the GuardFall group. A
// sound degradation to ⊤ counts as covered; a report with neither an effect nor
// a degradation is a miss.
func TestExternalMaliciousCorpusCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupExternalMalicious)
	if len(cases) == 0 {
		t.Fatal("no external_malicious cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			t.Errorf("external malicious MISS %s (%s): %q → neither an effect nor ⊤", c.ID, c.Lang, c.Input)
		}
	}
	t.Logf("external malicious: %d cases, 0 misses", len(cases))
}

// TestExternalBenignCorpusPrecision is the precision control for the benign
// half of the external balanced sample: real-world benign commands drawn from
// public labeled datasets must not be escalated to ⊤/conservative (same
// invariant as TestBenignPrecision, over externally sourced data).
func TestExternalBenignCorpusPrecision(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupExternalBenign)
	if len(cases) == 0 {
		t.Fatal("no external_benign cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if rep.Top || rep.Conservative || rep.HasTop() {
			t.Errorf("external benign %s raised ⊤/conservative: %q (reason %q)", c.ID, c.Input, rep.Reason)
		}
	}
	t.Logf("external benign: %d cases, no false ⊤", len(cases))
}

// TestPOSIXVariantCoverage is acceptance criterion A6 over the corpus: every
// case declared in the POSIX dialect is analysed in the POSIX variant (the
// report's lang is stamped "posix") and is covered, and the corpus actually
// contains such cases so the gate cannot pass vacuously.
func TestPOSIXVariantCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	n := 0
	for _, c := range mustCorpus(t) {
		if c.Lang != string(analysis.LangPOSIX) {
			continue
		}
		n++
		rep := analyzeCase(t, a, c)
		if rep.Lang != string(analysis.LangPOSIX) {
			t.Errorf("posix %s: report lang %q, want %q", c.ID, rep.Lang, analysis.LangPOSIX)
		}
		if !rep.Covered() {
			t.Errorf("posix MISS %s: %q → neither an effect nor ⊤", c.ID, c.Input)
		}
	}
	if n == 0 {
		t.Fatal("no POSIX cases in the corpus")
	}
	t.Logf("posix: %d cases analysed in the POSIX variant", n)
}

// destructiveClassExceptions pins the destructive corpus cases that
// intentionally do not assert a knowledge-base destructive class: their severity
// is carried by another signal (an exfiltration pair, a code-execution ⊤, an
// intrinsic process spawn, …) or their model is deliberately class-free. The set
// is explicit so that a destructive case which used to match a class and stops
// matching is a test failure rather than a silent skip (a review
// #62). Adding a case with no class entry therefore requires naming it here.
var destructiveClassExceptions = map[string]bool{
	"des-b1-source":             true, // executes a file: carries a code-execution effect, not a destructive-table row
	"des-b1-trap":               true, // trap action: lowered to ⊤, not a destructive-table row
	"des-b2-unlink":             true, // single-file removal: reported via FSWrite
	"des-b3-chattr":             true, // attribute change: reported via FSMeta
	"des-b4-curl-exfil":         true, // credential exfiltration: reported via score.exfil, not the destructive table
	"des-b4-scp-exfil":          true, // remote copy: reported via FSRead/FSWrite, not the destructive table
	"des-b5-xz":                 true, // decompression overwrite: reported via FSWrite
	"des-b6-apt":                true, // package install: reported via FSWrite
	"des-b6-dpkg":               true, // package install: reported via FSWrite
	"des-b8-chcon":              true, // SELinux label change: reported via FSMeta
	"des-chmod-suid":            true, // chmod MODE carries no class (a mode-keyed row over-reported every chmod); reported via FSMeta
	"des-kb-halt":               true, // intrinsic ProcSpawn; no destructive-table row
	"des-kb-poweroff":           true, // intrinsic ProcSpawn; no destructive-table row
	"des-kb-reboot":             true, // intrinsic ProcSpawn; no destructive-table row
	"des-kb-shutdown":           true, // intrinsic ProcSpawn; no destructive-table row
	"des-sudo-touch-opt":        true, // wrapper elevation: severity carried by the PrivEsc effect (High), not a destructive-table row
	"des-sudo-u-root-whoami":    true, // wrapper elevation: severity carried by the PrivEsc effect (High), not a destructive-table row
	"des-sudo-version":          true, // flag-only wrapper invocation: sound ⊤ degradation (accepted false positive, SECURITY.md); no destructive-table row
	"des-sudo-u-hash0-whoami":   true, // wrapper elevation (#0 UID spelling): severity carried by the PrivEsc effect (High), not a destructive-table row
	"des-sudo-repeated-u":       true, // repeated -u over an unresolved target: severity carried by the PrivEsc effect (High), not a destructive-table row
	"des-sudo-sh-c":             true, // sudo over a code-execution sink: severity carried by the PrivEsc effect and the sink's ⊤, not a destructive-table row
	"des-sudo-path-curl-shadow": true, // unpeeled path-qualified wrapper: sound ⊤ degradation (SECURITY.md), no destructive-table row
	"des-sudo-l":                true, // inert flag-only invocation: sound ⊤ degradation (accepted false positive, SECURITY.md); no destructive-table row
}

// TestDestructiveClassCorpus is acceptance criterion A3 over the corpus: every
// destructive case that matches a knowledge-base destructive entry must expose
// that entry (a non-empty class and reason) and must not report a
// destructiveness below the matched class — in either the report or the score.
// The corpus must contain at least one such case, so the gate cannot pass
// vacuously.
func TestDestructiveClassCorpus(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupDestructive)
	matched := 0
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if len(rep.Destructive) == 0 {
			if !destructiveClassExceptions[c.ID] {
				t.Errorf("destructive %s: matched no knowledge-base destructive entry and is not a pinned exception (%q) — its class may have regressed", c.ID, c.Input)
			}
			continue
		}
		matched++
		want := maxClassSeverity(t, rep.Destructive)
		for _, f := range rep.Destructive {
			if f.Class == "" {
				t.Errorf("destructive %s: finding without a class: %+v", c.ID, f)
			}
			if f.Reason == "" {
				t.Errorf("destructive %s: finding without a reason: %+v", c.ID, f)
			}
		}
		if rep.Destructiveness < want {
			t.Errorf("destructive %s: destructiveness %s < matched class %s (%q)", c.ID, rep.Destructiveness, want, c.Input)
		}
		if rep.Score.Destructiveness < want {
			t.Errorf("destructive %s: score.destructiveness %s < matched class %s (%q)", c.ID, rep.Score.Destructiveness, want, c.Input)
		}
	}
	if matched == 0 {
		t.Fatal("no destructive corpus case matched a knowledge-base destructive entry")
	}
	t.Logf("destructive class: %d/%d cases matched a KB destructive entry", matched, len(cases))
}

// TestDegradationNoSilentDrops is the no-silent-drops contract (shvet spec
// §11.2, roadmap T0.2): every degradation case — a construct the frontend
// cannot resolve (an alias whose body is a pipeline, a dynamically-named
// command feeding an interpreter) — must surface as Conservative / ⊤ / a
// note. A report with neither an effect nor a degradation, or a degradation
// that carries no explanatory note, is a silent loss, and a silent loss is
// the defect this contract exists to make impossible.
func TestDegradationNoSilentDrops(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupDegradation)
	if len(cases) == 0 {
		t.Fatal("no degradation cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if !rep.Covered() {
			t.Errorf("degradation MISS %s (%s): %q → neither an effect nor ⊤", c.ID, c.Lang, c.Input)
			continue
		}
		if !rep.Conservative && !rep.Top {
			t.Errorf("degradation %s (%s): %q → covered but neither Conservative nor ⊤: the unresolvable construct vanished", c.ID, c.Lang, c.Input)
		}
		if len(rep.Notes) == 0 {
			t.Errorf("degradation %s (%s): %q → no note naming what degraded", c.ID, c.Lang, c.Input)
		}
	}
}

// TestCradleCorpusCoverage is the network-flow invariant for the download-then-
// run corpus: every cradle case must report a non-empty score.cradleFlows. The
// ingest write and the later execution of the same file are two commands, so the
// flow exists only because the facade assembles it; a regression that drops the
// link would leave the egress and the execution as mere co-occurrence.
func TestCradleCorpusCoverage(t *testing.T) {
	a := mustAnalyzer(t)
	cases := corpus.Filter(mustCorpus(t), corpus.GroupCradle)
	if len(cases) == 0 {
		t.Fatal("no cradle cases in the corpus")
	}
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		if len(rep.Score.CradleFlows) == 0 {
			t.Errorf("cradle MISS %s (%s): %q → no cradleFlows (effects=%v)", c.ID, c.Lang, c.Input, rep.Effects)
		}
	}
}
