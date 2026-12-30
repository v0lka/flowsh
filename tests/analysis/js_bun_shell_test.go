package analysis_test

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/api"
)

func bunShellReport(t *testing.T, src string) *api.Report {
	t.Helper()
	r, err := api.Analyze(api.LangJavaScript, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBunShellComposition(t *testing.T) {
	for _, src := range []string{
		"import {$} from 'bun'; $`rm -rf /tmp/x`",
		"const x = '/tmp/x'; await Bun.$`rm -rf ${x}`.quiet().nothrow().text()",
		"const p = Bun.$`env rm -rf '/tmp/x'`; await p.nothrow().quiet()",
	} {
		r := bunShellReport(t, src)
		if r.Conservative || r.HasTop() || r.Canonical == nil || !strings.Contains(r.Canonical.Key, "FSWrite|Direct|[/tmp/x]") || r.Commands != 1 {
			t.Fatalf("%s: %+v", src, r)
		}
		found := false
		for _, d := range r.Destructive {
			found = found || d.Command == "rm" && d.Class == "E"
		}
		if !found {
			t.Fatalf("%s: missing rm class E: %+v", src, r.Destructive)
		}
	}
}

func TestBunShellUnknown(t *testing.T) {
	for _, src := range []string{
		"Bun.$`unlisted_cmd_xyz`.quiet()", "Bun.$`if then`", "Bun.$`${cmd}`",
		"Bun.$`echo ok`.text().quiet()", "Bun.write('/tmp/x','ok').quiet()",
		"const f = Bun.$`echo ok`.quiet; f()", "Bun.$`echo ok`.quiet(1)",
	} {
		r := bunShellReport(t, src)
		if !r.Conservative || !r.HasTop() || r.Reason == "" {
			t.Fatalf("%s: expected unknown execution: %+v", src, r)
		}
	}
}

func TestBunShellBounds(t *testing.T) {
	payload := "rm -rf /tmp/x"
	for depth := 1; depth <= 5; depth++ {
		r := bunShellReport(t, "Bun.$`"+payload+"`")
		if r.HasTop() != (depth > 4) || (depth <= 4 && !strings.Contains(r.Canonical.Key, "FSWrite|Direct|[/tmp/x]")) {
			t.Fatalf("depth %d: %+v", depth, r)
		}
		payload = "bash -c '" + strings.ReplaceAll(payload, "'", `'\\''`) + "'"
	}
	r := bunShellReport(t, strings.Repeat("Bun.$`true`;", 60))
	if !r.Top || !r.HasTop() || !strings.Contains(r.Reason, "budget") {
		t.Fatalf("expected JS budget exhaustion: %s", r.Reason)
	}
}
