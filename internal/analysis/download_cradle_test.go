package analysis

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
)

func TestCleanScriptPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"f", "f"},
		{"./f", "f"},
		{"././/f", "f"},
		{"/tmp/f", "/tmp/f"},
		{"bin/../f", "f"},
		{"sub/./f", "sub/f"},
		{"..", ".."},
		{"", ""},
		{".", ""},
		{"./", ""},
	}
	for _, tc := range cases {
		if got := cleanScriptPath(tc.in); got != tc.want {
			t.Errorf("cleanScriptPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsCodeStringFlag(t *testing.T) {
	cases := []struct {
		base, flag string
		want       bool
	}{
		{"bash", "-c", true},
		{"bash", "-ec", true}, // clustered short flags
		{"sh", "--command", true},
		{"bash", "-e", false}, // errexit leaves the operand a script
		{"bash", "--noprofile", false},
		{"python3", "-c", true},
		{"python3", "-u", false},
		{"perl", "-e", true},
		{"perl", "-E", true},
		{"ruby", "-e", true},
		{"node", "-e", true},
		{"node", "-p", true},
		{"php", "-r", true},
		{"source", "-c", false}, // reads a file operand
		{".", "-e", false},
	}
	for _, tc := range cases {
		if got := isCodeStringFlag(tc.base, tc.flag); got != tc.want {
			t.Errorf("isCodeStringFlag(%q, %q) = %v, want %v", tc.base, tc.flag, got, tc.want)
		}
	}
}

func TestExecutedScriptPath(t *testing.T) {
	lit := func(v string) *bash.Word { return &bash.Word{Value: v, Literal: true} }
	cases := []struct {
		name string
		cmd  *bash.Command
		want string
	}{
		{"direct relative", &bash.Command{Name: "./f"}, "f"},
		{"direct absolute", &bash.Command{Name: "/tmp/f"}, "/tmp/f"},
		{"bare name is PATH lookup", &bash.Command{Name: "f"}, ""},
		{"shell script operand", &bash.Command{Name: "bash", Args: []*bash.Word{lit("f")}}, "f"},
		{"shell flag then script", &bash.Command{Name: "sh", Args: []*bash.Word{lit("-e"), lit("./f")}}, "f"},
		{"shell code string", &bash.Command{Name: "bash", Args: []*bash.Word{lit("-c"), lit("f")}}, ""},
		{"source operand", &bash.Command{Name: "source", Args: []*bash.Word{lit("f")}}, "f"},
		{"dot operand", &bash.Command{Name: ".", Args: []*bash.Word{lit("f")}}, "f"},
		{"awk operand is program text", &bash.Command{Name: "awk", Args: []*bash.Word{lit("f")}}, ""},
		{"nil command", nil, ""},
	}
	for _, tc := range cases {
		if got := executedScriptPath(tc.cmd); got != tc.want {
			t.Errorf("%s: executedScriptPath = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestApplyDownloadCradlesLinksOrderedChain(t *testing.T) {
	// An ingest write for f, an exec of ./f after the download client: the pass
	// adds a FlowCradle CodeExec over f.
	effects := []engine.Effect{{
		Kind:    engine.KindFSWrite,
		Target:  engine.ScopeOf("f"),
		Mode:    engine.ModeDirect,
		NetFlow: engine.FlowIngest,
	}}
	cmds := []*bash.Command{
		{Name: "curl"},
		{Name: "chmod"},
		{Name: "./f"},
	}
	out := applyDownloadCradles(effects, cmds)
	var sink *engine.Effect
	for i := range out {
		if out[i].NetFlow == engine.FlowCradle {
			sink = &out[i]
		}
	}
	if sink == nil {
		t.Fatalf("no cradle sink added: %v", out)
	}
	if sink.Kind != engine.KindCodeExec || !sink.Target.Contains("f") {
		t.Errorf("cradle sink = %v, want CodeExec over f", sink)
	}

	// The same commands without an ingest write add nothing.
	if got := applyDownloadCradles([]engine.Effect{}, cmds); len(got) != 0 {
		t.Errorf("no ingest write must add no sink, got %v", got)
	}

	// Executing before the download client is not a download-then-run.
	reordered := []*bash.Command{{Name: "./f"}, {Name: "curl"}}
	if got := applyDownloadCradles(effects, reordered); len(got) != len(effects) {
		t.Errorf("exec before fetch must add no sink, got %v", got)
	}
}
