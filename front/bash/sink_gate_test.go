package bash

import "testing"

// gateTestState is a fixed SinkGateState for the unit table: the state
// questions answered the way a clean shell program's would be.
type gateTestState struct {
	stdinFed   bool
	pythonEnv  bool
	workingDir bool
	shadowed   bool
}

func (s gateTestState) StdinFed() bool                   { return s.stdinFed }
func (s gateTestState) PythonStartupEnvSet() bool        { return s.pythonEnv }
func (s gateTestState) WorkingDirKnown() bool            { return s.workingDir }
func (s gateTestState) PythonModuleShadowed(string) bool { return s.shadowed }

// cleanState answers every state question the way a fresh shell program's
// interpreter does: no stdin feed, no PYTHON* variables, the default tracked
// working directory, no shadowing write.
func cleanState() gateTestState { return gateTestState{workingDir: true} }

// TestParseEnvExec pins the string-level twin of the wrapper peel's env
// specification: which operand env execs, which are its assignments, and the
// fail-closed shapes.
func TestParseEnvExec(t *testing.T) {
	for _, tc := range []struct {
		name, invoked string
		argv          []string
		wantCmd       int
		wantAssigns   []int
		wantUnres     bool
		wantNoCommand bool
	}{
		{name: "plain operand", invoked: "env", argv: []string{"python", "-m", "pip"}, wantCmd: 0},
		{name: "path-qualified env", invoked: "/usr/bin/env", argv: []string{"python", "-m", "pip"}, wantCmd: 0},
		{name: "assignment before the operand", invoked: "env", argv: []string{"FOO=1", "python", "-m"}, wantCmd: 1, wantAssigns: []int{0}},
		{name: "empty assignment value", invoked: "env", argv: []string{"FOO=", "python"}, wantCmd: 1, wantAssigns: []int{0}},
		{name: "flag option", invoked: "env", argv: []string{"-i", "python"}, wantCmd: 1},
		{name: "value option consumes its value", invoked: "env", argv: []string{"-u", "PYTHONPATH", "python"}, wantCmd: 2},
		{name: "value option with attached long value", invoked: "env", argv: []string{"--unset=FOO", "python"}, wantCmd: 1},
		{name: "value option with abbreviated long spelling", invoked: "env", argv: []string{"--un", "FOO", "python"}, wantCmd: 2},
		{name: "chdir with value", invoked: "env", argv: []string{"-C", "/tmp", "python"}, wantCmd: 2},
		{name: "attached short value", invoked: "env", argv: []string{"-uFOO", "python"}, wantCmd: 1},
		{name: "option terminator", invoked: "env", argv: []string{"--", "python", "-m"}, wantCmd: 1},
		{name: "bare env runs nothing", invoked: "env", argv: nil, wantCmd: -1, wantNoCommand: true},
		{name: "assignments only run nothing", invoked: "env", argv: []string{"FOO=1"}, wantCmd: -1, wantAssigns: []int{0}, wantNoCommand: true},
		{name: "trailing value option runs nothing", invoked: "env", argv: []string{"-u"}, wantCmd: -1, wantNoCommand: true},
		{name: "unbound long option", invoked: "env", argv: []string{"--foo", "python"}, wantUnres: true},
		{name: "ambiguous long option", invoked: "env", argv: []string{"--d", "python"}, wantUnres: true},
		{name: "split string short", invoked: "env", argv: []string{"-S", "python -m pip"}, wantUnres: true},
		{name: "split string long", invoked: "env", argv: []string{"--split-string=python"}, wantUnres: true},
		{name: "split string abbreviation", invoked: "env", argv: []string{"--s=x", "python"}, wantUnres: true},
		{name: "split string in short cluster", invoked: "env", argv: []string{"-iS'python'", "python"}, wantUnres: true},
		{name: "unknown empty operand word", invoked: "env", argv: []string{"", "python"}, wantUnres: true},
		{name: "not env", invoked: "python", argv: []string{"-m", "pip"}, wantCmd: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseEnvExec(tc.invoked, tc.argv)
			if got.Unresolved != tc.wantUnres {
				t.Errorf("ParseEnvExec(%q, %v) Unresolved = %t, want %t", tc.invoked, tc.argv, got.Unresolved, tc.wantUnres)
			}
			if got.Wrapped && got.Command != tc.wantCmd && !tc.wantUnres {
				t.Errorf("ParseEnvExec(%q, %v) Command = %d, want %d", tc.invoked, tc.argv, got.Command, tc.wantCmd)
			}
			if !equalInts(got.Assigns, tc.wantAssigns) {
				t.Errorf("ParseEnvExec(%q, %v) Assigns = %v, want %v", tc.invoked, tc.argv, got.Assigns, tc.wantAssigns)
			}
			if got.Wrapped && !tc.wantUnres {
				runsNothing := got.Command < 0
				if runsNothing != tc.wantNoCommand {
					t.Errorf("ParseEnvExec(%q, %v) runs nothing = %t, want %t", tc.invoked, tc.argv, runsNothing, tc.wantNoCommand)
				}
			}
		})
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSinkGateState pins the shared gate's stateful decisions: the shell
// dispatch and the JavaScript Bun.spawn facade consume this one predicate, so
// its env peeling, Bun CLI exception and package-manager startup conditions
// are pinned once here.
func TestSinkGateState(t *testing.T) {
	for _, tc := range []struct {
		name, invoked string
		argv          []string
		st            SinkGateState
		want          bool
	}{
		{name: "interpreter sink", invoked: "python", argv: []string{"-c", "x"}, st: cleanState(), want: true},
		{name: "path-qualified sink", invoked: "/usr/bin/python3", argv: []string{"-c", "x"}, st: cleanState(), want: true},
		{name: "env-wrapped sink", invoked: "env", argv: []string{"python", "-c", "x"}, st: cleanState(), want: true},
		{name: "env-wrapped sink with assignment", invoked: "env", argv: []string{"FOO=1", "bash", "-c", "x"}, st: cleanState(), want: true},
		{name: "pip module form", invoked: "python", argv: []string{"-m", "pip", "install", "x"}, st: cleanState(), want: false},
		{name: "env-wrapped pip module form", invoked: "env", argv: []string{"python", "-m", "pip", "install", "x"}, st: cleanState(), want: false},
		{name: "env-wrapped pip module form with value option", invoked: "env", argv: []string{"-u", "Y", "python", "-m", "pip"}, st: cleanState(), want: false},
		{name: "shadowing write refuses the exception", invoked: "python", argv: []string{"-m", "pip"}, st: gateTestState{workingDir: true, shadowed: true}, want: true},
		{name: "env-wrapped shadowing write refuses the exception", invoked: "env", argv: []string{"python", "-m", "pip"}, st: gateTestState{workingDir: true, shadowed: true}, want: true},
		{name: "unknown working directory refuses the exception", invoked: "python", argv: []string{"-m", "pip"}, st: gateTestState{}, want: true},
		{name: "PYTHON* startup variable refuses the exception", invoked: "python", argv: []string{"-m", "pip"}, st: gateTestState{workingDir: true, pythonEnv: true}, want: true},
		{name: "-I isolates the environment and sys.path", invoked: "python", argv: []string{"-I", "-m", "pip"}, st: gateTestState{pythonEnv: true, shadowed: true}, want: false},
		{name: "nil state fails closed on the exception", invoked: "python", argv: []string{"-m", "pip"}, st: nil, want: true},
		{name: "unresolvable env option run", invoked: "env", argv: []string{"--foo", "python"}, st: cleanState(), want: true},
		{name: "env split string", invoked: "env", argv: []string{"-S", "python -m pip"}, st: cleanState(), want: true},
		{name: "bare env runs nothing", invoked: "env", argv: nil, st: cleanState(), want: false},
		{name: "env-wrapped non-sink operand", invoked: "env", argv: []string{"rm", "-rf", "/tmp/x"}, st: cleanState(), want: false},
		{name: "bun CLI form", invoked: "bun", argv: []string{"add", "x"}, st: cleanState(), want: false},
		{name: "bun runtime form stays with the CLI dispatch", invoked: "bun", argv: []string{"run", "build"}, st: cleanState(), want: false},
		{name: "stdin-fed bun runtime is the runtime, not the CLI", invoked: "bun", argv: []string{"run", "build"}, st: gateTestState{stdinFed: true, workingDir: true}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SinkGate(tc.invoked, tc.argv, tc.st); got != tc.want {
				t.Errorf("SinkGate(%q, %v, %+v) = %t, want %t", tc.invoked, tc.argv, tc.st, got, tc.want)
			}
		})
	}
}
