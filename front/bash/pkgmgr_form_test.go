package bash_test

// Tests for the package-manager exception to the code-execution sink rule.
//
// A sink that is also a package manager (`bun`, `python -m pip`) spells its
// bounded dependency subcommands with the same binary; the frontend must let
// those invocations reach the knowledge-base binding instead of degrading them
// to ⊤. Every other spelling of the same binary keeps the ⊤. The pinned
// grammar is shared with the binder (PackageManagerModule), so these tables are
// the contract both layers read.

import (
	"testing"

	"github.com/v0lka/flowsh/front/bash"
)

func TestPackageManagerForm(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		want bool
	}{
		// bounded package operations
		{"bun", []string{"add", "lodahs"}, true},
		{"bun", []string{"install"}, true},
		{"bun", []string{"i", "lodahs"}, true},
		{"bun", []string{"remove", "lodahs"}, true},
		{"bun", []string{"update"}, true},
		{"bun", []string{"--cwd", "app", "add", "lodahs"}, true},
		{"/usr/local/bin/bun", []string{"add", "lodahs"}, true},
		{"python", []string{"-m", "pip", "install", "lodahs"}, true},
		{"python3", []string{"-mpip", "install", "lodahs"}, true},
		{"python3", []string{"-X", "dev", "-m", "pip", "install", "lodahs"}, true},
		{"python3", []string{"-I", "-m", "pip", "install", "lodahs"}, true},
		{"python3", []string{"-W", "ignore", "-m", "pip", "install", "lodahs"}, true},
		// runtime spellings keep the sink
		{"bun", []string{"run", "dev"}, false},
		{"bun", []string{"create", "app"}, false},
		{"bun", []string{"x", "tsc"}, false},
		{"bun", []string{"-e", "console.log(1)"}, false},
		// `-e`/`--eval` runs code whatever operand follows it.
		{"bun", []string{"-e", "add"}, false},
		{"bun", []string{"--eval", "add"}, false},
		{"bun", []string{"--eval=add"}, false},
		{"bun", []string{"--cwd", "app", "-e", "add"}, false},
		{"bun", nil, false},
		{"python", []string{"app.py"}, false},
		{"python", []string{"-c", "import os"}, false},
		// `-c` code wins over `-m`, a bare `-` reads the program from stdin,
		// `--` ends the options, and an unknown option fails closed.
		{"python", []string{"-c", "evil", "-m", "pip", "install", "x"}, false},
		{"python", []string{"-", "-m", "pip", "install", "x"}, false},
		{"python", []string{"--", "-m", "pip", "install", "x"}, false},
		{"python", []string{"-Z", "-m", "pip", "install", "x"}, false},
		{"python", []string{"-m", "http.server"}, false},
		{"python", []string{"-m", "pip"}, true},
		{"node", []string{"add", "x"}, false},
		{"sh", []string{"-c", "rm -rf /"}, false},
	} {
		if got := bash.PackageManagerForm(tc.name, tc.argv); got != tc.want {
			t.Errorf("PackageManagerForm(%q, %v) = %v, want %v", tc.name, tc.argv, got, tc.want)
		}
	}
}

func TestPackageManagerModule(t *testing.T) {
	for _, tc := range []struct {
		name     string
		argv     []string
		module   string
		consumed int
		want     bool
	}{
		{"python", []string{"-m", "pip", "install", "lodahs"}, "pip", 2, true},
		{"python3", []string{"-m", "pip3", "install", "lodahs"}, "pip3", 2, true},
		{"python", []string{"-mpip", "install", "lodahs"}, "pip", 1, true},
		{"python", []string{"-X", "dev", "-m", "pip", "install"}, "pip", 4, true},
		{"python3", []string{"-I", "-m", "pip", "install", "x"}, "pip", 3, true},
		{"python3", []string{"-W", "ignore", "-m", "pip", "install", "x"}, "pip", 4, true},
		{"python", []string{"-m", "http.server"}, "", 0, false},
		{"python", []string{"app.py"}, "", 0, false},
		{"python", []string{"-c", "import pip"}, "", 0, false},
		{"python", []string{"-c", "evil", "-m", "pip", "install", "x"}, "", 0, false},
		{"python", []string{"-", "-m", "pip", "install", "x"}, "", 0, false},
		{"python", []string{"--", "-m", "pip", "install", "x"}, "", 0, false},
		{"python", []string{"-Z", "-m", "pip", "install", "x"}, "", 0, false},
		{"bun", []string{"-m", "pip"}, "", 0, false},
	} {
		module, consumed, ok := bash.PackageManagerModule(tc.name, tc.argv)
		if ok != tc.want || module != tc.module || consumed != tc.consumed {
			t.Errorf("PackageManagerModule(%q, %v) = (%q, %d, %v), want (%q, %d, %v)",
				tc.name, tc.argv, module, consumed, ok, tc.module, tc.consumed, tc.want)
		}
	}
}
