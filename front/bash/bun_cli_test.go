package bash_test

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/front/bash"
)

// Sources relative to oven-sh/bun bun-v1.5.0, src/runtime/cli/.
func TestBunMatrix(t *testing.T) {
	const (
		root   = "mod.rs:760-903"
		pm     = "package_manager_command.rs:222-848; bun pm --help"
		script = "script_or_command.rs:1-38"
		help   = "bun --help"
		x      = "bun x --help"
	)
	for _, tt := range []struct{ name, want, source string }{
		{"bun", "help", help},
		{"bun help", "help", root},
		{"bun -h", "help", help},
		{"bun --help", "help", help},
		{"bun -v", "version", help},
		{"bun --version", "version", help},
		{"bun --revision", "revision", help},
		{"bun run", "run", root},
		{"bun run build", "run", root},
		{"bun dev", "auto", root},
		{"bun app.ts", "auto", help},
		{"bun -", "auto", root},
		{"bun -e add", "eval", help},
		{"bun --eval=add", "eval", help},
		{"bun -p add", "print", help},
		{"bun --print=add", "print", help},
		{"bun --aot-program-file=file", "aot", help},
		{"bun build", "build", root},
		{"bun bun", "build", root},
		{"bun test", "test", root},
		{"bun check", "check", script},
		{"bun lint", "lint", script},
		{"bun fmt", "fmt", script},
		{"bun compile", "compile", script},
		{"bun x tool", "x", x},
		{"bunx tool", "x", x},
		{"bun repl", "repl", root},
		{"bun exec cmd", "exec", root},
		{"bun install", "install", root},
		{"bun i", "install", root},
		{"bun i -g pkg", "add", root},
		{"bun ci", "ci", root},
		{"bun add", "add", root},
		{"bun a", "add", root},
		{"bun remove", "remove", root},
		{"bun rm", "remove", root},
		{"bun r", "remove", root},
		{"bun uninstall", "remove", root},
		{"bun update", "update", root},
		{"bun up", "update", root},
		{"bun audit", "audit", root},
		{"bun dedupe", "dedupe", root},
		{"bun prune", "prune", root},
		{"bun outdated", "outdated", root},
		{"bun link", "link", root},
		{"bun unlink", "unlink", root},
		{"bun publish", "publish", root},
		{"bun patch", "patch", root},
		{"bun patch-commit", "patch-commit", root},
		{"bun info", "info", root},
		{"bun why", "why", root},
		{"bun init", "init", root},
		{"bun create", "create", root},
		{"bun c", "create", root},
		{"bun upgrade", "upgrade", root},
		{"bun discord", "discord", root},
		{"bun completions", "completions", root},
		{"bun getcompletes", "getcompletes", root},
		{"bun list", "pm ls", root},
		{"bun whoami", "pm whoami", root},
		{"bun pm", "pm", root},
		{"bun pm scan", "pm scan", pm},
		{"bun pm pack", "pm pack", pm},
		{"bun pm bin", "pm bin", pm},
		{"bun pm list", "pm ls", pm},
		{"bun pm ls", "pm ls", pm},
		{"bun pm why", "pm why", pm},
		{"bun pm diff", "pm diff", pm},
		{"bun pm licenses", "pm licenses", pm},
		{"bun pm whoami", "pm whoami", pm},
		{"bun pm view", "pm view", pm},
		{"bun pm version", "pm version", pm},
		{"bun pm pkg", "pm pkg", pm},
		{"bun pm pkg get", "pm pkg get", pm},
		{"bun pm pkg set", "pm pkg set", pm},
		{"bun pm pkg delete", "pm pkg delete", pm},
		{"bun pm pkg fix", "pm pkg fix", pm},
		{"bun pm hash", "pm hash", pm},
		{"bun pm hash-print", "pm hash-print", pm},
		{"bun pm hash-string", "pm hash-string", pm},
		{"bun pm cache", "pm cache", pm},
		{"bun pm cache rm", "pm cache rm", pm},
		{"bun pm cache prune", "pm cache prune", pm},
		{"bun pm cache pack", "pm cache pack", pm},
		{"bun pm cache unpack", "pm cache unpack", pm},
		{"bun pm fetch", "pm fetch", pm},
		{"bun pm migrate", "pm migrate", pm},
		{"bun pm untrusted", "pm untrusted", pm},
		{"bun pm trust", "pm trust", pm},
		{"bun pm default-trusted", "pm default-trusted", pm},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := strings.Fields(tt.name)
			got := bash.ParseBunCLI(a[0], a[1:])
			if got.Command != tt.want || tt.source == "" {
				t.Errorf("ParseBunCLI(%q) = %+v, want %q (%s)", tt.name, got, tt.want, tt.source)
			}
		})
	}
}

func TestBunBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name, cmd, target, pkg, tail string
		amb                          bool
	}{
		{"bun run dev --watch", "run", "dev", "", "--watch", false},
		{"bun run --watch dev -- -e add", "run", "dev", "", "-e add", false},
		{"bun --cwd add run build", "run", "build", "", "", true},
		{"bun -- build", "auto", "build", "", "", false},
		{"bun -e add", "eval", "add", "", "", false},
		{"bun lint", "lint", "", "", "", true},
		{"bun lint --no-script", "lint", "", "", "--no-script", false},
		{"/bin/bunx -p pkg tool --help", "x", "tool", "pkg", "--help", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := strings.Fields(tt.name)
			got := bash.ParseBunCLI(a[0], a[1:])
			if got.Command != tt.cmd || got.Target != tt.target || got.Package != tt.pkg || strings.Join(got.Args, " ") != tt.tail || got.Ambiguous != tt.amb {
				t.Errorf("ParseBunCLI(%q)=%+v, want %+v", tt.name, got, tt)
			}
		})
	}
	for _, s := range []string{"--unknown add", "pm unknown", "pm cache future", "pm pkg invalid", "add --unknown", "--print add", "-- add", "run add", "--preload plugin add", "dev", "pm trust foo", "deploy"} {
		if bash.PackageManagerForm("bun", strings.Fields(s)) {
			t.Errorf("PackageManagerForm(bun,%q)=true, want false", s)
		}
	}
	if got := bash.ParseBunCLI("bun", append([]string{"install"}, make([]string, 1024)...)); got.Command != "" {
		t.Errorf("ParseBunCLI(1025 args)=%+v, want unknown", got)
	}
}
