package bash

import (
	"slices"
	"strings"
)

// BunInvocation describes dispatch, not safety. Command is a canonical path
// (e.g. "pm cache rm"); empty means unknown. Args is the unvalidated command
// tail, or forwarded argv for a runner. It borrows the caller's storage.
// Ambiguous preserves a possible project-defined execution alongside the
// builtin candidate. Target holds script, package binary or inline source.
type BunInvocation struct {
	Command, Target, Package string
	Args                     []string
	Ambiguous                bool
}

const maxBunArgs = 1024

// ParseBunCLI classifies concrete words after expansion, excluding argv[0].
// Callers must retain unknown execution for dynamic words and unsupported
// options. See specs/domains/bun-cli.md for the pinned dispatch matrix.
func ParseBunCLI(name string, argv []string) BunInvocation {
	var b BunInvocation
	if len(argv) > maxBunArgs {
		return b
	}
	switch commandBase(name) {
	case "bunx":
		b.Command = "x"
	case "bun":
		if len(argv) == 0 {
			return BunInvocation{Command: "help"}
		}
	default:
		return b
	}
	for len(argv) > 0 {
		word := argv[0]
		argv = argv[1:]
		if word == "" {
			return BunInvocation{}
		}
		if word == "--" {
			if b.Command == "pm" || len(argv) == 0 || argv[0] == "" {
				return BunInvocation{}
			}
			if b.Command == "" {
				b.Command = "auto"
			}
			b.Target, b.Args = argv[0], argv[1:]
			return b
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			flag, value, attached := strings.Cut(word, "=")
			if b.Command != "x" && b.Command != "pm" && len(word) > 2 && (word[:2] == "-e" || word[:2] == "-p") {
				flag, value, attached = word[:2], strings.TrimPrefix(word[2:], "="), true
			}
			switch flag {
			case "-h", "--help", "-v", "--version", "--revision":
				if attached || (b.Command != "" && flag != "-h" && flag != "--help") {
					return BunInvocation{}
				}
				if flag == "-h" {
					flag = "--help"
				}
				if flag == "-v" {
					flag = "--version"
				}
				return BunInvocation{Command: flag[2:], Target: b.Command, Args: argv, Ambiguous: b.Ambiguous || len(argv) > 0}
			case "--silent", "--verbose", "--bun", "-b", "--watch", "--hot", "--no-install", "--no-script", "--if-present", "--workspaces", "--parallel", "--sequential", "--ignore-scripts", "--trust", "-g", "--global":
				if attached {
					return BunInvocation{}
				}
			case "--cwd", "--config", "-c", "--registry", "--env-file", "--filter", "--preload", "--require", "--import", "-r", "--ca", "--cafile", "--minimum-release-age", "--package", "-p", "--print", "-e", "--eval", "--aot-program-file":
				if !attached {
					if len(argv) == 0 || strings.HasPrefix(argv[0], "-") {
						return BunInvocation{}
					}
					value, argv = argv[0], argv[1:]
				}
				if value == "" {
					return BunInvocation{}
				}
				switch flag {
				case "--package", "-p", "--print", "-e", "--eval", "--aot-program-file":
					if b.Command == "x" && (flag == "--package" || flag == "-p") {
						b.Package = value
						continue
					}
					if b.Command != "" || flag == "--package" {
						return BunInvocation{}
					}
					cmd := "eval"
					if flag == "-p" || flag == "--print" {
						cmd = "print"
					}
					if flag == "--aot-program-file" {
						cmd = "aot"
					}
					return BunInvocation{Command: cmd, Target: value, Args: argv, Ambiguous: b.Ambiguous || len(argv) > 0}
				}
			default:
				return BunInvocation{}
			}
			if b.Command == "" {
				b.Ambiguous = true
			} // script_or_command.rs: dispatch after flags may consult the project
			continue
		}
		switch b.Command {
		case "run", "x":
			b.Target = word
			if b.Command == "run" && len(argv) > 0 && argv[0] == "--" {
				argv = argv[1:]
			}
			b.Args = argv
			return b
		case "pm":
			return bunPM(word, argv, b.Ambiguous)
		}
		switch word {
		case "run", "x", "pm":
			b.Command = word
			continue
		case "bun":
			word = "build"
		case "i", "install":
			word = "install"
			if slices.Contains(argv, "--global") || slices.Contains(argv, "-g") {
				word = "add"
			}
		case "a":
			word = "add"
		case "up":
			word = "update"
		case "rm", "r", "uninstall":
			word = "remove"
		case "c":
			word = "create"
		case "list", "whoami":
			return bunPM(word, argv, b.Ambiguous)
		case "check", "lint", "fmt", "compile":
			b.Ambiguous = b.Ambiguous || len(argv) == 0 || argv[0] != "--no-script"
		case "build", "test", "init", "discord", "upgrade", "completions", "getcompletes", "link", "unlink", "repl", "ci", "create", "add", "update", "patch", "patch-commit", "remove", "help", "exec", "outdated", "publish", "audit", "info", "dedupe", "prune", "why":
		case "deploy", "cloud", "config", "use", "auth", "login", "logout", "fuzzilli":
			return BunInvocation{}
		default:
			b.Target, word = word, "auto"
			if len(argv) > 0 && argv[0] == "--" {
				argv = argv[1:]
			}
		}
		b.Command, b.Args = word, argv
		return b
	}
	if b.Command == "run" || b.Command == "pm" {
		return b
	}
	return BunInvocation{}
}

func bunPM(sub string, args []string, ambiguous bool) BunInvocation {
	switch sub {
	case "list":
		sub = "ls"
	case "cache", "pkg":
		if len(args) > 0 {
			action := args[0]
			if sub == "cache" && !slices.Contains([]string{"rm", "prune", "pack", "unpack"}, action) || sub == "pkg" && !slices.Contains([]string{"get", "set", "delete", "fix"}, action) {
				return BunInvocation{}
			}
			sub += " " + action
			args = args[1:]
		}
	case "ls", "scan", "pack", "bin", "why", "diff", "licenses", "whoami", "view", "version", "hash", "hash-string", "hash-print", "fetch", "migrate", "untrusted", "trust", "default-trusted":
	default:
		return BunInvocation{}
	}
	return BunInvocation{Command: "pm " + sub, Args: args, Ambiguous: ambiguous}
}
