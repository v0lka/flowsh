// Runner (npx, bunx) and project-local binary-path resolution.
//
// A JavaScript project invokes the same binary under three spellings — the
// package runner (npx vitest …), the project-local bin path
// (./node_modules/.bin/vitest …) and the bare name (vitest …). The executed
// binary — and therefore its effect — is the same, so the binder resolves all
// three onto one knowledge-base command. This is the endgame the KB note in
// kb/data/toolchain.yaml prescribed: npx stays WITHOUT a KB signature of its
// own (a signature would bound the runner form while the path form stayed ⊤,
// splitting the audited 963134/963140 retry pair); instead the binder resolves
// the runner and the node_modules/.bin path to the bare binary and binds that.
//
// Fail-closed rules (each degrades to the top ⊤, never to a guess):
//   - the runner names no operand, or the operand is not a literal word
//     (npx $PKG — the executed binary is not statically known);
//   - the resolved operand matches no knowledge-base command (npx
//     some-unmodelled-pkg — a registry fetch whose code the analysis cannot
//     see);
//   - the runner's -c/--call flag is present: it executes an arbitrary shell
//     string (npx -c 'curl … | sh'), the exact download-cradle shape the
//     criteria exist for — never bounded by name resolution.
//
// The registry fetch the runner MAY perform when the package is not installed
// locally is deliberately not modelled, matching the sibling entries the KB
// already ships: npm run/exec and bun execute package scripts without a
// NetEgress effect. The executed binary's own signature is the bound surface.

package bind

import "strings"

// runnerSpec describes how a package/build runner names the program it
// executes. The runner form differs from the direct binary path while the
// executed program — and therefore its effect — is the same.
type runnerSpec struct {
	// subcommands are the words that introduce the payload (`npm exec rm`,
	// `poetry run rm`). The first non-flag word must be one of them and is
	// consumed. Empty means the first non-flag operand is the payload (npx,
	// bunx, uvx).
	subcommands map[string]bool
	// valueFlags are the runner's options that take a separate value, so the
	// word after one is that flag's value, not the executed program.
	valueFlags map[string]bool
	// shellFlags are options whose value is an arbitrary shell string the
	// runner passes to a shell: no name resolution can bound the call.
	shellFlags map[string]bool
	// terminator drops a `--` word that separates the runner's own options
	// from the payload (npm exec rm -- -rf /).
	terminator bool
	// onlySinkPayload restricts the runner form to a payload that is itself a
	// code-execution sink (corepack sh -c …). Every other operand (corepack
	// install, corepack npm …) is an ordinary invocation of the command and
	// binds through its own knowledge-base row.
	onlySinkPayload bool
}

// defaultRunnerValueFlags/defaultRunnerShellFlags are the shared option sets
// of the plain runners (npx, bunx): -p/--package takes a value, -c/--call is an
// arbitrary shell string.
var (
	defaultRunnerValueFlags = map[string]bool{"-p": true, "--package": true}
	defaultRunnerShellFlags = map[string]bool{"-c": true, "--call": true}
)

// packageRunners are the runners whose payload names the binary or script that
// actually executes. A runner whose declared subcommand is absent (`pipenv
// install`, `conda env list`, `go build`) is not a runner invocation and binds
// through its own knowledge-base row.
var packageRunners = map[string]runnerSpec{
	"npx":      {},
	"bunx":     {},
	"npm":      {subcommands: optSet("exec", "x", "run", "run-script"), terminator: true},
	"pnpm":     {subcommands: optSet("exec", "run"), terminator: true},
	"yarn":     {subcommands: optSet("exec")},
	"bun":      {subcommands: optSet("x", "run")},
	"deno":     {subcommands: optSet("task")},
	"bundle":   {subcommands: optSet("exec")},
	"composer": {subcommands: optSet("exec")},
	"poetry":   {subcommands: optSet("run")},
	"pipenv":   {subcommands: optSet("run")},
	"conda":    {subcommands: optSet("run"), valueFlags: optSet("-n", "--name", "-p", "--prefix")},
	"pipx":     {subcommands: optSet("run")},
	"uv":       {subcommands: optSet("run")},
	"cross":    {subcommands: optSet("run")},
	"corepack": {onlySinkPayload: true},
	"flatpak":  {subcommands: optSet("run"), terminator: true},
	"pdm":      {subcommands: optSet("run")},
	"hatch":    {subcommands: optSet("run")},
	"rustup":   {subcommands: optSet("run")},
	"go":       {subcommands: optSet("run", "generate")},
	"mix":      {subcommands: optSet("run")},
	"lein":     {subcommands: optSet("run")},
}

func optSet(opts ...string) map[string]bool {
	m := make(map[string]bool, len(opts))
	for _, o := range opts {
		m[o] = true
	}
	return m
}

// nodeModulesBin is the directory segment every JavaScript project exposes its
// local tool binaries under; stripping it maps a project-local binary path onto
// the bare binary name.
const nodeModulesBin = "node_modules/.bin"

// valueFlagsFor returns the runner's value-taking option set, defaulting to the
// plain-runner set when the spec declares none.
func (s runnerSpec) valueFlagsFor() map[string]bool {
	if s.valueFlags != nil {
		return s.valueFlags
	}
	return defaultRunnerValueFlags
}

// shellFlagsFor returns the runner's shell-string option set, defaulting to the
// plain-runner set when the spec declares none.
func (s runnerSpec) shellFlagsFor() map[string]bool {
	if s.shellFlags != nil {
		return s.shellFlags
	}
	return defaultRunnerShellFlags
}

// IsPackageRunner reports whether name is a package/build runner whose payload
// names the executed program.
func IsPackageRunner(name string) bool {
	_, ok := packageRunners[name]
	return ok
}

// StripBinaryPath reduces a command name to its bare binary: any
// node_modules/.bin directory segment is stripped (whole-segment match, so
// ./node_modules/.binx/ never trips it) and any remaining directory is cut.
// ./node_modules/.bin/tsc, node_modules/.bin/tsc, /abs/node_modules/.bin/tsc
// and /usr/bin/tsc all reduce to tsc.
func StripBinaryPath(name string) string {
	if i := strings.LastIndex(name, nodeModulesBin); i >= 0 {
		end := i + len(nodeModulesBin)
		// Strip only a whole path segment (node_modules/.bin/…), never a
		// directory that merely contains the substring (./node_modules/.binx/…).
		if (i == 0 || name[i-1] == '/' || name[i-1] == '\\') &&
			(end == len(name) || name[end] == '/' || name[end] == '\\') {
			name = name[end:]
		}
	}
	if j := strings.LastIndexAny(name, `/\`); j >= 0 {
		name = name[j+1:]
	}
	return name
}

// runnerFlag splits a runner flag word into its flag name and whether its value
// is attached to the same word. --call=X and -cX bind the same flag as
// --call X and -c X, so the fail-closed check must see through the attachment.
func runnerFlag(word string) (name string, attached bool) {
	if !strings.HasPrefix(word, "-") || word == "-" || word == "--" {
		return word, false
	}
	if eq := strings.IndexByte(word, '='); eq >= 0 {
		return word[:eq], true
	}
	if !strings.HasPrefix(word, "--") && len(word) > 2 {
		return word[:2], true
	}
	return word, false
}

// runnerBinary consumes the runner's own words from a plain-string argv and
// returns the executed binary operand plus the argv that survives for it. It is
// the string-level twin of runnerPayload, kept for the comparable form (the
// canonical view), which carries no literalness information: every word is
// literal, so it delegates to runnerPayload rather than duplicating the
// consumption rule — the two cannot drift.
func runnerBinary(name string, args []string) (bin string, rest []string, ok bool) {
	argv := make([]Arg, len(args))
	for i, a := range args {
		argv[i] = Arg{Value: a, Literal: true}
	}
	operand, tail, ok, applicable := runnerPayload(name, argv)
	if !ok || !applicable {
		return "", nil, false
	}
	rest = make([]string, len(tail))
	for i, a := range tail {
		rest[i] = a.Value
	}
	return operand.Value, rest, true
}

// runnerPayload is the runner consumption used by resolution: the runner's own
// words (flags and value operands, the terminator, the subcommand word) are
// consumed and the first non-flag LITERAL operand — before or after the --
// terminator — is the executed program. A non-literal word met before the
// operand (npx $PKG) or as the -- operand (npx -- $PKG) makes the program
// unknowable — the call stays ⊤.
//
// applicable reports whether the invocation is a runner form at all: a runner
// whose declared subcommand is absent (pipenv install, go build) binds through
// its own knowledge-base row instead. For a runner with no declared subcommand
// the form is always applicable.
func runnerPayload(name string, args []Arg) (operand Arg, rest []Arg, ok, applicable bool) {
	spec, isRunner := packageRunners[name]
	if !isRunner {
		return Arg{}, nil, false, false
	}
	valueFlags := spec.valueFlagsFor()
	shellFlags := spec.shellFlagsFor()
	subcommandSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.Value == "--" && a.Literal {
			// The payload follows the option terminator.
			if i+1 >= len(args) {
				continue
			}
			if !args[i+1].Literal {
				return Arg{}, nil, false, true
			}
			payload, tail := args[i+1], args[i+2:]
			if spec.subcommands != nil && !subcommandSeen {
				// A `--` before the declared subcommand is a usage form the
				// runner does not document; do not guess.
				return Arg{}, nil, false, false
			}
			return payload, dropTerminator(tail, spec.terminator), true, true
		}
		if strings.HasPrefix(a.Value, "-") {
			if !a.Literal {
				// A dynamic word in flag position: what follows it cannot be
				// known to be a flag value or the program.
				return Arg{}, nil, false, true
			}
			flag, attached := runnerFlag(a.Value)
			// -c/--call executes an arbitrary shell string: unresolvable,
			// whether written -c X, --call X, --call=X or -cX.
			if shellFlags[flag] {
				return Arg{}, nil, false, true
			}
			// Skip a value-taking runner flag together with its value
			// (-p foo); a value attached to the flag (--package=foo) has no
			// separate word to skip.
			if valueFlags[flag] && !attached {
				i++
			}
			continue
		}
		if spec.subcommands != nil && !subcommandSeen {
			if !a.Literal || !spec.subcommands[a.Value] {
				// Not the runner's declared subcommand: this is an ordinary
				// invocation of the command (pipenv install), not a runner form.
				return Arg{}, nil, false, false
			}
			subcommandSeen = true
			continue
		}
		if !a.Literal {
			return Arg{}, nil, false, true
		}
		return a, dropTerminator(args[i+1:], spec.terminator), true, true
	}
	if spec.subcommands != nil && !subcommandSeen {
		return Arg{}, nil, false, false
	}
	if spec.subcommands == nil && len(args) == 0 {
		// A bare no-subcommand runner (uvx, corepack, npx) names no program;
		// bind its own row rather than reporting an unresolvable payload.
		return Arg{}, nil, false, false
	}
	return Arg{}, nil, false, true
}

// dropTerminator removes a leading `--` from the payload's argv for runners
// that use it to separate their own options from the payload (npm exec rm --
// -rf /): the binder must see `rm -rf /`, not a `--` operand.
func dropTerminator(rest []Arg, terminator bool) []Arg {
	if !terminator || len(rest) == 0 || rest[0].Value != "--" || !rest[0].Literal {
		return rest
	}
	return rest[1:]
}

// scriptSubcommands are the package runners' subcommands whose operand names a
// script of the package rather than a binary (`npm run build`, `npm run-script
// test`, `pnpm run test`, `bun run test`): the runner executes that script
// through the shell, so the call is code execution over the script's name in
// addition to whatever the payload peel binds (Finding 23).
var scriptSubcommands = map[string]map[string]bool{
	"npm":  optSet("run", "run-script"),
	"pnpm": optSet("run"),
	"bun":  optSet("run"),
}

// scriptRunnerScript returns the script operand of a run-script runner form —
// the first literal non-flag word after the declared subcommand — and false
// for every other invocation (another runner, the exec form, a `--` payload
// form, a subcommand the runner does not declare, a non-literal script name).
func scriptRunnerScript(name string, args []Arg) (Arg, bool) {
	subs, ok := scriptSubcommands[name]
	if !ok {
		return Arg{}, false
	}
	spec := packageRunners[name]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.Value == "--" && a.Literal {
			return Arg{}, false
		}
		if strings.HasPrefix(a.Value, "-") {
			if flag, attached := runnerFlag(a.Value); spec.valueFlagsFor()[flag] && !attached {
				i++
			}
			continue
		}
		if !a.Literal || !subs[a.Value] {
			return Arg{}, false
		}
		for j := i + 1; j < len(args); j++ {
			if strings.HasPrefix(args[j].Value, "-") {
				continue
			}
			if !args[j].Literal {
				return Arg{}, false
			}
			return args[j], true
		}
		return Arg{}, false
	}
	return Arg{}, false
}

// NormalizeBinaryName reduces a resolved command name, with its argument
// values, to the normalized binary plus the argument list that survives: the
// basename of the name with any node_modules/.bin segment stripped
// (./node_modules/.bin/tsc, node_modules/.bin/tsc and /abs/node_modules/.bin/
// tsc all reduce to tsc), or — for a package runner — the runner's first
// non-flag operand with the runner's own words consumed (npx --yes tsc -b →
// (tsc, [-b])). A runner that names no operand keeps the basename rule, so
// bare npx still reports itself.
//
// This is the comparable-FORM normalization the report's CommandCall view is
// built on. It carries no literalness information, but it applies the same
// fail-closed rule the binding layer does: a runner invocation carrying
// -c/--call consumes no operand, so the runner keeps its own basename
// (npx -c 'X' Y normalizes to (npx, [-c X Y]), not (Y, [])) rather than
// reporting the arbitrary shell string's word as the executed binary. That
// tightening is the only comparable-form change from the pre-bind npx
// handling; the audited runner/path retry pair is unaffected.
func NormalizeBinaryName(name string, args []string) (string, []string) {
	if name == "" {
		return "", args
	}
	if IsPackageRunner(name) {
		if bin, rest, ok := runnerBinary(name, args); ok {
			return StripBinaryPath(bin), rest
		}
	}
	return StripBinaryPath(name), args
}
