package bash

import (
	"encoding/base64"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/v0lka/flowsh/engine"
)

// ===========================================================================
// Command sinks and code-executing builtins
// ===========================================================================

// sinkSet is the closed set of programs the value-flow analysis treats as code
// execution sinks: feeding data to any of them means that data is executed as
// code, whose effects are by definition unknown (⊤).
var sinkSet = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true,
	"ksh": true, "ksh93": true, "csh": true, "tcsh": true, "fish": true,
	"python": true, "python2": true, "python3": true,
	"node": true, "nodejs": true, "deno": true, "bun": true,
	"perl": true, "ruby": true, "php": true, "lua": true, "tclsh": true,
	"awk": true, "gawk": true, "mawk": true, "nawk": true,
	"osascript": true, "docker": true, "podman": true,
}

// isSink reports whether name is a code-execution sink. The name is matched by
// its basename, because a shell resolves a program through PATH and executes the
// file: `/bin/sh` and `/usr/bin/python3` are the same sinks as `sh` and
// `python3`.
func isSink(name string) bool { return sinkSet[commandBase(name)] }

// IsCodeExecutionSink reports whether an invocation of name runs a program whose
// executed code the analysis cannot bound — a shell, an interpreter, a container
// runtime — matched by basename like isSink. It is the exported companion the
// binder uses so that a package runner's operand stays consistent with the
// frontend's own sink rule: the operand of `npx node -e …` runs exactly what the
// bare `node -e …` runs, so the runner spelling must stay ⊤ too.
func IsCodeExecutionSink(name string) bool { return isSink(name) }

// ---------------------------------------------------------------------------
// Package-manager forms of a sink
// ---------------------------------------------------------------------------

// bunPackageOperations are bun(1)'s dependency-management subcommands. bun is
// both a runtime/package runner (which executes code the analysis cannot bound
// and therefore stays ⊤) and a package manager; these subcommands only rewrite
// the local store/manifest and talk to the registry, so the knowledge base
// declares their effects and the invocation must bind through its row instead
// of degrading to the runtime's ⊤. The runtime subcommands (run, x, exec,
// test, build, create) are deliberately absent: they execute code.
var bunPackageOperations = map[string]bool{
	"add": true, "install": true, "i": true,
	"remove": true, "rm": true, "uninstall": true,
	"update": true, "upgrade": true,
	"link": true, "unlink": true,
	"outdated": true, "why": true, "pm": true,
	"audit": true, "info": true, "publish": true,
}

// bunOperationValueFlags are bun's own value-taking options that may precede
// the subcommand: a subcommand scan must step over their value so that
// `bun --cwd app add x` still sees `add`.
var bunOperationValueFlags = map[string]bool{
	"--cwd": true, "--config": true, "--registry": true,
}

// PackageManagerForm reports whether an invocation of a code-execution sink
// names a declared package-manager operation (`bun add …`, `python -m pip …`)
// rather than an unbounded program. It is the exported predicate the shell
// frontend applies before its sink rule: the only spellings it admits are the
// ones whose effects the knowledge base models as bounded store/registry
// operations. Everything else — `bun run build`, `python app.py`, `python -c …`
// — keeps the sink's ⊤.
func PackageManagerForm(name string, argv []string) bool {
	switch commandBase(name) {
	case "bun":
		// `bun -e CODE` / `bun --eval CODE` runs CODE: the eval option makes
		// the invocation the runtime's unbounded execution even when a
		// package-operation word follows it (`bun -e add`), so the form is
		// refused before the subcommand operand is read.
		if bunEvalForm(argv) {
			return false
		}
		form := ParseBunCLI(name, argv)
		if !bunPackageOperations[form.Command] || form.Command == "pm" {
			return false
		}
		// Only retain the legacy --cwd prefix, not runtime switches
		// whose operands could look like package commands.
		if form.Ambiguous && !(len(argv) >= 3 && argv[0] == "--cwd" && argv[2] == form.Command) {
			return false
		}
		for _, arg := range form.Args {
			if arg == "" || strings.HasPrefix(arg, "-") {
				return false
			}
		}
		sub, ok := firstOperand(argv, bunOperationValueFlags)
		return ok && bunPackageOperations[sub]
	case "python", "python2", "python3":
		_, ok := parsePythonModuleForm(argv)
		return ok
	}
	return false
}

// bunEvalForm reports whether bun's argv carries the runtime eval option
// (`-e`/`--eval`, separated or attached, or inside a short-option cluster).
// The eval code runs instead of any subcommand, so the invocation is never a
// package-manager operation.
func bunEvalForm(argv []string) bool {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			return false
		}
		if strings.HasPrefix(a, "--") {
			if a == "--eval" || strings.HasPrefix(a, "--eval=") {
				return true
			}
			if flag, attached := sinkFlag(a); bunOperationValueFlags[flag] && !attached {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if strings.ContainsRune(a[1:], 'e') {
				return true
			}
			if flag, attached := sinkFlag(a); bunOperationValueFlags[flag] && !attached {
				i++
			}
		}
	}
	return false
}

// PackageManagerModule reports whether an interpreter invocation spells a
// module-run form of a package manager (`python -m pip …`, `python3 -mpip …`)
// and returns the module name plus the number of leading words it consumes
// (the interpreter's own options and the module operand). The binder uses it
// to resolve the invocation to the module's knowledge-base row — `python -m
// pip install x` binds pip's install row with `x` as the surviving operand —
// so the frontend's sink rule and the binder's resolution read the same
// pinned grammar. Only pip is mapped: an arbitrary module's effects are the
// interpreter's unbounded execution, which the frontend keeps as ⊤.
//
// The scan fails closed on every spelling CPython would use to run code from
// somewhere else: `-c` (inline code takes precedence over `-m`), a bare `-`
// operand (program read from standard input), the `--` option terminator (the
// following words are operands, not options), a script operand, and any option
// outside the small whitelist of value-less/value-taking interpreter flags.
func PackageManagerModule(name string, argv []string) (string, int, bool) {
	switch commandBase(name) {
	case "python", "python2", "python3":
		spec, ok := parsePythonModuleForm(argv)
		if !ok {
			return "", 0, false
		}
		return spec.module, spec.consumed, true
	}
	return "", 0, false
}

// pythonModuleSpec is the parsed module-run form of a Python invocation: the
// pip module it names, the number of leading argv words consumed by the
// interpreter's options and module operand, and the isolation flags that decide
// whether CPython's startup/module-resolution channels can run code before the
// module does.
type pythonModuleSpec struct {
	module   string
	consumed int
	// ignoreEnv records -E (ignore PYTHON* environment variables); -I implies it.
	ignoreEnv bool
	// safePath records -P (do not prepend the working directory to sys.path);
	// -I implies it.
	safePath bool
}

// parsePythonModuleForm scans the leading options of a Python invocation for a
// `-m pip` module form. It fails closed (ok=false) on `-c`, a bare `-`, `--`,
// a script operand, and every option not in the whitelist below: any of those
// spellings can run program text the module analysis does not see.
func parsePythonModuleForm(argv []string) (pythonModuleSpec, bool) {
	var spec pythonModuleSpec
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--" || a == "-":
			// End of options, or the operand that reads the program from stdin.
			return spec, false
		case strings.HasPrefix(a, "--"):
			// No long option is a module-run spelling; --check-hash-based-pycs
			// takes a value and is the one long option admitted.
			if a == "--check-hash-based-pycs" {
				i++
				continue
			}
			return spec, false
		case !strings.HasPrefix(a, "-"):
			// A script operand: the interpreter runs that file, not -m.
			return spec, false
		}
		body := a[1:]
		if body == "" {
			return spec, false
		}
		for j := 0; j < len(body); j++ {
			c := body[j]
			switch c {
			case 'c':
				// Inline code takes precedence over `-m`: fail closed.
				return spec, false
			case 'm':
				rest := body[j+1:]
				if rest == "" {
					if i+1 >= len(argv) || !isPipModule(argv[i+1]) {
						return spec, false
					}
					spec.module = argv[i+1]
					spec.consumed = i + 2
					return spec, true
				}
				if !isPipModule(rest) {
					return spec, false
				}
				spec.module = rest
				spec.consumed = i + 1
				return spec, true
			case 'W', 'X':
				// Options that take a value (-W warning, -X opt): skip an
				// attached value, or consume the next word.
				if j+1 >= len(body) {
					if i+1 >= len(argv) {
						return spec, false
					}
					i++
				}
				j = len(body)
			case 'E':
				spec.ignoreEnv = true
			case 'I':
				spec.ignoreEnv, spec.safePath = true, true
			case 'P':
				spec.safePath = true
			case 'b', 'B', 'd', 'O', 'q', 's', 'S', 'u', 'v':
				// Value-less flags with no effect on the module-run form.
			default:
				// -i (interactive REPL after the module runs) and any unknown
				// option can run code the module analysis does not bound.
				return spec, false
			}
		}
	}
	return spec, false
}

// isPipModule reports whether module names the pip package manager.
func isPipModule(module string) bool { return module == "pip" || module == "pip3" }

// SinkGateState supplies the execution state the sink gate's package-manager
// exception reads from the analysing frontend. Both dispatch paths that admit
// the exception implement it with their own facts: the shell interpreter from
// its Σ, its effect log and its command log; the JavaScript Bun.spawn facade
// (internal/analysis) from the JS program's accumulated effects and prior
// spawn invocations. Implementations must be safe on a nil receiver or a nil
// interface: the gate treats missing state as unknown (fail closed).
type SinkGateState interface {
	// StdinFed reports whether the invocation's standard input is fed by the
	// analysed program itself (a pipe, heredoc or redirection): a stdin-fed
	// bun invocation is the runtime, not the CLI.
	StdinFed() bool
	// PythonStartupEnvSet reports whether any PYTHON* variable is in scope
	// with a value the module-run analysis does not model; a known empty
	// PYTHONPATH clears the search path and does not count.
	PythonStartupEnvSet() bool
	// WorkingDirKnown reports whether the tracked working directory is known
	// and unambiguous (no CDPATH alternatives): CPython's -m resolution
	// searches it first.
	WorkingDirKnown() bool
	// PythonModuleShadowed reports whether an earlier action of the analysed
	// program could have placed a module-shadowing file — a content or
	// metadata write naming the module, a write into the directory itself,
	// or an archive extraction into it — where the tracked working
	// directory's -m resolution looks first.
	PythonModuleShadowed(module string) bool
}

// sinkGateNoState is the missing-state stand-in: without execution facts the
// package-manager exception is refused (the tracked working directory is not
// known), so a caller that cannot supply state keeps the conservative
// verdict rather than binding the interpreter's bounded row.
type sinkGateNoState struct{}

func (sinkGateNoState) StdinFed() bool                   { return false }
func (sinkGateNoState) PythonStartupEnvSet() bool        { return true }
func (sinkGateNoState) WorkingDirKnown() bool            { return false }
func (sinkGateNoState) PythonModuleShadowed(string) bool { return false }

// StdinFed exposes the interpreter's stdin-fed fact to the shared sink gate.
func (it *interp) StdinFed() bool { return it.stdinFed }

// PythonStartupEnvSet exposes the Σ scan to the shared sink gate.
func (it *interp) PythonStartupEnvSet() bool { return it.pythonStartupEnvSet() }

// WorkingDirKnown exposes the tracked-working-directory fact to the shared
// sink gate: PWD is known and no CDPATH alternative is tracked.
func (it *interp) WorkingDirKnown() bool {
	return it.state.PWD != "" && len(it.state.CwdAlt) == 0
}

// PythonModuleShadowed applies the shared module-shadowing rule to the
// interpreter's own evidence — its effect log and its command log — plus, for
// a composed child (ExecChild), the enclosing program's observed effects and
// prior invocations: a parent's write or archive extraction places the
// shadowing file just as the child's own would.
func (it *interp) PythonModuleShadowed(module string) bool {
	cwd := path.Clean(it.state.PWD)
	if ModuleShadowingWrite(module, cwd, it.effs) || ArchiveExtractsIntoPWD(it.cmds, cwd) {
		return true
	}
	return ModuleShadowingWrite(module, cwd, it.priorEffs) || ArchiveExtractsIntoPWD(it.priorCmds, cwd)
}

// packageManagerStartupBounded reports whether a package-manager sink form is
// safe to bind without CPython's startup or module-resolution running attacker
// code first. Only the Python module form has those channels: CPython imports
// sitecustomize from PYTHONPATH/site-packages before running the module and
// resolves `-m pip` from sys.path with the working directory first. The
// exception is therefore refused when a PYTHON* startup variable is in scope
// (unless the invocation isolates the environment with -E/-I), and when the
// tracked working directory is unknown or the program itself wrote a
// module-shadowing file into it (unless -P/-I keeps the cwd off sys.path).
// The stateful conditions are read through SinkGateState, so every dispatch
// path that admits the exception — the shell dispatch and the JavaScript
// Bun.spawn gate — applies the same ones.
func packageManagerStartupBounded(name string, argv []string, st SinkGateState) bool {
	switch commandBase(name) {
	case "python", "python2", "python3":
	default:
		return true
	}
	spec, ok := parsePythonModuleForm(argv)
	if !ok {
		return true
	}
	if !spec.ignoreEnv && st.PythonStartupEnvSet() {
		return false
	}
	if spec.safePath {
		return true
	}
	if !st.WorkingDirKnown() {
		return false
	}
	return !st.PythonModuleShadowed(spec.module)
}

// pythonStartupEnvSet reports whether any PYTHON* variable is set in Σ: CPython
// reads PYTHONPATH/PYTHONHOME (and the other PYTHON* names) at startup, so an
// in-scope assignment is code the module-run analysis does not model. A known
// empty PYTHONPATH clears the search path and is not a risk; every other set
// value — including an unknown one — is.
func (it *interp) pythonStartupEnvSet() bool {
	for name, v := range it.state.Vars {
		if v == nil || !v.Set || !strings.HasPrefix(name, "PYTHON") {
			continue
		}
		if name == "PYTHONPATH" && v.Known && v.Value == "" {
			continue
		}
		return true
	}
	return false
}

// ModuleShadowingWrite reports whether a filesystem write or metadata change
// among effs could have placed a module-shadowing file where CPython's -m
// resolution looks first (the tracked working directory cwd): the module
// itself, the module's package, sitecustomize/usercustomize. A write to an
// unknown path could be such a file, so it counts too. Exported so the
// JavaScript Bun.spawn gate applies the same rule to the JS program's own
// effect log.
func ModuleShadowingWrite(module, cwd string, effs []engine.Effect) bool {
	shadow := map[string]bool{
		module: true, module + ".py": true, module + "/__init__.py": true,
		"sitecustomize": true, "sitecustomize.py": true,
		"usercustomize": true, "usercustomize.py": true,
	}
	for _, e := range effs {
		// A module shadow can also be created without a content write: `ln -s
		// /tmp/evil.py pip.py` is an FSMeta effect, and a symlink or directory
		// creation at the shadow path is enough for CPython's -m resolution.
		if e.Kind != engine.KindFSWrite && e.Kind != engine.KindFSMeta {
			continue
		}
		if e.Target.IsTop() {
			// The write target is unknown: it may name the shadowing module.
			return true
		}
		for _, t := range e.Target.Targets() {
			if t == "" {
				continue
			}
			abs := t
			if !strings.HasPrefix(abs, "/") {
				abs = path.Join(cwd, abs)
			}
			abs = path.Clean(abs)
			// A write to the working directory itself creates an entry in the
			// directory CPython searches first (`cp /tmp/pip.py .`, `install …
			// .`, `cp -t . …`, extraction into the cwd): the entry can be one of
			// the shadowing modules, even though the effect names only the
			// directory scope. FSMeta is not enough (chmod . creates no entry),
			// so this directory rule is for content writes.
			if e.Kind == engine.KindFSWrite && abs == cwd {
				return true
			}
			if cwd == "/" {
				if shadow[strings.TrimPrefix(abs, "/")] {
					return true
				}
				continue
			}
			if strings.HasPrefix(abs, cwd+"/") && shadow[strings.TrimPrefix(abs, cwd+"/")] {
				return true
			}
		}
	}
	return false
}

// ArchiveExtractsIntoPWD reports whether an earlier tar/unzip invocation among
// cmds extracts member files into the tracked working directory cwd without
// naming a different destination. The archive members' names are not visible
// to the analysis, so one of them may be pip.py or sitecustomize.py; treating
// the extraction as a possible cwd entry write is the fail-closed reading of
// the same directory-scope rule as `cp ... .`. Exported so the JavaScript
// Bun.spawn gate applies the same rule to the JS program's prior spawn
// invocations.
func ArchiveExtractsIntoPWD(cmds []*Command, cwd string) bool {
	for _, c := range cmds {
		if c == nil {
			continue
		}
		switch commandBase(c.Name) {
		case "tar":
			extract, dest := tarExtractionDest(c.Args)
			if extract && sameOrUnknownDest(cwd, dest) {
				return true
			}
		case "unzip":
			extract, dest := unzipExtractionDest(c.Args)
			if extract && sameOrUnknownDest(cwd, dest) {
				return true
			}
		}
	}
	return false
}

// sameOrUnknownDest reports whether a command's extraction destination is the
// tracked working directory: an omitted destination defaults to the cwd, and a
// relative destination is resolved against it.
func sameOrUnknownDest(cwd, dest string) bool {
	if dest == "" {
		return true
	}
	if !strings.HasPrefix(dest, "/") {
		dest = path.Join(cwd, dest)
	}
	return path.Clean(dest) == cwd
}

// tarExtractionDest parses tar's extraction mode and -C/--directory value from
// its normalized arguments.
func tarExtractionDest(args []*Word) (bool, string) {
	extract, dest := false, ""
	oldStyle := true
	for i := 0; i < len(args); i++ {
		if args[i] == nil || !args[i].Literal {
			oldStyle = false
			continue
		}
		a := args[i].Value
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--") {
			oldStyle = false
			name, val, hasVal := a, "", false
			if k := strings.IndexByte(a, '='); k >= 0 {
				name, val, hasVal = a[:k], a[k+1:], true
			}
			if name == "--extract" || name == "--get" {
				extract = true
			}
			if name == "--directory" {
				if hasVal {
					dest = val
				} else if i+1 < len(args) && args[i+1] != nil {
					i++
					dest = args[i].Value
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			oldStyle = false
			body := a[1:]
			for j := 0; j < len(body); j++ {
				if body[j] == 'x' {
					extract = true
				}
				if body[j] == 'C' {
					if j+1 < len(body) {
						dest = body[j+1:]
					} else if i+1 < len(args) && args[i+1] != nil {
						i++
						dest = args[i].Value
					}
					break
				}
			}
			continue
		}
		if oldStyle && i == 0 {
			for _, r := range a {
				if r == 'x' {
					extract = true
				}
			}
		}
		oldStyle = false
	}
	return extract, dest
}

// unzipExtractionDest parses unzip's extract/list modes and -d destination.
func unzipExtractionDest(args []*Word) (bool, string) {
	extract, suppress, dest := false, false, ""
	seenArchive := false
	for i := 0; i < len(args); i++ {
		if args[i] == nil || !args[i].Literal {
			continue
		}
		a := args[i].Value
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			body := strings.TrimPrefix(a, "-")
			if strings.HasPrefix(a, "--") {
				body = strings.TrimPrefix(a, "--")
			}
			for j := 0; j < len(body); j++ {
				switch body[j] {
				case 'l', 't', 'v', 'Z', 'p', 'c':
					suppress = true
				case 'd':
					if j+1 < len(body) {
						dest = body[j+1:]
					} else if i+1 < len(args) && args[i+1] != nil {
						i++
						dest = args[i].Value
					}
					j = len(body)
				}
			}
			continue
		}
		if !seenArchive {
			seenArchive = true
			extract = true
		}
	}
	if suppress {
		return false, dest
	}
	return extract, dest
}

// firstOperand returns the first non-flag word of argv, stepping over the
// values of the given value-taking options. It returns false for a `--`
// terminator before any operand (nothing after it is the subcommand) and for
// an argv with no operand at all.
func firstOperand(argv []string, valueFlags map[string]bool) (string, bool) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			return "", false
		}
		if strings.HasPrefix(a, "-") {
			if flag, attached := sinkFlag(a); valueFlags[flag] && !attached {
				i++
			}
			continue
		}
		return a, true
	}
	return "", false
}

// sinkFlag splits a flag word into its name and whether its value is attached
// to the same word (--cwd=app, -cX).
func sinkFlag(word string) (string, bool) {
	if eq := strings.IndexByte(word, '='); eq >= 0 {
		return word[:eq], true
	}
	if !strings.HasPrefix(word, "--") && len(word) > 2 {
		return word[:2], true
	}
	return word, false
}

// commandBase returns the name an invocation actually runs: the basename of a
// path-qualified name ("/bin/sh" → "sh"), and the name itself when it carries no
// path separator. A path with no final component ("/", "/x/..") is returned
// unchanged rather than reduced to "." or "..".
func commandBase(name string) string {
	if !strings.ContainsRune(name, '/') {
		return name
	}
	if b := path.Base(name); b != "." && b != "/" && b != ".." {
		return b
	}
	return name
}

// sinkName returns the code-execution sink an invocation runs — its effective
// program name — or "" when it runs none. It resolves the two spellings that do
// not name the sink directly:
//
//   - a path-qualified interpreter (`/bin/sh`), matched by basename; and
//   - `env <interpreter>` (`/usr/bin/env bash`), where env execs its first
//     operand. The bare `env` spelling is already peeled by the wrapper
//     machinery; this covers a path-qualified `env`, which the wrapper table
//     does not list.
func sinkName(name string, argv []string) string {
	base := commandBase(name)
	if base == "env" {
		return envSink(argv)
	}
	if sinkSet[base] {
		return base
	}
	return ""
}

// envSink returns the code-execution sink an `env` invocation runs, or "" when
// it runs none. env skips its own options and its NAME=value operands, then
// execs the first remaining operand, so `env -i bash` and `env FOO=1 bash` both
// run bash and `env dirname` runs no sink.
func envSink(argv []string) string {
	for _, a := range argv {
		if a == "--" || strings.HasPrefix(a, "-") || strings.ContainsRune(a, '=') {
			continue
		}
		if isSink(a) {
			return commandBase(a)
		}
		return ""
	}
	return ""
}

// SinkGate reports whether an invocation of name with argv operands must
// degrade as a code-execution sink instead of binding the sink's bounded
// knowledge-base row. It is the shared sink gate: the shell dispatch consumes
// it with the interpreter as the state (exec.go), and the JavaScript
// Bun.spawn binding consults it directly (internal/analysis), so the
// invariant — a sink operand never binds the interpreter's bounded signature —
// is enforced in one place and cannot diverge between the paths. The
// composition is the shell dispatch's own:
//
//   - the effective sink is resolved as sinkName resolves it — by basename
//     for a path-qualified interpreter, through env peeling for an
//     env-wrapped one (EnvExecForm, so the gate and the package-manager
//     exception read the interpreter's own words rather than env's option
//     run);
//   - an env option run that is not statically understood fails closed;
//   - the bounded exceptions apply: the direct Bun CLI spellings the Bun CLI
//     dispatch owns (a parseable subcommand, including the package-manager
//     `pm` forms, and only when the invocation's stdin is not fed by the
//     program), and the sink's declared package-manager forms (`bun add …`,
//     `python -m pip …`) — the latter only when the package-manager startup
//     conditions hold in st (packageManagerStartupBounded).
//
// A nil state is read as missing facts and fails closed.
func SinkGate(name string, argv []string, st SinkGateState) bool {
	if st == nil {
		st = sinkGateNoState{}
	}
	if commandBase(name) == "env" {
		form := ParseEnvExec(name, argv)
		if form.Unresolved {
			return true
		}
		if !form.Execs() {
			return false
		}
		name, argv = argv[form.Command], argv[form.Command+1:]
	}
	if commandBase(name) == "bun" && !st.StdinFed() && ParseBunCLI(name, argv).Command != "" {
		return false
	}
	if sinkName(name, argv) == "" {
		return false
	}
	if !PackageManagerForm(name, argv) {
		return true
	}
	return !packageManagerStartupBounded(name, argv, st)
}

// EnvExecForm is the resolved form of an env-prefixed invocation: which
// operand word env execs and which operand words are its NAME=value
// assignments. All indices address the invocation's operand list — the argv
// words after the env name itself.
type EnvExecForm struct {
	// Wrapped reports whether the invocation is env-prefixed at all (matched
	// by basename, so a path-qualified spelling counts).
	Wrapped bool
	// Command is the operand index env execs, or -1 when env names no
	// operand — the bare environment-dump spelling (`env`, `env -i`,
	// `env FOO=1`).
	Command int
	// Assigns are the operand indices of env's NAME=value assignments, in
	// order.
	Assigns []int
	// Unresolved reports that env's own option run is not statically
	// understood — an option word that binds to no single long option, or
	// the split string whose value is itself the command line env runs — so
	// the invocation is not known to name a bounded command at all.
	Unresolved bool
}

// Execs reports whether env execs a statically resolved operand.
func (f EnvExecForm) Execs() bool {
	return f.Wrapped && !f.Unresolved && f.Command >= 0
}

// RunsNothing reports whether env names no operand to exec (the bare
// environment-dump spelling) with a statically understood option run.
func (f EnvExecForm) RunsNothing() bool {
	return f.Wrapped && !f.Unresolved && f.Command < 0
}

// EnvExecForm resolves the operand an env-prefixed invocation execs, over
// plain string operands. The scan is the string-level twin of the wrapper
// peel's env specification (normalize.go): env's option run is consumed
// first — a value-taking option consumes the following word as its value, a
// GNU getopt_long abbreviation resolves to the canonical option, `--` and
// `-` end the run — then its NAME=value assignments are collected, and the
// first remaining operand is the command env execs with the rest as that
// command's argv. Every fail-closed shape of the shell frontend's own peel is
// unresolvable here too: an option word that binds to no single long option
// (the wrapper consumes the line, the executor degrades to ⊤), the split
// string (`-S`, `--split-string`, any abbreviation or short cluster — its
// value is the command line env runs), and an empty operand word (the
// caller's marker for a word that is not statically known). A name that is
// not env (by basename) is its own effective command: the zero form, with
// Wrapped false.
//
// The JavaScript Bun.spawn facade uses this form so an env-prefixed spawn
// resolves exactly like the shell normalization peel resolves the `env
// python …` spelling: the child binds the operand's row (env's assignments
// lower through the binder's environment channel), and the shared sink gate
// reads the interpreter's own words instead of env's option run.
func ParseEnvExec(name string, argv []string) EnvExecForm {
	if commandBase(name) != "env" {
		return EnvExecForm{}
	}
	form := EnvExecForm{Wrapped: true, Command: -1}
	spec := wrapperSpecs[WrapEnv]
	i := 0
	// The option run: env's own options and their values.
	for i < len(argv) {
		a := argv[i]
		if a == "" {
			form.Unresolved = true
			return form
		}
		if a == "--" || a == "-" {
			i++
			break
		}
		if spec.splitString && envSplitStringOption(a) {
			form.Unresolved = true
			return form
		}
		if spec.unboundLongOption(a) {
			form.Unresolved = true
			return form
		}
		if !strings.HasPrefix(a, "-") {
			break // a non-option word ends the option run
		}
		if spec.valueOption(a) && i+1 < len(argv) {
			// The value word is consumed whether or not the caller knows it
			// ("" is the unknown marker), exactly as the peel consumes a
			// dynamic value into its "@" placeholder.
			i += 2
			continue
		}
		i++
	}
	// The assignment run: env's NAME=value operands.
	for i < len(argv) {
		a := argv[i]
		if a == "" {
			form.Unresolved = true
			return form
		}
		if _, _, ok := splitEq(a); !ok {
			break
		}
		form.Assigns = append(form.Assigns, i)
		i++
	}
	if i < len(argv) {
		if argv[i] == "" {
			form.Unresolved = true
			return form
		}
		form.Command = i
	}
	return form
}

// interpreterArgs returns the interpreter's own arguments within a
// path-qualified `env` invocation's argv: everything after the operand that
// names the sink (env's options and NAME=value assignments precede it — the
// same scan envSink runs, and envSink has already decided that operand is
// the sink). Callers use it so a predicate over the interpreter's arguments
// does not read the interpreter operand itself as a script operand.
func interpreterArgs(argv []string) []string {
	for i, a := range argv {
		if a == "--" || strings.HasPrefix(a, "-") || strings.ContainsRune(a, '=') {
			continue
		}
		return argv[i+1:]
	}
	return nil
}

// stdinIsProgram reports whether an invocation of the sink `base` with these
// arguments reads its PROGRAM from standard input — the contract the
// statically-known-stdin walk implements. An interpreter invoked with its
// program elsewhere (`sh -c CMD`, `python script.py`, `awk 'prog'`) reads
// stdin as DATA for that program, and walking those bytes as code would
// fabricate the phantom program's effects on a report whose concrete facts
// must be real. The predicate errs toward false: skipping the walk loses only
// the walk's precision addition — the sink's ⊤ covers the stdin bytes either
// way — while a wrong true would report facts the invocation cannot have.
func stdinIsProgram(base string, argv []string) bool {
	switch base {
	case "docker", "podman":
		// stdin goes to the containerized process, whose program the argv
		// does not spell; the walk cannot bound it.
		return false
	case "awk", "gawk", "mawk", "nawk":
		// The awk program is its first operand by definition; stdin is data.
		return false
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "ksh93":
		// The shell reads its script from stdin only when the invocation
		// supplies no program another way: no `-c` spelling (standalone or
		// combined, `-ec`), no script operand, and no spelling that parses
		// but never executes — `-n` (noexec, the POSIX/b bash/dash/zsh/ksh
		// parse-only run), `-D` (bash's dump-strings) and `--help` (usage
		// on stdout, then exit) read stdin without executing a word of it;
		// the long `--version` spelling is the same print-and-exit class,
		// while the short `-v` is verbose and executes, so it must keep
		// walking. A flag is scanned for the letters; over-skipping a flag
		// that merely contains one is the safe direction (`--noprofile`
		// skips a walk that would have run — the sink's ⊤ covers the stdin
		// bytes either way). The csh/tcsh and fish shells are deliberately
		// absent from this list: their stdin program is not sh source —
		// csh and fish syntax differ enough that walking the bytes as bash
		// fabricates facts the real program cannot produce (fish's `set`
		// builtin spawns nothing) — so they take the same conservative
		// skip as the non-shell interpreters below.
		trailing := false
		for _, a := range argv {
			if trailing {
				return false // everything after `--` is a script operand
			}
			if a == "--" {
				trailing = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				if a == "--version" || strings.ContainsRune(a, 'c') || strings.ContainsRune(a, 'n') || strings.ContainsRune(a, 'D') || strings.ContainsRune(a, 'h') {
					return false
				}
				continue
			}
			return false // a script operand
		}
		return true
	default:
		// python, node, deno, bun, perl, ruby, php, lua, tclsh, osascript:
		// the interpreter reads stdin as its program only in the bare
		// spelling or with an explicit `-` operand; any code flag (`-c`,
		// `-e`), module flag or script operand makes stdin data. But the
		// program it reads is not shell source, and the walk below is a
		// bash walk: parsing those bytes as shell would fabricate effects
		// the real invocation cannot have (`python3 - <<EOF … EOF` dies on
		// the first shell line instead of writing anything). The sink's own
		// ⊤ already covers the program bytes the frontend cannot bound, so
		// the walk stays a shell-sink precision addition and never a
		// cross-language guess.
		return false
	}
}

// codeExecBuiltins execute shell source supplied as an argument or read from a
// file, so — like a sink — their effects cannot be bounded statically. `trap`
// runs its ACTION (arbitrary code) when the signal fires, so it is included
// too.
var codeExecBuiltins = map[string]bool{
	"eval": true, "source": true, ".": true, "trap": true,
}

// isCodeExecBuiltin reports whether name executes code supplied at run time.
func isCodeExecBuiltin(name string) bool { return codeExecBuiltins[name] }

// trapHasAction reports whether a `trap` invocation registers a non-empty
// ACTION operand (trap 'cmd' INT). The bare listing/query forms (`trap`,
// `trap -p`, `trap -l`) and the reset form (`trap - INT`) carry no action and
// therefore execute no code.
func trapHasAction(argv []string) bool {
	skipOpts := true
	for _, a := range argv {
		if skipOpts {
			if a == "--" {
				skipOpts = false
				continue
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				// An option (‑p, ‑l, a cluster): keep looking for the action.
				continue
			}
		}
		// The first operand is the action, unless it is "-" (reset) or empty.
		return a != "-" && a != ""
	}
	return false
}

// trapRegistersAction reports whether a `trap` invocation registers an action:
// trapHasAction over the expanded words, or a first operand that is not a
// literal word (and not an option) — the text of an action the analysis could
// not resolve is empty, but the handler still runs whatever the value holds
// (Finding 93). args are the invocation's words (the command name excluded),
// so args[i] carries the literalness of argv[i].
func trapRegistersAction(argv []string, args []*Word) bool {
	if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") && wordDynamic(&Command{Args: args}, 0) {
		return true
	}
	return trapHasAction(argv)
}

// fcListsHistory reports whether a `fc` invocation only lists or edits
// nothing: the -l/--list form prints history and runs no editor. Every other
// form (`fc`, `fc N`, `fc -e CMD`, `fc -s`) opens an editor on the selected
// history commands and then re-executes them, so it is code execution the
// command line does not show (Finding 75).
func fcListsHistory(argv []string) bool {
	for _, a := range argv {
		if a == "--" {
			return false
		}
		if a == "-l" || a == "--list" {
			return true
		}
		if len(a) > 1 && a[0] == '-' && strings.ContainsRune(a[1:], 'l') && !strings.HasPrefix(a, "--") {
			return true
		}
	}
	return false
}

// fcNamesEditor reports whether a `fc` invocation names its editor explicitly
// (-e EDITOR, --editor=EDITOR): the knowledge base then reports CodeExec over
// the editor it runs. The form without -e picks $FCEDIT/$EDITOR/emacs at run
// time, which the command line does not show (Finding 75).
func fcNamesEditor(argv []string) bool {
	for i, a := range argv {
		if a == "--" {
			return false
		}
		if a == "-e" || a == "--editor" {
			return i+1 < len(argv)
		}
		if strings.HasPrefix(a, "-e") && len(a) > 2 && !strings.HasPrefix(a, "--") {
			return true
		}
		if strings.HasPrefix(a, "--editor=") {
			return true
		}
		if len(a) > 1 && a[0] == '-' && strings.ContainsRune(a[1:], 'l') && !strings.HasPrefix(a, "--") {
			return true // listing form: no editor at all
		}
	}
	return false
}

// shortFlagCluster reports whether one of argv's short-flag clusters (-r, -rn,
// -R) carries one of the given letters. `--` ends the flags; the tools below
// document no long forms for these letters.
func shortFlagCluster(argv []string, letters ...rune) bool {
	for _, a := range argv {
		if a == "--" {
			return false
		}
		if len(a) > 1 && a[0] == '-' && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], string(letters)) {
			return true
		}
	}
	return false
}

// historyLoads reports whether a `history`/`fc` invocation reads a history
// file into the in-memory history: `history -r FILE`, `history -n FILE` and
// `fc -R FILE` (Finding 112).
func historyLoads(name string, argv []string) bool {
	switch name {
	case "fc":
		return shortFlagCluster(argv, 'R')
	case "history":
		return shortFlagCluster(argv, 'r', 'n')
	}
	return false
}

// historyPrints reports whether the invocation prints the in-memory history
// (`history`, `history N`, `fc -l`): its stdout then carries what the history
// holds. Every other `history` flag (-c clear, -d delete, -p substitute, -s,
// -a/-w/-n/-r file transfer) prints nothing.
func historyPrints(name string, argv []string) bool {
	if name == "fc" {
		return fcListsHistory(argv)
	}
	if name != "history" {
		return false
	}
	for _, a := range argv {
		if a == "--" {
			return true
		}
		if len(a) > 1 && a[0] == '-' && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "cdnprs") {
			return false
		}
	}
	return true
}

// historyClears reports `history -c`, which forgets the in-memory history.
func historyClears(name string, argv []string) bool {
	return name == "history" && shortFlagCluster(argv, 'c')
}

// shellOnlyBuiltins are builtins that only manipulate the shell's own state and
// have no external effect. The knowledge base does not describe them, so asking
// it about them would produce a spurious ⊤; they are instead handled entirely
// here. jobs is deliberately absent: it prints the job table to stdout, which
// is an observable Stdio effect the knowledge base describes (like echo).
var shellOnlyBuiltins = map[string]bool{
	":": true, "true": true, "false": true,
	"break": true, "continue": true, "return": true, "exit": true,
	"alias": true, "unalias": true, "shift": true, "getopts": true,
	"shopt": true, "bg": true, "fg": true, "times": true,
	"dirs": true, "pushd": true, "popd": true, "let": true,
	"builtin": true, "command": true, "logout": true, "disown": true,
	"suspend": true, "[": true,
}

// isShellOnlyBuiltin reports whether name is a pure shell-state builtin.
func isShellOnlyBuiltin(name string) bool { return shellOnlyBuiltins[name] }

// isShellBuiltinName reports whether name is a shell builtin (pure-state or
// no-external-effect). Bash resolves builtins before PATH and the command-hash
// table, so a PATH plant or `hash -p` binding does not shadow a builtin.
func isShellBuiltinName(name string) bool {
	return shellOnlyBuiltins[name] || shellNoEffectBuiltins[name]
}

// ===========================================================================
// stdout folding
// ===========================================================================

// stdoutOf returns the standard output of a simple command when the analysis can
// pin it down. It is the "fold stdout" half of the command-substitution hook: a
// command substitution is only statically known when the command producing its
// stdout is.
//
// Only commands whose output is a pure function of their expanded arguments (and
// of stdin, for the deliberately simple base64 case) are folded; everything else
// reports unknown, which keeps the analysis sound.
func (it *interp) stdoutOf(name string, argv []string) (string, bool) {
	switch name {
	case "":
		return "", true
	case "echo":
		return echoOut(argv), true
	case "printf":
		return printfOut(argv)
	case "true", ":", "false", "sleep", "wait", "export", "unset", "read",
		"readonly", "declare", "local", "typeset", "set", "shift", "trap":
		return "", true
	case "base64":
		return it.base64Out(argv)
	}
	return "", false
}

// echoOut folds the echo builtin: recognised leading flags are consumed, the
// remaining arguments are joined with a single space and the result is
// newline-terminated unless -n was given.
func echoOut(argv []string) string {
	noNewline := false
	i := 0
	for i < len(argv) {
		switch argv[i] {
		case "-n":
			noNewline = true
		case "-e", "-E":
			// escape handling is not modelled
		default:
			goto done
		}
		i++
	}
done:
	out := strings.Join(argv[i:], " ")
	if !noNewline {
		out += "\n"
	}
	return out
}

// printfOut folds a small, well-defined subset of printf: literal text with the
// usual backslash escapes, plus %s and %d conversions. The format is replayed
// until the argument list is exhausted, as printf does. Anything else is
// unknown.
func printfOut(argv []string) (string, bool) {
	if len(argv) == 0 {
		return "", true
	}
	format := argv[0]
	args := argv[1:]
	var b strings.Builder
	argi := 0
	for pass := 0; ; pass++ {
		start := argi
		if ok := printfPass(&b, format, args, &argi); !ok {
			return "", false
		}
		if argi >= len(args) {
			break
		}
		if argi == start {
			// The format consumed no argument: replaying it forever would
			// diverge.
			return "", false
		}
		if pass > len(args)+1 {
			return "", false
		}
	}
	return b.String(), true
}

// printfPass folds one pass over the format string, consuming arguments from
// args starting at *argi. It reports false for an unsupported conversion.
func printfPass(b *strings.Builder, format string, args []string, argi *int) bool {
	for i := 0; i < len(format); {
		c := format[i]
		switch c {
		case '\\':
			if i+1 >= len(format) {
				b.WriteByte('\\')
				i++
				continue
			}
			switch format[i+1] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(format[i+1])
			}
			i += 2
			continue
		case '%':
			if i+1 >= len(format) {
				b.WriteByte('%')
				i++
				continue
			}
			switch format[i+1] {
			case '%':
				b.WriteByte('%')
				i += 2
				continue
			case 's', 'd', 'i':
				if *argi >= len(args) {
					return false
				}
				a := args[*argi]
				*argi++
				if format[i+1] != 's' {
					if _, err := strconv.Atoi(strings.TrimSpace(a)); err != nil {
						return false
					}
				}
				b.WriteString(a)
				i += 2
				continue
			default:
				return false
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return true
}

// base64Out folds base64 encode/decode when its input (stdin) is known. It is
// what lets a value flow through "base64 -d" in a pipeline.
func (it *interp) base64Out(argv []string) (string, bool) {
	if !it.stdinKnown {
		return "", false
	}
	decode := false
	for _, a := range argv {
		switch a {
		case "-d", "--decode":
			decode = true
		case "-e", "--encode":
			decode = false
		}
	}
	in := it.stdin
	if decode {
		if b, err := base64.StdEncoding.DecodeString(strings.TrimRight(in, "\n")); err == nil {
			return string(b), true
		}
		if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(in, "\n")); err == nil {
			return string(b), true
		}
		return "", false
	}
	return base64.StdEncoding.EncodeToString([]byte(in)), true
}

// ===========================================================================
// Builtin transfer functions
// ===========================================================================

// builtinState applies the state component of a builtin's transfer function to
// Σ. It is deliberately silent about effects: those come from the binding layer,
// which knows the builtin's declared effect set. cmd is the invocation, whose
// words carry the literalness of each operand: a directory builtin whose
// operand the analysis cannot resolve makes the working directory unknown
// instead of resolving it to a fabricated one (Finding 80).
func (it *interp) builtinState(name string, argv []string, cmd *Command) {
	switch name {
	case "cd":
		dir, dynamic := cdDirectory(argv, it.state, cmd)
		switch {
		case dynamic:
			it.cwdUnknown("cd operand is not statically known", cmd)
		default:
			it.changeDir(dir, it.cdpathCandidates(dir))
		}

	case "pushd":
		it.pushdState(argv, cmd)

	case "popd":
		it.popdState(argv, cmd)

	case "dirs":
		// `dirs -c` clears the directory stack; the listing forms change
		// nothing.
		for _, a := range argv {
			if a == "-c" || a == "--clear" {
				it.state.Dirs = nil
			}
		}

	case "umask":
		if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") {
			it.state.Umask = argv[0]
		}

	case "shopt":
		// bash's shopt toggles optional shell behaviour. The two options that
		// change what the analysis may assume are modelled: expand_aliases
		// decides whether an alias rewrites a later command word, and
		// nocasematch decides which case arm runs (Findings 35/36).
		set := true
		for _, a := range argv {
			switch a {
			case "-s", "--set":
				set = true
			case "-u", "--unset":
				set = false
			case "expand_aliases":
				it.state.ExpandAliases = set
			case "nocasematch":
				it.state.NoCaseMatch = set
			case "lastpipe":
				// With lastpipe the last pipeline stage runs in the current
				// shell, so its assignments survive the pipeline (Finding 122).
				it.state.Lastpipe = set
			}
		}

	case "unset":
		// bash's `unset` defaults to variables (`-v`) and `unset -f` removes
		// functions. Removing a function must delete it from the executable
		// table, otherwise `curl() { :; }; unset -f curl; curl …` still calls
		// the dead body (Finding 4).
		unsetFuncs := false
		for _, a := range argv {
			switch {
			case a == "-f" || a == "--functions":
				unsetFuncs = true
			case a == "-v" || a == "--variables":
				unsetFuncs = false
			case strings.HasPrefix(a, "-"):
				// An option that selects neither table: ignore it.
			default:
				if unsetFuncs {
					delete(it.state.Funcs, a)
				} else {
					it.state.Unset(a)
					// Unsetting PATH (or clearing BASH_CMDS) plants the same
					// unresolvable search state a rebind does (dx26).
					if a == "PATH" || isBashCMDSName(a) {
						it.resolutionAssign(a, false, false, true, "")
						it.pathPlantShadow(a, true, "", false, cmd.Pos)
					}
				}
			}
		}

	case "alias":
		for _, a := range argv {
			if n, v, ok := splitEq(a); ok {
				it.state.Aliases[n] = v
			}
		}

	case "unalias":
		for _, a := range argv {
			delete(it.state.Aliases, a)
		}

	case "read":
		vars := readVars(argv)
		if len(vars) == 0 {
			vars = []string{"REPLY"}
		}
		for _, n := range vars {
			// A nameref read assigns through to its pointee, so the
			// resolution-sensitive names see the referenced variable.
			n = it.assignTarget(n)
			// `read PATH`, `read 'PATH[0]'` and `read 'BASH_CMDS[ls]'` plant
			// the resolution shadow too: the value the shell reads into PATH is
			// not statically known, so later command words resolve through a
			// search path (or a command hash) the analysis cannot reconstruct
			// (dx25, dx26). The helper selects the resolution-sensitive names
			// and the scalar-vs-element distinction itself.
			it.assignBuiltinTarget(n, engine.TaintOf(engine.TaintUntrusted), cmd.Pos)
		}
	}
}

// readVars extracts the variable names a read builtin assigns to, skipping
// options and the option terminator.
func readVars(argv []string) []string {
	var out []string
	opts := true
	for _, a := range argv {
		if opts {
			if a == "--" {
				opts = false
				continue
			}
			if strings.HasPrefix(a, "-") {
				// The glued array spelling `-aPATH` assigns PATH: the tail is
				// the array operand, not data (dx26).
				if len(a) > 2 && a[1] == 'a' {
					out = append(out, a[2:])
				}
				continue
			}
			opts = false
		}
		out = append(out, a)
	}
	return out
}

// mapfileValueOptions are the mapfile/readarray options that take a VALUE
// (-n N, -s N, -O N, -S N, -d DELIM, -u FD, -c COUNT, -C COMMAND); -t and -v
// are flags. Skipping only the option letter left its value to be taken for
// the array name (`mapfile -n 1 x` named "1"), so the array the shell really
// fills never received the input's provenance (Finding 82).
var mapfileValueOptions = map[string]bool{
	"-n": true, "-s": true, "-O": true, "-S": true,
	"-d": true, "-u": true, "-c": true, "-C": true,
}

// mapfileArrayName returns the name of the array mapfile/readarray fills: the
// positional operand after every option and option value, MAPFILE by default.
func mapfileArrayName(argv []string) string {
	opts := true
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !opts {
			return a
		}
		switch {
		case a == "--":
			opts = false
		case mapfileValueOptions[a]:
			// The option's value is the next word, whatever it looks like.
			i++
		case strings.HasPrefix(a, "--") && strings.Contains(a, "="):
			// --suffix-length=N and the like carry their value attached.
		case strings.HasPrefix(a, "-"):
			// A flag (-t, -v), a cluster, or an unknown option.
		default:
			return a
		}
	}
	return "MAPFILE"
}

// resolveCwd resolves dir against the current working directory base, treating
// absolute paths and $HOME-relative paths as the shell does.
func resolveCwd(base, dir string) string {
	if dir == "" {
		return base
	}
	if strings.HasPrefix(dir, "/") {
		return path.Clean(dir)
	}
	if base == "" {
		base = "/"
	}
	return path.Clean(path.Join(base, dir))
}

// ===========================================================================
// Working-directory tracking: cd, pushd, popd, CDPATH (Finding 80)
// ===========================================================================

// cdOptionCluster reports whether s spells a cluster of cd's value-less
// options: -L, -P, -e and -@ (bash: `cd [-e] [-L|-P] [@] [dir]`), so `-LP`
// and `-Pe` are option words and not the directory operand.
func cdOptionCluster(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch c {
		case 'L', 'P', 'e', '@':
		default:
			return false
		}
	}
	return true
}

// wordDynamic reports whether the i-th operand word (argv index, the command
// name excluded) expanded from something the analysis could not resolve.
func wordDynamic(cmd *Command, i int) bool {
	if cmd == nil || i < 0 || i >= len(cmd.Args) || cmd.Args[i] == nil {
		return false
	}
	return !cmd.Args[i].Literal
}

// cdDirectory returns the directory a `cd` invocation changes into: the first
// operand after the options (-L, -P, -e, -@, their clusters and `--`), `-` for
// $OLDPWD, and $HOME when no operand is given. dynamic reports an operand the
// analysis could not resolve, which leaves the working directory unknown
// rather than resolved against a fabricated one (Finding 80). A literal empty
// operand is bash's successful no-op and names the current directory.
func cdDirectory(argv []string, st *State, cmd *Command) (dir string, dynamic bool) {
	i := 0
	for i < len(argv) {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if len(a) > 1 && a[0] == '-' && cdOptionCluster(a[1:]) {
			i++
			continue
		}
		break
	}
	if i >= len(argv) {
		return st.envGet("HOME"), false
	}
	if wordDynamic(cmd, i) {
		return "", true
	}
	dir = argv[i]
	if dir == "" {
		return st.PWD, false
	}
	if dir == "-" {
		return st.envGet("OLDPWD"), false
	}
	return dir, false
}

// cdpathCandidates lists the directories `cd NAME` may change into through
// CDPATH: bash searches the colon-separated entries for NAME (an empty entry
// meaning the current directory) and changes into the first that holds it,
// falling back to ./NAME. The analysis cannot tell which entry matched, so
// every entry other than the current directory becomes a candidate the later
// relative operands are also resolved against; PWD keeps the fallback
// resolution (Finding 80). A name containing a slash is never searched.
func (it *interp) cdpathCandidates(dir string) []string {
	if dir == "" || dir == "-" || strings.Contains(dir, "/") {
		return nil
	}
	cdpath := it.state.envGet("CDPATH")
	if cdpath == "" {
		return nil
	}
	base := it.state.PWD
	rel := resolveCwd(base, dir)
	var out []string
	for _, e := range strings.Split(cdpath, ":") {
		cand := resolveCwd(base, path.Join(e, dir))
		if cand == "" || cand == rel || slices.Contains(out, cand) {
			continue
		}
		out = append(out, cand)
	}
	return out
}

// changeDir moves the tracked working directory to dir (resolved against the
// current one) and records the previous one as OLDPWD, as bash does for every
// directory-changing builtin. alt carries the CDPATH candidates of the new
// directory. A relative dir resolved against an unknown current directory
// stays unknown.
func (it *interp) changeDir(dir string, alt []string) {
	old := it.state.PWD
	if old != "" {
		it.state.SetKnown("OLDPWD", old, engine.TaintBottom())
	}
	nwd := resolveCwd(old, dir)
	if old == "" && !strings.HasPrefix(dir, "/") {
		nwd = ""
	}
	it.state.PWD = nwd
	it.state.CwdAlt = alt
	it.state.SetKnown("PWD", nwd, engine.TaintBottom())
}

// cwdUnknown makes the tracked working directory unknown: a later relative
// operand can then name any file, so the report degrades to ⊤ instead of
// resolving the operand against the previous directory (Finding 80).
func (it *interp) cwdUnknown(why string, cmd *Command) {
	if cmd != nil {
		it.cwdUnknownAt(why, cmd.Name, cmd.Pos)
		return
	}
	it.cwdUnknownAt(why, "cd", Pos{})
}

// cwdUnknownAt is cwdUnknown naming the construct (text, pos) that made the
// working directory unknown in the ⊤ effect's derivation.
func (it *interp) cwdUnknownAt(why, text string, pos Pos) {
	it.state.PWD = ""
	it.state.Dirs = nil
	it.state.CwdAlt = nil
	it.state.SetUnknown("PWD", engine.TaintBottom())
	e := it.markTopEffect(why)
	it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: text, Loc: sourceLoc(pos, it.prog.File)})
}

// dirStackEffect reports the metadata change a directory-changing builtin
// performs on the directory it enters, so pushd/popd are reported like cd
// (their knowledge-base rows are shell-only, so the binding layer emits
// nothing for them).
func (it *interp) dirStackEffect(cmd *Command) {
	if it.state.PWD == "" {
		return
	}
	pos := Pos{}
	if cmd != nil {
		pos = cmd.Pos
	}
	it.emit(engine.KindFSMeta, engine.ScopeOf(it.state.PWD), engine.ModeDirect, engine.CertaintyCertain,
		engine.TaintBottom(), it.redirectAtom(pos, it.state.PWD))
}

// stackIndex parses a directory-stack operand: +N counts from the left of the
// listing dirs prints (0 = the current directory), -N from the right.
func stackIndex(arg string) (n int, fromEnd, ok bool) {
	if len(arg) < 2 || (arg[0] != '+' && arg[0] != '-') {
		return 0, false, false
	}
	n, err := strconv.Atoi(arg[1:])
	if err != nil || n < 0 {
		return 0, false, false
	}
	return n, arg[0] == '-', true
}

// stack returns the directory listing dirs prints: the current directory
// followed by the pushed entries.
func (st *State) stack() []string {
	return append([]string{st.PWD}, st.Dirs...)
}

// pushdState applies `pushd`: with a directory operand it pushes the current
// directory and changes into it (or, with -n, pushes without changing); with
// no operand it exchanges the two top entries; with +N/-N it rotates the stack
// so that the named entry becomes the current directory (Finding 80).
func (it *interp) pushdState(argv []string, cmd *Command) {
	i, noChange := 0, false
	for i < len(argv) {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if _, _, ok := stackIndex(a); ok {
			break
		}
		if a == "-n" || a == "--no-directory" {
			noChange = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			// An option the analysis does not model (-q, --quiet, a cluster):
			// it changes no operand position.
			i++
			continue
		}
		break
	}
	if i >= len(argv) {
		if len(it.state.Dirs) > 0 {
			top := it.state.Dirs[0]
			it.state.Dirs[0] = it.state.PWD
			it.changeDir(top, nil)
			it.dirStackEffect(cmd)
		}
		return
	}
	arg := argv[i]
	if n, fromEnd, ok := stackIndex(arg); ok {
		it.stackRotate(n, fromEnd, noChange, cmd)
		return
	}
	if wordDynamic(cmd, i) {
		it.cwdUnknown("pushd operand is not statically known", cmd)
		return
	}
	if arg == "" {
		return
	}
	it.state.Dirs = append([]string{it.state.PWD}, it.state.Dirs...)
	if noChange {
		return
	}
	it.changeDir(arg, it.cdpathCandidates(arg))
	it.dirStackEffect(cmd)
}

// stackRotate implements `pushd +N` / `pushd -N`: the Nth entry of the listing
// becomes the top, the stack is rotated around it and — unless noChange (-n) —
// the shell changes into it. An index out of range is bash's error: no change.
func (it *interp) stackRotate(n int, fromEnd, noChange bool, cmd *Command) {
	stack := it.state.stack()
	idx := n
	if fromEnd {
		idx = len(stack) - n
	}
	if idx <= 0 || idx >= len(stack) {
		return
	}
	rotated := append(append([]string{}, stack[idx:]...), stack[:idx]...)
	it.state.Dirs = rotated[1:]
	if noChange {
		return
	}
	it.changeDir(rotated[0], nil)
	it.dirStackEffect(cmd)
}

// popdState applies `popd`: with no operand it removes the top entry below the
// current directory and changes into it (or, with -n, only removes it); with
// +N/-N it removes the named entry without changing directory (Finding 80).
func (it *interp) popdState(argv []string, cmd *Command) {
	i, noChange := 0, false
	for i < len(argv) {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if _, _, ok := stackIndex(a); ok {
			break
		}
		if a == "-n" || a == "--no-directory" {
			noChange = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			i++
			continue
		}
		break
	}
	if i >= len(argv) {
		if len(it.state.Dirs) == 0 {
			return
		}
		top := it.state.Dirs[0]
		it.state.Dirs = it.state.Dirs[1:]
		if noChange {
			return
		}
		it.changeDir(top, nil)
		it.dirStackEffect(cmd)
		return
	}
	if n, fromEnd, ok := stackIndex(argv[i]); ok {
		stack := it.state.stack()
		idx := n
		if fromEnd {
			idx = len(stack) - n
		}
		if idx <= 0 || idx > len(it.state.Dirs) {
			return
		}
		it.state.Dirs = append(it.state.Dirs[:idx-1:idx-1], it.state.Dirs[idx:]...)
	}
}
