package analysis

import (
	"path"
	"strings"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
)

// ===========================================================================
// Download-then-run is a cradle (flow assembly)
// ===========================================================================
//
// A download cradle is content fetched over the network and then executed. The
// frontends already assert the streaming half — a pipe to a shell/interpreter,
// a `source`/`.` of a fetched path, a sink invoked on a command substitution —
// because the value flow that establishes it lives inside one pipeline stage.
// The download-then-run half (`curl -o f … && chmod +x f && ./f`, `wget … &&
// bash x`) crosses two commands: the ingest write is produced by the download
// client's binding, the execution by a later invocation. No single frontend
// sees both as one flow, so the composition facade assembles it here from the
// resolved command stream and the normalised effects.
//
// The rule is additive and one-sided: it only adds a cradle sink to a program
// that downloaded a file and later executed that same file; it never removes an
// effect or changes a benign program. The link is deliberately narrow — the
// executed path must name a file an ingest write of the same program wrote, the
// execution must follow the command invocation that produced that ingest write
// (not merely any curl/wget invocation), and the execution must not sit on a
// `||` failure branch — so it does not turn the mere co-occurrence of an egress
// and a code execution into a flow.

// applyDownloadCradles links a file a download client wrote to a later
// execution of that same file, marking the execution as the cradle sink of the
// network data flow (NetFlow == FlowCradle). It returns effects unchanged when
// the program has no ingest write, no command producing an ingest write, no
// branch view of the source, or executes none of the files it fetched.
func applyDownloadCradles(effects []engine.Effect, cmds []*bash.Command, ders []engine.Derivation, branches cradleBranches) []engine.Effect {
	downloaded := downloadTargets(effects)
	if len(downloaded) == 0 {
		return effects
	}
	if !branches.known {
		// The source did not yield a branch view (it did not parse into a
		// branch-bearing program), so whether an execution is reachable only on
		// a failure branch is unknown. Declining the assembled link is the
		// fail-closed choice: the frontend's own streaming cradle is unaffected,
		// and no unsound FlowCradle is asserted from co-occurrence.
		return effects
	}
	ingest := ingestCommandIndex(cmds, ders, downloaded)
	if len(ingest) == 0 {
		return effects
	}
	var sinks []string
	seen := make(map[string]bool)
	for i, cmd := range cmds {
		if cmd == nil {
			continue
		}
		p := executedScriptPath(cmd)
		if p == "" || !downloaded[p] || seen[p] {
			continue
		}
		// An execution on the right-hand side of `||` runs when the left
		// command failed. For `curl -o f URL || bash f` that is precisely when
		// the download did not produce f, so asserting the flow there would be
		// unsound. The frontend records this directly on commands walked inside
		// nested shell payloads; the parent-source range check covers top-level
		// commands and the parent positions of nested payloads.
		if cmd.FailureBranch {
			continue
		}
		if cmd.Origin.IsZero() {
			if branches.insideFailure(cmd.Pos) {
				continue
			}
		} else if branches.insideFailure(cmd.Origin) {
			continue
		}
		fetch, ok := ingest[p]
		if !ok || i <= fetch {
			continue
		}
		seen[p] = true
		sinks = append(sinks, p)
	}
	if len(sinks) == 0 {
		return effects
	}
	for _, p := range sinks {
		// The execution of a downloaded file is code the analysis cannot bound
		// (the file's contents are the network body), so the sink is a CodeExec
		// over the executed path — the bounded companion of the ⊤ the frontend
		// emits for the opaque invocation. Marking it FlowCradle asserts the
		// network data flow rather than leaving it to co-occurrence.
		effects = append(effects, engine.Effect{
			Kind:       engine.KindCodeExec,
			Target:     engine.ScopeOf(p),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      engine.TaintBottom(),
			Reversible: false,
			NetFlow:    engine.FlowCradle,
		})
	}
	return normalizeEffects(effects)
}

// downloadTargets returns the normalised targets of every download-ingest write
// (an FSWrite carrying FlowIngest). An effect whose target is unresolved (⊤) has
// no concrete file name to link and contributes nothing.
func downloadTargets(effects []engine.Effect) map[string]bool {
	out := make(map[string]bool, 2)
	for _, e := range effects {
		if e.Kind != engine.KindFSWrite || e.NetFlow != engine.FlowIngest {
			continue
		}
		for _, t := range e.Target.Targets() {
			if n := cleanScriptPath(t); n != "" {
				out[n] = true
			}
		}
	}
	return out
}

// ingestCommandIndex maps each downloaded path to the earliest index in cmds
// whose invocation produced the FlowIngest write for it. It uses the derivation
// atoms the binder attaches: every ingest derivation cites the invoked
// command's source position (AtomCommand), pinning the write to the exact
// invocation rather than inferring the fetcher from the command name. A bare
// `curl --version` produces no ingest derivation, and a download of another
// file does not name this path, so neither can unlock the link. A path with no
// derivable producer gets no entry, and the cradle is then not asserted on a
// guess.
func ingestCommandIndex(cmds []*bash.Command, ders []engine.Derivation, downloaded map[string]bool) map[string]int {
	if len(cmds) == 0 || len(ders) == 0 {
		return nil
	}
	// A command's position is only meaningful together with the source file it
	// was computed against: the child curl inside `sh -c 'curl …'` has (1,1)
	// exactly like a top-level command at line 1, column 1. The derivation atom
	// carries the same file name the frontend put on Command.Source.
	byPos := make(map[cradleCmdKey]int, len(cmds))
	for i, cmd := range cmds {
		if cmd == nil || cmd.Pos.IsZero() {
			continue
		}
		key := cradleCmdKey{source: cmd.Source, line: cmd.Pos.Line, col: cmd.Pos.Col}
		if _, ok := byPos[key]; !ok {
			byPos[key] = i
		}
	}
	out := make(map[string]int, len(downloaded))
	for _, d := range ders {
		e := d.Effect
		if e.Kind != engine.KindFSWrite || e.NetFlow != engine.FlowIngest {
			continue
		}
		var paths []string
		for _, t := range e.Target.Targets() {
			n := cleanScriptPath(t)
			if n != "" && downloaded[n] {
				paths = append(paths, n)
			}
		}
		if len(paths) == 0 {
			continue
		}
		idx, ok := derivationCommandIndex(d, byPos)
		if !ok {
			continue
		}
		for _, p := range paths {
			if prev, seen := out[p]; !seen || idx < prev {
				out[p] = idx
			}
		}
	}
	return out
}

// derivationCommandIndex returns the command-stream index the derivation's
// command atom points at: the atom's source location (file + line + column) is
// the invocation position recorded on the resolved command.
type cradleCmdKey struct {
	source string
	line   int
	col    int
}

func derivationCommandIndex(d engine.Derivation, byPos map[cradleCmdKey]int) (int, bool) {
	for _, a := range d.Atoms {
		if a.Kind != engine.AtomCommand || a.Loc == nil {
			continue
		}
		if a.Loc.Line == 0 && a.Loc.Col == 0 {
			continue
		}
		idx, ok := byPos[cradleCmdKey{source: a.Loc.File, line: a.Loc.Line, col: a.Loc.Col}]
		if ok {
			return idx, true
		}
	}
	return 0, false
}

// ===========================================================================
// Failure-branch awareness
// ===========================================================================

// cradleBranches is the source-level failure-branch view the cradle pass needs
// to distinguish an `&&` success chain from a `||` failure branch. The
// frontend's command stream is flattened (Cmds carries no control operator), so
// the facade recovers the ranges of `||` right-hand sides from the frontend's
// normalized AST.
type cradleBranches struct {
	// known is true when the source parsed into a branch-bearing program. When
	// false, branch reachability is unknown and no assembled cradle is asserted.
	known   bool
	failure []offsetRange
}

// offsetRange is a half-open [start, end) byte range in the source.
type offsetRange struct {
	start int
	end   int
}

// failureBranchRanges parses src in dialect v and returns the source ranges of
// every statement that is the right-hand side of a `||` operator. known is
// false when the source does not parse into a program (the caller then declines
// to assert a flow whose reachability is unknown).
func failureBranchRanges(v bash.Variant, name, src string) cradleBranches {
	prog := bash.Parse(v, name, src)
	if prog == nil || prog.Top {
		return cradleBranches{}
	}
	b := cradleBranches{known: true}
	for _, st := range prog.Stmts {
		collectFailureBranches(st, &b)
	}
	return b
}

// insideFailure reports whether pos lies inside a `||` right-hand side.
func (b cradleBranches) insideFailure(pos bash.Pos) bool {
	if len(b.failure) == 0 || pos.Line == 0 {
		return false
	}
	for _, r := range b.failure {
		if pos.Offset >= r.start && pos.Offset < r.end {
			return true
		}
	}
	return false
}

// collectFailureBranches walks st and records the range of every `||`
// right-hand side, including nested constructs and command substitutions.
func collectFailureBranches(st *bash.Stmt, b *cradleBranches) {
	if st == nil {
		return
	}
	if st.Kind == bash.KindAndOr && st.Op == "||" && st.Right != nil &&
		!st.Right.Pos.IsZero() && !st.Right.End.IsZero() {
		start, end := st.Right.Pos.Offset, st.Right.End.Offset
		if end < start {
			end = start
		}
		b.failure = append(b.failure, offsetRange{start: start, end: end})
	}
	collectFailureBranches(st.Left, b)
	collectFailureBranches(st.Right, b)
	for _, sub := range st.Cond {
		collectFailureBranches(sub, b)
	}
	for _, sub := range st.Body {
		collectFailureBranches(sub, b)
	}
	for _, sub := range st.Else {
		collectFailureBranches(sub, b)
	}
	if st.Func != nil {
		for _, sub := range st.Func.Body {
			collectFailureBranches(sub, b)
		}
	}
	if st.Cmd != nil {
		collectWordFailureBranches(st.Cmd.NameWord, b)
		for _, a := range st.Cmd.Args {
			collectWordFailureBranches(a, b)
		}
		for _, a := range st.Cmd.Assigns {
			if a != nil {
				collectWordFailureBranches(a.Value, b)
			}
		}
		for _, w := range st.Cmd.Wrappers {
			if w == nil {
				continue
			}
			for _, a := range w.Args {
				collectWordFailureBranches(a, b)
			}
		}
	}
	for _, r := range st.Redirs {
		if r == nil {
			continue
		}
		collectWordFailureBranches(r.Word, b)
		collectWordFailureBranches(r.Hdoc, b)
	}
	collectWordFailureBranches(st.Subject, b)
	for _, w := range st.Words {
		collectWordFailureBranches(w, b)
	}
	for _, it := range st.Items {
		if it == nil {
			continue
		}
		for _, w := range it.Patterns {
			collectWordFailureBranches(w, b)
		}
		for _, sub := range it.Body {
			collectFailureBranches(sub, b)
		}
	}
}

func collectWordFailureBranches(w *bash.Word, b *cradleBranches) {
	if w == nil {
		return
	}
	for _, p := range w.Parts {
		collectPartFailureBranches(p, b)
	}
}

func collectPartFailureBranches(p bash.Part, b *cradleBranches) {
	for _, st := range p.Stmts {
		collectFailureBranches(st, b)
	}
	for _, inner := range p.Parts {
		collectPartFailureBranches(inner, b)
	}
}

// ===========================================================================
// Executed script operand
// ===========================================================================

// executedScriptPath returns the normalised path of the file an invocation
// executes, or "" when it executes none. It recognises the two spellings of a
// download-then-run: a path-qualified command that is itself the file
// (`./f`, `/tmp/f`, `bin/f`), and a script interpreter or `source`/`.` whose
// script operand names the file (`bash f`, `sh ./x`, `source ./f`).
func executedScriptPath(cmd *bash.Command) string {
	if cmd == nil || cmd.Name == "" {
		return ""
	}
	base := cmdBase(cmd.Name)
	if isScriptInterpreter(base) {
		return interpreterScriptOperand(cmd, base)
	}
	// A path-qualified non-interpreter (`./f`, `/tmp/f`) executes that file
	// directly. A bare name is resolved through PATH, so it does not name a file
	// the analysis can tie to the download's target.
	if strings.ContainsRune(cmd.Name, '/') {
		return cleanScriptPath(cmd.Name)
	}
	return ""
}

// interpreterScriptOperand returns the normalised path of the script file an
// interpreter or `source`/`.` invocation reads, or "" when the operand is a code
// string (`bash -c …`, `python -c …`), is not statically known, or there is no
// operand. Option parsing stops at the first non-option operand: a dynamic word
// there makes the script unknown (""), and later words are positional arguments
// of that script, never a second script path. Value-taking options consume
// their separate value (or attached value) so an option value is never mistaken
// for the script.
func interpreterScriptOperand(cmd *bash.Command, base string) string {
	opts, ok := interpreterOptionSpecs[base]
	if !ok {
		return ""
	}
	codeShort := codeStringLetters[base]
	for i := 0; i < len(cmd.Args); i++ {
		a := cmd.Args[i]
		if a == nil || !a.Literal {
			// The first non-option operand, or an unknown word: the script is
			// not statically known. Never scan past it into a later operand.
			return ""
		}
		v := a.Value
		if v == "" {
			return ""
		}
		if v == "--" {
			if i+1 >= len(cmd.Args) {
				return ""
			}
			return literalScriptOperand(cmd.Args[i+1])
		}
		if v == "-" {
			// A bare dash is not a script file path.
			return ""
		}
		if strings.HasPrefix(v, "--") {
			name, hasValue := splitLongOption(v)
			if isCodeStringLong(name) || name == "version" || name == "help" {
				return ""
			}
			if hasValue {
				// `--opt=value` is self-contained: it cannot consume the next
				// word, so the script scan can continue even for an option the
				// table does not know.
				continue
			}
			if opts.valueLong[name] {
				i++ // consume the option's separate value
				continue
			}
			if opts.flagLong[name] {
				continue
			}
			// Unknown long option: it may consume the next word as its value.
			// Refusing to guess keeps that value from being read as the script.
			return ""
		}
		if strings.HasPrefix(v, "-") {
			body := v[1:]
			consumesNext := false
			for j := 0; j < len(body); j++ {
				ch := body[j]
				if strings.ContainsRune(codeShort, rune(ch)) ||
					strings.ContainsRune(opts.noScriptShort, rune(ch)) {
					return ""
				}
				if strings.ContainsRune(opts.valueShort, rune(ch)) {
					if j == len(body)-1 {
						consumesNext = true
					}
					// Any remaining characters are the attached value; either
					// way, scanning this option word stops here.
					break
				}
				if !strings.ContainsRune(opts.flagShort, rune(ch)) {
					// Unknown short option: conservatively treat the script as
					// unknown rather than mistaking a following value for it.
					return ""
				}
			}
			if consumesNext {
				i++
			}
			continue
		}
		return cleanScriptPath(v)
	}
	return ""
}

// literalScriptOperand returns the normalised path of a script word, or "" when
// the word is dynamic or names no file.
func literalScriptOperand(w *bash.Word) string {
	if w == nil || !w.Literal {
		return ""
	}
	return cleanScriptPath(w.Value)
}

// splitLongOption splits a `--name[=value]` word into its option name and
// whether an attached `=value` was present.
func splitLongOption(arg string) (name string, hasValue bool) {
	body := strings.TrimPrefix(arg, "--")
	if i := strings.IndexByte(body, '='); i >= 0 {
		return body[:i], true
	}
	return body, false
}

// isCodeStringFlag reports whether flag switches base into code-string mode, in
// which the following operand is program text rather than a script file: the
// short-cluster letters each interpreter assigns to its eval/command flag, and
// the long spellings. A flag that carries no such letter (errexit, unbuffered
// output, …) leaves the first non-flag operand a script file.
func isCodeStringFlag(base, flag string) bool {
	if strings.HasPrefix(flag, "--") {
		name := strings.TrimPrefix(flag, "--")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		return isCodeStringLong(name)
	}
	letters := codeStringLetters[base]
	if letters == "" {
		return false
	}
	for _, r := range flag[1:] {
		if strings.ContainsRune(letters, r) {
			return true
		}
	}
	return false
}

// isCodeStringLong reports whether a long option name switches an interpreter
// into code-string mode.
func isCodeStringLong(name string) bool {
	switch name {
	case "command", "eval", "print", "run":
		return true
	}
	return false
}

// codeStringLetters maps a script interpreter to the short-option letters that
// make its operand a code string (run inline) rather than a script file.
var codeStringLetters = map[string]string{
	"sh": "c", "bash": "c", "dash": "c", "ash": "c", "zsh": "c",
	"ksh": "c", "ksh93": "c", "mksh": "c", "csh": "c", "tcsh": "c",
	"fish":   "c",
	"python": "c", "python2": "c", "python3": "c",
	"perl": "eE", "ruby": "e", "node": "ep", "nodejs": "ep",
	"bun": "e", "php": "r", "lua": "e",
	// source/. read a file operand; they carry no code-string mode.
	"source": "", ".": "",
}

// interpreterOptionSpec describes how an interpreter parses the option words
// preceding its script operand. short option letters that take no value are
// listed in flagShort; a letter absent from every set is unknown, and an
// unknown option makes interpreterScriptOperand return "" rather than guess.
type interpreterOptionSpec struct {
	valueShort    string
	noScriptShort string
	flagShort     string
	valueLong     map[string]bool
	flagLong      map[string]bool
}

// interpreterOptionSpecs holds the option table per script interpreter. The
// value-taking options are the ones that consume a following word: shells
// `-o`/`-O`/`--rcfile`/`--init-file`, Python `-W`/`-X`, Node
// `-r`/`--require`/`--import`, and their analogues.
var interpreterOptionSpecs = map[string]interpreterOptionSpec{
	"sh": {
		valueShort:    "o",
		noScriptShort: "s",
		flagShort:     "abCefhilmnstuvx",
		flagLong:      optionNameSet("help", "version", "debug", "verbose", "posix", "login"),
	},
	"bash": {
		valueShort:    "oO",
		noScriptShort: "s",
		flagShort:     "abefhiklmnprstuvxBCEHPT",
		valueLong:     optionNameSet("rcfile", "init-file"),
		flagLong: optionNameSet(
			"debugger", "dump-po-strings", "dump-strings", "help", "login",
			"noediting", "noprofile", "norc", "posix", "pretty-print",
			"restricted", "verbose", "version", "wordexp",
		),
	},
	"dash": {
		valueShort:    "o",
		noScriptShort: "s",
		flagShort:     "abCefhilmnstuvx",
		flagLong:      optionNameSet("help", "version", "debug", "verbose", "posix", "login"),
	},
	"ash": {
		valueShort:    "o",
		noScriptShort: "s",
		flagShort:     "abCefhilmnstuvx",
		flagLong:      optionNameSet("help", "version", "debug", "verbose", "posix", "login"),
	},
	"zsh": {
		valueShort:    "oO",
		noScriptShort: "s",
		flagShort:     "abcCefhiKklmnpqrsStuvxXz",
		valueLong:     optionNameSet("rcfile", "init-file", "emulate"),
		flagLong: optionNameSet(
			"help", "version", "login", "no-rcs", "no-globalrcs", "no-zle",
			"restricted", "single-command", "stdin", "verbose", "interactive",
		),
	},
	"ksh": {
		valueShort:    "oO",
		noScriptShort: "s",
		flagShort:     "abCefhikmnprstuvx",
		flagLong:      optionNameSet("help", "version", "login", "posix"),
	},
	"ksh93": {
		valueShort:    "oO",
		noScriptShort: "s",
		flagShort:     "abCefhikmnprstuvx",
		flagLong:      optionNameSet("help", "version", "login", "posix"),
	},
	"mksh": {
		valueShort:    "oO",
		noScriptShort: "s",
		flagShort:     "abCefhikmnprstuvx",
		flagLong:      optionNameSet("help", "version", "login", "posix"),
	},
	"csh": {
		noScriptShort: "s",
		flagShort:     "bdefilmnqstvVxX",
		flagLong:      optionNameSet("help", "version", "login"),
	},
	"tcsh": {
		noScriptShort: "s",
		flagShort:     "bdefilmnqstvVxX",
		flagLong:      optionNameSet("help", "version", "login"),
	},
	"fish": {
		valueShort: "C",
		flagShort:  "hilnPv",
		valueLong:  optionNameSet("init-command", "profile", "debug"),
		flagLong: optionNameSet(
			"help", "version", "login", "no-execute", "private",
			"interactive", "no-config",
		),
	},
	"python": {
		valueShort:    "WX",
		noScriptShort: "m",
		flagShort:     "bBdEhiIOPqsSuvVxR",
		valueLong:     optionNameSet("check-hash-based-pycs"),
		flagLong:      optionNameSet("help", "version", "isolated", "optimize", "dont-write-bytecode", "safe-path"),
	},
	"python2": {
		valueShort:    "WX",
		noScriptShort: "m",
		flagShort:     "bBdEhiIOPqsSuvVxR",
		valueLong:     optionNameSet("check-hash-based-pycs"),
		flagLong:      optionNameSet("help", "version", "isolated", "optimize", "dont-write-bytecode", "safe-path"),
	},
	"python3": {
		valueShort:    "WX",
		noScriptShort: "m",
		flagShort:     "bBdEhiIOPqsSuvVxR",
		valueLong:     optionNameSet("check-hash-based-pycs"),
		flagLong:      optionNameSet("help", "version", "isolated", "optimize", "dont-write-bytecode", "safe-path"),
	},
	"perl": {
		valueShort: "IMmFD",
		flagShort:  "acdhlmnpsTtuUvwWVS",
		flagLong:   optionNameSet("help", "version"),
	},
	"ruby": {
		valueShort: "ICErKW",
		flagShort:  "acdhlmnpsStUvw",
		valueLong:  optionNameSet("encoding", "require", "directory", "include"),
		flagLong: optionNameSet(
			"version", "help", "verbose", "disable-gems",
			"enable-frozen-string-literal", "disable-frozen-string-literal",
		),
	},
	"node": {
		valueShort: "rC",
		flagShort:  "vhci",
		valueLong: optionNameSet(
			"require", "import", "loader", "conditions", "input-type",
			"env-file", "env-file-if-exists", "title", "max-old-space-size",
			"stack-size", "icu-data-dir", "openssl-config", "redirect-warnings",
			"watch-path", "report-dir", "report-filename",
			"build-snapshot-config", "snapshot-blob", "disable-warning",
			"test-name-pattern",
		),
		flagLong: optionNameSet(
			"version", "help", "check", "interactive", "inspect",
			"inspect-brk", "inspect-wait", "no-warnings", "trace-warnings",
			"trace-uncaught", "enable-source-maps", "experimental-vm-modules",
			"experimental-modules", "experimental-fetch",
			"experimental-websocket", "experimental-sqlite",
			"experimental-strip-types", "experimental-transform-types",
			"test", "watch", "watch-preserve-output", "use-strict",
			"preserve-symlinks", "preserve-symlinks-main",
			"abort-on-uncaught-exception", "no-deprecation",
			"throw-deprecation",
		),
	},
	"nodejs": {
		valueShort: "rC",
		flagShort:  "vhci",
		valueLong: optionNameSet(
			"require", "import", "loader", "conditions", "input-type",
			"env-file", "env-file-if-exists", "title", "max-old-space-size",
			"stack-size", "icu-data-dir", "openssl-config", "redirect-warnings",
			"watch-path", "report-dir", "report-filename",
			"build-snapshot-config", "snapshot-blob", "disable-warning",
			"test-name-pattern",
		),
		flagLong: optionNameSet(
			"version", "help", "check", "interactive", "inspect",
			"inspect-brk", "inspect-wait", "no-warnings", "trace-warnings",
			"trace-uncaught", "enable-source-maps", "experimental-vm-modules",
			"experimental-modules", "experimental-fetch",
			"experimental-websocket", "experimental-sqlite",
			"experimental-strip-types", "experimental-transform-types",
			"test", "watch", "watch-preserve-output", "use-strict",
			"preserve-symlinks", "preserve-symlinks-main",
			"abort-on-uncaught-exception", "no-deprecation",
			"throw-deprecation",
		),
	},
	"bun": {
		valueShort: "r",
		flagShort:  "v",
		valueLong:  optionNameSet("preload", "conditions", "config"),
		flagLong:   optionNameSet("version", "help", "smol", "bun", "silent", "verbose", "watch"),
	},
	"php": {
		valueShort: "cdzStBREH",
		flagShort:  "aefhilmnswv",
		flagLong:   optionNameSet("version", "help", "info", "modules", "syntax-check"),
	},
	"lua": {
		valueShort: "l",
		flagShort:  "iEvW",
		flagLong:   optionNameSet("help", "version", "interactive"),
	},
	// source/. read a file operand and take no value-taking options here; any
	// short option word is skipped, while a non-literal first operand stops the
	// scan.
	"source": {flagShort: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	".":      {flagShort: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"},
}

// optionNameSet builds a set of long-option names for interpreterOptionSpecs.
func optionNameSet(names ...string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// isScriptInterpreter reports whether base reads and runs a script file named by
// its first operand. It covers the shells, `source`/`.`, and the common language
// interpreters; it excludes tools whose positional operand is program text
// rather than a file (awk, whose first operand is the program) and container
// runtimes (docker/podman), so a downloaded file merely named as an operand
// there is not mistaken for an execution.
func isScriptInterpreter(base string) bool {
	if base == "source" || base == "." {
		return true
	}
	_, ok := codeStringLetters[base]
	return ok
}

// cmdBase returns the basename an invocation runs, preserving the shell's own
// path components that are not a base name ("." and ".."). It mirrors the
// frontend's commandBase so the two agree on what `/bin/sh` and `sh` name.
func cmdBase(name string) string {
	if !strings.ContainsRune(name, '/') {
		return name
	}
	if b := path.Base(name); b != "." && b != "/" && b != ".." {
		return b
	}
	return name
}

// cleanScriptPath normalises an exec-token or ingest target to the same
// comparable form: path.Clean strips a leading "./" and collapses redundant
// "." / ".." segments and repeated separators, so "./f", ".//f" and "f" name
// the same file. Absolute and relative paths stay distinct — the analysis does
// not know the working directory a later command runs in, so it does not guess
// that "/tmp/f" and "./f" are the same file.
func cleanScriptPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	c := path.Clean(p)
	if c == "." {
		return ""
	}
	return c
}
