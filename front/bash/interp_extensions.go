package bash

// interp_extensions.go — working-directory tracking through wrappers
// and directory builtins, git's relocated hooks directory, `fc`/`trap` forms
// the binding layer cannot see, and command operands the knowledge base
// reports as CodeExec with the command text as its target without analysing
// the command itself.

import (
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/v0lka/flowsh/engine"
)

// maxPayloadDepth bounds the nesting of command-operand payloads the
// interpreter analyses as programs (a `bash -c` whose string names another
// `bash -c`, …), so a payload can never recurse without bound.
const maxPayloadDepth = 4

// ===========================================================================
// Wrapper options that change the working directory
// ===========================================================================

// wrapperChdir returns the directory a peeled wrapper's option makes the
// working directory of the command it runs: `env -C DIR CMD`,
// `env --chdir=DIR CMD`, `sudo --chdir DIR CMD` (`-D DIR`). dynamic reports a
// value the normalizer could not resolve (its "@" placeholder); ok reports
// that the option is present at all. env's `-C` is --chdir; sudo's `-C` is
// --close-from and is deliberately not matched.
func wrapperChdir(wrappers []*Wrapper) (dir string, dynamic, ok bool) {
	for _, w := range wrappers {
		if w == nil {
			continue
		}
		for i := 0; i < len(w.Options); i++ {
			o := w.Options[i]
			var val string
			switch {
			case w.Name == WrapEnv && strings.HasPrefix(o, "--chdir="):
				val = o[len("--chdir="):]
			case w.Name == WrapEnv && (o == "-C" || o == "--chdir"),
				w.Name == WrapSudo && (o == "--chdir" || o == "-D"):
				if i+1 >= len(w.Options) {
					return "", true, true
				}
				val = w.Options[i+1]
			default:
				continue
			}
			if val == "" || val == "@" {
				return "", true, true
			}
			return val, false, true
		}
	}
	return "", false, false
}

// wrapperPos returns the position of the first wrapper of an invocation.
func wrapperPos(wrappers []*Wrapper) Pos {
	for _, w := range wrappers {
		if w != nil {
			return w.Pos
		}
	}
	return Pos{}
}

// ===========================================================================
// git's relocated hooks directory
// ===========================================================================

// gitHookSubcommands are the git subcommands that run repository hooks
// (githooks(5)): the hooks directory is $GIT_DIR/hooks by default, so a
// repository relocated into a directory the program names runs the programs
// it contains, exactly as `core.hooksPath=DIR` does.
var gitHookSubcommands = map[string]bool{
	"commit": true, "push": true, "pull": true, "fetch": true, "merge": true,
	"rebase": true, "checkout": true, "switch": true, "am": true, "revert": true,
	"cherry-pick": true, "receive-pack": true, "send-pack": true, "apply": true,
}

// gitHooksRelocation reports the directory a hook-bearing git invocation
// runs its hooks from, when that directory is not the analysed root: the
// --git-dir/--work-tree/--separate-git-dir/-C option value, else $GIT_DIR/
// $GIT_COMMON_DIR from Σ, else the tracked working directory once a `cd`
// moved it. dynamic reports a directory the analysis cannot
// resolve. ok is false when the invocation relocates nothing or its
// subcommand runs no hooks.
func gitHooksRelocation(name string, cmd *Command, st *State) (dir string, dynamic, ok bool) {
	if commandBase(name) != "git" || cmd == nil || st == nil {
		return "", false, false
	}
	words := cmd.Args
	sub, relocated, relocDyn, haveReloc := "", "", false, false
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == nil {
			continue
		}
		v := w.Value
		switch {
		case v == "--":
			continue
		case v == "--git-dir" || v == "--work-tree" || v == "--separate-git-dir" || v == "-C":
			if !haveReloc && i+1 < len(words) && words[i+1] != nil {
				relocated, relocDyn, haveReloc = words[i+1].Value, !words[i+1].Literal, true
			}
			i++
		case strings.HasPrefix(v, "--git-dir=") || strings.HasPrefix(v, "--work-tree=") ||
			strings.HasPrefix(v, "--separate-git-dir="):
			if !haveReloc {
				relocated, relocDyn, haveReloc = v[strings.IndexByte(v, '=')+1:], !w.Literal, true
			}
		case sub == "" && strings.HasPrefix(v, "-") && len(v) > 1:
			// A global option before the subcommand.
		case sub == "":
			sub = v
		}
	}
	if !gitHookSubcommands[sub] {
		return "", false, false
	}
	if haveReloc {
		return relocated, relocDyn, true
	}
	for _, n := range []string{"GIT_DIR", "GIT_COMMON_DIR"} {
		if v := st.Get(n); v != nil && v.Set {
			if !v.Known {
				return "", true, true
			}
			if v.Value != "" {
				return v.Value, false, true
			}
		}
	}
	switch st.PWD {
	case "":
		return "", true, true
	case "/":
		return "", false, false
	}
	return st.PWD, false, true
}

// gitHooksEffect emits the code execution a relocated hooks directory
// implies for a hook-bearing subcommand.
func (it *interp) gitHooksEffect(name string, cmd *Command) {
	dir, dynamic, ok := gitHooksRelocation(name, cmd, it.state)
	if !ok {
		return
	}
	target := engine.ScopeTop()
	if !dynamic {
		target = engine.ScopeOf(dir)
	}
	it.addNote("git hooks directory relocated to " + strconv.Quote(dir) + ": hook-bearing subcommand runs its programs")
	it.emit(engine.KindCodeExec, target, engine.ModeDirect, engine.CertaintyCertain, engine.TaintBottom(),
		engine.Atom{Kind: engine.AtomCommand, Text: "git", Loc: sourceLoc(cmd.Pos, it.prog.File)})
}

// ===========================================================================
// Command operands the program runs as a shell command
// ===========================================================================

// commandOperandSpec names the operands of one program that are shell
// commands the program runs: opts are the options whose value is a command;
// positional means the words after the leading NAME=value assignments spell
// one command line; positionalEach means every positional operand is a
// command line of its own; strip is a prefix stripped from an option's
// command (gdb's `shell`).
type commandOperandSpec struct {
	opts           map[string]bool
	positional     bool
	positionalEach bool
	strip          string
}

// commandOperandExec lists the programs whose command operand the knowledge
// base lowers as CodeExec over the command text without analysing it.
// The same generic lowering serves every row, so the table
// names the shapes it covers.
var commandOperandExec = map[string]commandOperandSpec{
	"mapfile":      {opts: optSet("-C")},
	"readarray":    {opts: optSet("-C")},
	"gdb":          {opts: optSet("-ex", "--eval-command"), strip: "shell"},
	"tcpdump":      {opts: optSet("-z")},
	"cross-env":    {positional: true},
	"concurrently": {positionalEach: true},
}

// wordLiteral reports whether the i-th operand word (argv index) is literal.
func wordLiteral(args []*Word, i int) bool {
	return i >= 0 && i < len(args) && args[i] != nil && args[i].Literal
}

// commandOperandPayloads analyses the command operands of an invocation as
// the shell commands the program runs: a literal command is
// executed as a program in its own right, so the read and the egress it
// performs appear in the report and pair; a non-literal one degrades to ⊤.
func (it *interp) commandOperandPayloads(name string, cmd *Command, argv []string) {
	if cmd == nil {
		return
	}
	spec, ok := commandOperandExec[commandBase(name)]
	if !ok {
		return
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		text := ""
		ti := -1
		switch {
		case spec.opts[a]:
			if i+1 < len(argv) {
				text, ti = argv[i+1], i+1
				i++
			}
		default:
			for o := range spec.opts {
				if strings.HasPrefix(o, "--") && strings.HasPrefix(a, o+"=") {
					text, ti = a[len(o)+1:], i
				}
			}
		}
		if text == "" {
			continue
		}
		it.payloadCommand(text, wordLiteral(cmd.Args, ti), cmd.Pos, spec.strip)
	}
	// cross-env: the words after the NAME=value assignments are the command.
	if spec.positional {
		start := 0
		for start < len(argv) && isEnvAssignmentWord(argv[start]) {
			start++
		}
		if start < len(argv) {
			line := make([]string, 0, len(argv)-start)
			lit := true
			for j, w := range cmd.Args[start:] {
				if !w.Literal {
					lit = false
				}
				line = append(line, strconv.Quote(argv[start+j]))
			}
			it.payloadCommand(strings.Join(line, " "), lit, cmd.Pos, "")
		}
	}
	// concurrently: every positional operand is a command line.
	if spec.positionalEach {
		for j, a := range argv {
			if isEnvAssignmentWord(a) || strings.HasPrefix(a, "-") {
				continue
			}
			it.payloadCommand(a, wordLiteral(cmd.Args, j), cmd.Pos, "")
		}
	}
}

// isEnvAssignmentWord reports whether w spells NAME=value.
func isEnvAssignmentWord(w string) bool {
	k := strings.IndexByte(w, '=')
	if k <= 0 {
		return false
	}
	for _, c := range w[:k] {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// payloadCommand runs one command operand: a literal text is executed as the
// shell program it spells; anything else is code execution the analysis
// cannot bound.
func (it *interp) payloadCommand(text string, literal bool, pos Pos, strip string) {
	if !literal {
		e := it.markTopEffect("command operand is not statically known")
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: text, Loc: sourceLoc(pos, it.prog.File)})
		return
	}
	if strip != "" {
		for _, p := range []string{strip + " ", strip + "\t"} {
			if strings.HasPrefix(text, p) {
				text = strings.TrimSpace(text[len(p):])
				break
			}
		}
	}
	// A single word names one program, which the knowledge-base CodeExec
	// effect already carries as its target (`tcpdump -z /tmp/evil`): there is
	// no command line to analyse beyond it.
	if !strings.ContainsAny(text, " \t\n|;&<>$`") {
		return
	}
	it.execPayloadProgram(text, pos)
}

// payloadProcessScope snapshots the process-lifetime descriptor and process
// bookkeeping — the tables a bare `exec` binds (`fdFile`, `fdDest`,
// `socketFD`) and a coproc records (`coprocs`) — and installs shallow copies
// for a walked payload body, returning the restore. The body runs in its own
// interpreter process in real bash: it inherits the enclosing bindings, but
// its own die with it. Without the copies, a descriptor the body binds
// (`exec 3</tmp/tls.key`) leaked into the enclosing interpreter's tables and
// the enclosing `/dev/fd/3` spelling resolved to the file the body opened —
// a concrete fact (and, paired with an egress, a Critical exfiltration
// finding) the real invocation cannot produce.
func (it *interp) payloadProcessScope() func() {
	savedFDFile, savedFDDest := it.fdFile, it.fdDest
	savedSocketFD, savedCoprocs := it.socketFD, it.coprocs
	if savedFDFile != nil {
		c := make(map[string]string, len(savedFDFile))
		for k, v := range savedFDFile {
			c[k] = v
		}
		it.fdFile = c
	}
	if savedFDDest != nil {
		c := make(map[string]fdDestination, len(savedFDDest))
		for k, v := range savedFDDest {
			c[k] = v
		}
		it.fdDest = c
	}
	if savedSocketFD != nil {
		c := make(map[string]string, len(savedSocketFD))
		for k, v := range savedSocketFD {
			c[k] = v
		}
		it.socketFD = c
	}
	if savedCoprocs != nil {
		c := make(map[string][]int, len(savedCoprocs))
		for k, v := range savedCoprocs {
			cp := make([]int, len(v))
			copy(cp, v)
			c[k] = cp
		}
		it.coprocs = c
	}
	return func() {
		it.fdFile, it.fdDest = savedFDFile, savedFDDest
		it.socketFD, it.coprocs = savedSocketFD, savedCoprocs
	}
}

// execPayloadProgram parses text as a bash program and executes its
// statements in a copy of Σ, so the effects of a command the program runs
// from an operand (mapfile -C, sed's `e`, tcpdump -z, …) are reported as the
// invocation's own. A text that does not parse degrades to ⊤.
func (it *interp) execPayloadProgram(text string, pos Pos) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if it.payloadDepth >= maxPayloadDepth {
		e := it.markTopEffect("command operand nesting too deep")
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: text, Loc: sourceLoc(pos, it.prog.File)})
		return
	}
	if nestingTooDeep(text) {
		// The operand's text came from expansions, so it can nest far deeper
		// than the literal source the main parse's depth guard measured;
		// beyond the cap the parser's recursion is not survivable. Degrades
		// to ⊤ like any other unanalyzable operand text.
		e := it.markTopEffect("command operand nests deeper than the analysis bound")
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: text, Loc: sourceLoc(pos, it.prog.File)})
		return
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(text), "<command-operand>")
	if err != nil || file == nil || len(file.Stmts) == 0 {
		e := it.markTopEffect("command operand is not analyzable as a command")
		it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: text, Loc: sourceLoc(pos, it.prog.File)})
		return
	}
	syntax.Simplify(file)
	savedState, savedCtl := it.state, it.ctl
	savedOut, savedKnown, savedTaint := it.stdout, it.stdoutKnown, it.stdoutTaint
	it.state = it.state.Clone()
	it.ctl = ctlNone
	// The payload runs in its own process: descriptor bindings it makes die
	// with it (payloadProcessScope).
	restoreProc := it.payloadProcessScope()
	defer restoreProc()
	it.payloadDepth++
	it.pushLocalScope()
	for _, s := range file.Stmts {
		if it.ctl != ctlNone {
			break
		}
		it.execStmt(s)
	}
	it.popLocalScope()
	it.payloadDepth--
	it.state, it.ctl = savedState, savedCtl
	it.stdout, it.stdoutKnown, it.stdoutTaint = savedOut, savedKnown, savedTaint
}

// ===========================================================================
// sed scripts
// ===========================================================================

// sedScriptIndexes returns the argv indexes that are sed script text: the
// first non-option operand (the inline script) and the value of every
// -e/--expression (attached or separate). -f/--file names a script file the
// binding layer already degrades; the remaining options take no operand.
func sedScriptIndexes(argv []string) []int {
	var out []int
	first := true
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			continue
		case a == "-e" || a == "--expression":
			if i+1 < len(argv) {
				out = append(out, i+1)
				i++
			}
		case strings.HasPrefix(a, "--expression="):
			out = append(out, i)
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			out = append(out, i)
		case a == "-f" || a == "--file":
			i++
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// -n, -E, -r, -i[.bak], -s, -u, --quiet, …: no script operand.
		default:
			if first {
				out = append(out, i)
				first = false
			}
		}
	}
	return out
}

// sedScriptText returns the script text of the argv word at index i, which
// may carry it attached to -e/--expression.
func sedScriptText(argv []string, i int) string {
	a := argv[i]
	switch {
	case strings.HasPrefix(a, "--expression="):
		return a[len("--expression="):]
	case strings.HasPrefix(a, "-e") && len(a) > 2:
		return a[2:]
	}
	return a
}

// sedScriptEffects analyses sed's script operands: a
// script the analysis cannot resolve may contain `e`/`w`/`r` commands, so it
// degrades to ⊤ instead of binding a bounded read; a literal script's `e`
// and `s///e` commands are executed as the shell commands they are. Only sed
// (any path spelling) has script operands.
func (it *interp) sedScriptEffects(name string, cmd *Command, argv []string, words []*syntax.Word) {
	if cmd == nil || commandBase(name) != "sed" {
		return
	}
	for _, i := range sedScriptIndexes(argv) {
		if i >= len(cmd.Args) || cmd.Args[i] == nil {
			continue
		}
		w := cmd.Args[i]
		text := sedScriptText(argv, i)
		// A word is "not statically known" for the script's purposes when a
		// parameter or command expansion produces it. An unquoted word whose
		// glob metacharacters merely make the field model unknown
		// (`sed s?^?/[0-9]_? f`) still spells its script literally, so it is
		// analysed as text rather than escalated.
		dynamic := !w.Literal && i < len(words) && wordHasDynamicPart(words[i])
		if dynamic {
			e := it.markTopEffect("sed script is not statically known: it may execute commands")
			it.derive(e, engine.Atom{Kind: engine.AtomCommand, Text: "sed", Loc: sourceLoc(w.Pos, it.prog.File)})
			continue
		}
		if text == "" && i < len(argv) {
			text = argv[i]
		}
		for _, c := range sedExecCommands(text) {
			it.execPayloadProgram(c, w.Pos)
		}
	}
}

// wordHasDynamicPart reports whether w contains a parameter, command,
// process or arithmetic expansion — a part whose value the script text does
// not spell.
func wordHasDynamicPart(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	var walk func(parts []syntax.WordPart) bool
	walk = func(parts []syntax.WordPart) bool {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.Lit, *syntax.SglQuoted:
			case *syntax.DblQuoted:
				if walk(p.Parts) {
					return true
				}
			default:
				return true
			}
		}
		return false
	}
	return walk(w.Parts)
}

// sedExecCommands returns the shell commands a sed script runs: GNU sed's
// `e command` and the `e` flag of `s///`, which executes the replacement.
// The script is split into commands on newlines and `;` (outside a `s///`
// substitution), each command's address is stripped, and the two command
// letters are read.
func sedExecCommands(script string) []string {
	var out []string
	for _, line := range strings.Split(script, "\n") {
		for _, c := range splitSedCommands(line) {
			c = stripSedAddress(strings.TrimSpace(c))
			if c == "" {
				continue
			}
			switch c[0] {
			case 'e':
				if rest := strings.TrimSpace(c[1:]); rest != "" {
					out = append(out, rest)
				}
			case 's':
				if rep, ok := sedSubstituteExec(c); ok {
					out = append(out, rep)
				}
			}
		}
	}
	return out
}

// sedDelimiters are the characters sed accepts as the `s` delimiter.
const sedDelimiters = "/|#,!%@_:.^~"

// splitSedCommands splits one script line into commands on `;`, `{` and `}`,
// keeping a `s<delim>…<delim>…<delim>` substitution whole.
func splitSedCommands(line string) []string {
	var cmds []string
	var b strings.Builder
	flush := func() {
		if strings.TrimSpace(b.String()) != "" {
			cmds = append(cmds, b.String())
		}
		b.Reset()
	}
	i := 0
	for i < len(line) {
		c := line[i]
		switch {
		case c == ';' || c == '{' || c == '}':
			flush()
			i++
		case c == 's' && i+1 < len(line) && strings.IndexByte(sedDelimiters, line[i+1]) >= 0 && sedAddressOnly(b.String()):
			delim := line[i+1]
			b.WriteString("s")
			b.WriteByte(delim)
			i += 2
			seen := 0
			for i < len(line) && seen < 2 {
				if line[i] == '\\' && i+1 < len(line) {
					b.WriteByte(line[i])
					b.WriteByte(line[i+1])
					i += 2
					continue
				}
				if line[i] == delim {
					seen++
				}
				b.WriteByte(line[i])
				i++
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	flush()
	return cmds
}

// sedAddressOnly reports whether buf holds nothing but an address (or
// nothing at all), so the `s` that follows starts a substitution command.
func sedAddressOnly(buf string) bool {
	buf = strings.TrimSpace(buf)
	if buf == "" {
		return true
	}
	if strings.HasPrefix(buf, "\\") {
		return true // \c…c regular-expression address
	}
	if strings.HasPrefix(buf, "/") {
		return strings.HasSuffix(buf, "/")
	}
	for _, c := range buf {
		if (c < '0' || c > '9') && c != '$' && c != ',' && c != '+' && c != '~' && c != '!' && c != ' ' {
			return false
		}
	}
	return true
}

// stripSedAddress removes the leading address (with its `!`) from a sed
// command: a line number (first~step, addr1,addr2, addr1,+N), `$`, /regexp/
// or \cregexpc.
func stripSedAddress(cmd string) string {
	i := 0
	skip := func() {
		for i < len(cmd) && cmd[i] == ' ' {
			i++
		}
	}
	skip()
	one := func() {
		if i >= len(cmd) {
			return
		}
		switch c := cmd[i]; {
		case c == '$':
			i++
		case c >= '0' && c <= '9':
			for i < len(cmd) && cmd[i] >= '0' && cmd[i] <= '9' {
				i++
			}
			if i < len(cmd) && cmd[i] == '~' {
				i++
				for i < len(cmd) && cmd[i] >= '0' && cmd[i] <= '9' {
					i++
				}
			}
		case c == '/':
			i++
			for i < len(cmd) && cmd[i] != '/' {
				if cmd[i] == '\\' && i+1 < len(cmd) {
					i++
				}
				i++
			}
			if i < len(cmd) {
				i++
			}
		case c == '\\':
			if i+1 < len(cmd) {
				d := cmd[i+1]
				i += 2
				for i < len(cmd) && cmd[i] != d {
					if cmd[i] == '\\' && i+1 < len(cmd) {
						i++
					}
					i++
				}
				if i < len(cmd) {
					i++
				}
			}
		}
	}
	one()
	if i < len(cmd) && cmd[i] == ',' {
		i++
		one()
	}
	if i < len(cmd) && cmd[i] == '!' {
		i++
	}
	return cmd[i:]
}

// sedSubstituteExec returns the replacement of an `s/d/r/flags` command when
// its flags carry `e` (GNU sed: execute the replacement as a command).
func sedSubstituteExec(cmd string) (string, bool) {
	if len(cmd) < 2 || cmd[0] != 's' {
		return "", false
	}
	delim := cmd[1]
	var fields []string
	var b strings.Builder
	for i := 2; i < len(cmd); i++ {
		if cmd[i] == '\\' && i+1 < len(cmd) {
			b.WriteByte(cmd[i])
			b.WriteByte(cmd[i+1])
			i++
			continue
		}
		if cmd[i] == delim {
			fields = append(fields, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(cmd[i])
	}
	fields = append(fields, b.String())
	if len(fields) < 3 {
		return "", false
	}
	flags := fields[2]
	for _, f := range flags {
		if f == 'e' || f == 'E' { // e: execute; E: execute on error
			return strings.TrimSpace(fields[1]), true
		}
	}
	return "", false
}

// ===========================================================================
// Descriptor aliases
// ===========================================================================

// fdAliasPath resolves the spellings bash (and the kernel) accept for a
// descriptor-bound stream to the file an `exec N<FILE` bound it to:
// /dev/fd/N, /proc/self/fd/N, /proc/<pid>/fd/N, /dev/stdin (0), /dev/stdout
// (1) and /dev/stderr (2). It reports false when the path is not such a
// spelling or the descriptor was not bound to a known file.
func (it *interp) fdAliasPath(p string) (string, bool) {
	var fd string
	switch {
	case strings.HasPrefix(p, "/dev/fd/"):
		fd = p[len("/dev/fd/"):]
	case strings.HasPrefix(p, "/proc/self/fd/"):
		fd = p[len("/proc/self/fd/"):]
	case strings.HasPrefix(p, "/dev/stdin"):
		fd = "0"
	case strings.HasPrefix(p, "/dev/stdout"):
		fd = "1"
	case strings.HasPrefix(p, "/dev/stderr"):
		fd = "2"
	default:
		if strings.HasPrefix(p, "/proc/") {
			rest := p[len("/proc/"):]
			if k := strings.Index(rest, "/fd/"); k > 0 {
				fd = rest[k+len("/fd/"):]
			}
		}
	}
	if fd == "" || it.fdFile == nil {
		return "", false
	}
	if strings.ContainsAny(fd, "/.") {
		return "", false
	}
	file, ok := it.fdFile[fd]
	return file, ok && file != ""
}

// fdBoundFile records the file a redirection bound descriptor fd to, for the
// spellings fdAliasPath resolves.
func (it *interp) fdBoundFile(fd, file string) {
	if fd == "" || file == "" {
		return
	}
	if it.fdFile == nil {
		it.fdFile = map[string]string{}
	}
	it.fdFile[fd] = file
}

// ===========================================================================
// Descriptors a bare `exec` binds for the rest of the program
// ===========================================================================

// fdDestination is the write destination a bare `exec N>DEST` bound a
// descriptor to: the effect emitted for the destination, so the provenance
// of what later statements write into the inherited descriptor can be joined
// onto it, and the file path when the destination is a file (for staging).
type fdDestination struct {
	kind  engine.EffectKind
	index int
	path  string
}

// bareExec reports whether a statement is a bare `exec` — the builtin with
// redirections and no command word (`exec > /dev/tcp/h/p`, `exec 3> /tmp/x`,
// `exec -a name > f`) — whose redirections therefore outlive the statement
// .
func bareExec(c syntax.Command) bool {
	ce, ok := c.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) > 0 || len(ce.Args) == 0 {
		return false
	}
	if v, lit := literalOf(ce.Args[0]); !lit || v != "exec" {
		return false
	}
	for i := 1; i < len(ce.Args); i++ {
		a, lit := literalOf(ce.Args[i])
		if !lit {
			return false
		}
		switch {
		case a == "--":
			return i+1 >= len(ce.Args)
		case a == "-a" || a == "--argv0":
			i++
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// -c, -l, -aNAME: exec's own options.
		default:
			return false
		}
	}
	return true
}

// recordFDestination remembers the destination a bare-exec redirection bound
// descriptor fd to: index is the effect just emitted for the
// destination and kind its kind; a file destination also carries its path.
// The default descriptor is 1 for `>`/`>>` and 2 for a `2>`-style operator.
func (it *interp) recordFDestination(r *syntax.Redirect, kind engine.EffectKind, index int, path string) {
	if !it.persistFD {
		return
	}
	fd := "1"
	if r.N != nil && r.N.Value != "" {
		fd = r.N.Value
	}
	if it.fdDest == nil {
		it.fdDest = map[string]fdDestination{}
	}
	it.fdDest[fd] = fdDestination{kind: kind, index: index, path: path}
	if fd == "1" {
		// The default stdout binding is also what /dev/stdout names.
		it.fdBoundFile("1", path)
	}
}

// applyPersistentFD joins the statement's output provenance onto the write
// destinations a bare `exec N>DEST` bound for the rest of the program
// : the commands that follow inherit the descriptor, so what they
// write goes to that destination. A file destination that thereby receives
// credential material is staged, so a later upload of it pairs exactly like
// the credential itself. effStart is where the statement's effects begin.
func (it *interp) applyPersistentFD(effStart int) {
	if len(it.fdDest) == 0 || effStart < 0 || effStart > len(it.effs) {
		return
	}
	payload := it.stdoutTaint.Join(it.stdinTaint)
	if payload.IsBottom() {
		return
	}
	secret := payload.Contains(engine.TaintSecret)
	if !secret {
		for _, e := range it.effs[effStart:] {
			if engine.IsSecretRead(e) {
				secret = true
				break
			}
		}
	}
	for _, d := range it.fdDest {
		if d.index < 0 || d.index >= len(it.effs) || it.effs[d.index].Kind != d.kind {
			continue
		}
		it.effs[d.index].Taint = it.effs[d.index].Taint.Join(payload)
		if secret && d.kind == engine.KindFSWrite && d.path != "" {
			if it.staged == nil {
				it.staged = map[string]bool{}
			}
			it.staged[engine.PathKey(d.path)] = true
		}
	}
}

// wordRawText renders a word node back to its source spelling
// (`${CURL[1]}`, `"${COPROC[1]}"`), which the normalizer's literal text
// drops for an expansion-bearing word.
func wordRawText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	// A printer failure can only truncate the text; the partial rendering is
	// still the most faithful raw spelling available to the caller.
	_ = syntax.NewPrinter().Print(&b, w)
	return b.String()
}

// coprocName returns the coprocess a `>&word` operand writes the stdin of:
// `${NAME[1]}`, the array subscript form bash documents (`>&${COPROC[1]}`);
// NAME defaults to COPROC.
func coprocName(word string) (string, bool) {
	w := strings.TrimSpace(word)
	w = strings.Trim(w, "\"")
	if !strings.HasPrefix(w, "$") {
		return "", false
	}
	w = strings.TrimPrefix(w, "${")
	w = strings.TrimSuffix(w, "}")
	if k := strings.IndexByte(w, '['); k > 0 {
		if w[k:] != "[1]" {
			return "", false
		}
		return w[:k], true
	}
	return "", false
}

// recordCoproc remembers the NetEgress effects a coprocess body emitted, so
// a later write into its stdin pipe can carry its provenance to them
// . effStart is where the body's effects begin.
func (it *interp) recordCoproc(name string, effStart int) {
	if name == "" {
		name = "COPROC"
	}
	if it.coprocs == nil {
		it.coprocs = map[string][]int{}
	}
	for i, e := range it.effs[effStart:] {
		if e.Kind == engine.KindNetEgress {
			it.coprocs[name] = append(it.coprocs[name], effStart+i)
		}
	}
}

// queueCoprocEgress registers a coprocess's egress effects as sinks of the
// current statement, so applyEgressTaint joins what the statement writes into
// the pipe onto them.
func (it *interp) queueCoprocEgress(word string) bool {
	name, ok := coprocName(word)
	if !ok || len(it.coprocs[name]) == 0 {
		return false
	}
	for _, i := range it.coprocs[name] {
		if i >= 0 && i < len(it.effs) && it.effs[i].Kind == engine.KindNetEgress {
			it.queueEgress(i)
		}
	}
	return true
}

// stagedPath reports whether p is a path an earlier command wrote with
// credential material (the staged credential set).
func (it *interp) stagedPath(p string) bool {
	return it.staged != nil && engine.StagedMatch(engine.PathKey(p), it.staged)
}
