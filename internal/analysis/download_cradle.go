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
// executed path must name a file an ingest write of the same program wrote, and
// the execution must follow a download client's invocation — so it does not
// turn the mere co-occurrence of an egress and a code execution into a flow.

// applyDownloadCradles links a file a download client wrote to a later
// execution of that same file, marking the execution as the cradle sink of the
// network data flow (NetFlow == FlowCradle). It returns effects unchanged when
// the program has no ingest write, no download client, or executes none of the
// files it fetched.
func applyDownloadCradles(effects []engine.Effect, cmds []*bash.Command) []engine.Effect {
	downloaded := downloadTargets(effects)
	if len(downloaded) == 0 {
		return effects
	}
	// A download-then-run chain requires the fetch to happen first: executing a
	// path before any download client ran is not a flow through the download.
	fetch := firstDownloadClient(cmds)
	if fetch < 0 {
		return effects
	}
	var sinks []string
	seen := make(map[string]bool)
	for i, cmd := range cmds {
		if cmd == nil || i <= fetch {
			continue
		}
		p := executedScriptPath(cmd)
		if p == "" || !downloaded[p] || seen[p] {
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

// firstDownloadClient returns the index of the first download client (curl /
// wget) invocation in the resolved command stream, or -1 when the program runs
// none. The ingest write is produced only by these clients, so their position
// is the point before which an execution cannot be a download-then-run.
func firstDownloadClient(cmds []*bash.Command) int {
	for i, cmd := range cmds {
		if cmd == nil {
			continue
		}
		switch cmdBase(cmd.Name) {
		case "curl", "wget":
			return i
		}
	}
	return -1
}

// executedScriptPath returns the normalised path of the file an invocation
// executes, or "" when it executes none. It recognises the two spellings of a
// download-then-run: a path-qualified command that is itself the file
// (`./f`, `/tmp/f`, `bin/f`), and a script interpreter or `source`/`.` whose
// first script operand names the file (`bash f`, `sh ./x`, `source ./f`).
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
// string (`bash -c …`, `python -c …`) or there is no operand. The first non-flag
// literal operand is the script; an eval-mode flag switches the operand to code
// text and suppresses the link.
func interpreterScriptOperand(cmd *bash.Command, base string) string {
	for _, a := range cmd.Args {
		if a == nil || !a.Literal || a.Value == "" {
			continue
		}
		v := a.Value
		if strings.HasPrefix(v, "-") {
			if isCodeStringFlag(base, v) {
				return ""
			}
			continue
		}
		return cleanScriptPath(v)
	}
	return ""
}

// isCodeStringFlag reports whether flag switches base into code-string mode, in
// which the following operand is program text rather than a script file: the
// short-cluster letters each interpreter assigns to its eval/command flag, and
// the long spellings. A flag that carries no such letter (errexit, unbuffered
// output, …) leaves the first non-flag operand a script file.
func isCodeStringFlag(base, flag string) bool {
	if strings.HasPrefix(flag, "--") {
		switch flag {
		case "--command", "--eval", "--print", "--run":
			return true
		}
		return false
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
