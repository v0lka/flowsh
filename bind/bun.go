package bind

import (
	"strings"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
	"github.com/v0lka/flowsh/kb"
)

// bindBun consumes only Bun's own options. In particular a forwarded word is
// never a package subcommand, even when it names a known executable.
func bindBun(cmd *kb.Command, args []Arg, loc engine.SourceLoc) Result {
	var r Result
	atoms := []engine.Atom{commandAtom(cmd.Name, loc)}
	emit := func(e engine.Effect, evidence []engine.Atom) {
		r.Effects = append(r.Effects, e)
		r.Derivations = append(r.Derivations, derive(e, withSink(evidence, e), ruleForKind(e.Kind)))
	}
	unknown := false
	if len(args) > 1024 {
		emit(topEffect(engine.ModeDirect), atoms)
		r.Conservative = true
		r.Notes = append(r.Notes, "bun: argument limit exceeded; assuming ⊤ (CodeExec)")
		return r
	}
	taint := argsTaint(args)
	locations := make(map[string]engine.SourceLoc)
	words := make([]string, 0, len(args))
	for _, a := range args {
		if !a.Literal {
			unknown = true
			words = append(words, "")
			continue
		}
		words = append(words, a.Value)
		locations[a.Value] = withFile(a.Pos, loc.File)
		if f, v, ok := strings.Cut(a.Value, "="); ok && strings.HasPrefix(f, "-") {
			locations[f], locations[v] = locations[a.Value], locations[a.Value]
		}
	}
	inv := bash.ParseBunCLI(cmd.Name, words)
	op := inv.Command
	unknown = unknown || inv.Ambiguous || op == ""
	// Rows name the effect, not the grammar. An empty target denotes unresolved
	// store/output scope, except for targetless standard output.
	row := func(spec, target string) {
		p, ok := cmd.Param(spec)
		if !ok {
			unknown = true
			return
		}
		scope := engine.ScopeTop()
		if target != "" {
			scope = engine.ScopeOf(target)
		} else if p.Effect.Kind == engine.KindStdio {
			scope = engine.ScopeBottom()
		}
		evidence := append([]engine.Atom(nil), atoms...)
		if pos, ok := locations[spec]; ok && strings.HasPrefix(spec, "-") {
			evidence = append(evidence, flagAtom(spec, pos))
		}
		if pos, ok := locations[target]; ok && target != "" {
			evidence = append(evidence, operandAtom(target, pos))
		}
		for _, model := range append([]kb.Effect{p.Effect}, p.Also...) {
			dest := scope
			if model.Kind == engine.KindNetEgress {
				filtered, keep := engine.FilterEgressTargets(scope, false)
				if keep {
					dest = filtered
				} else if spec == "--registry" || strings.ContainsAny(target, "/\\") {
					dest = engine.ScopeTop()
				}
				// Otherwise keep the package coordinate, like the pkgmgr subcommand fallback.
			}
			emit(model.EngineEffect(dest, taint, engine.CertaintyCertain), evidence)
		}
	}
	read := func(s string) { row("why", s) }
	write := func(s string) { row("init", s) }
	run := func(s string) {
		if s != "" {
			row("COMMAND", s)
		}
		unknown = true
	}
	registry := ""
	network := func() { row("--registry", registry) }
	var operands []string
	flags := map[string]bool{}
	coverage := "coverage"
	build := op == "build" || op == "compile"
	// Prefix options were consumed during dispatch. Inspect only their values,
	// never the script's remaining argv. Tail options are command-specific.
	scan := func(ws []string, prefix bool) {
		for i := 0; i < len(ws); i++ {
			word := ws[i]
			if word == "--" {
				if !prefix {
					operands = append(operands, ws[i+1:]...)
				}
				return
			}
			if !strings.HasPrefix(word, "-") || word == "-" {
				if !prefix {
					operands = append(operands, word)
				}
				continue
			}
			f, v, attached := strings.Cut(word, "=")
			switch f {
			case "--config", "-c", "--cwd", "--env-file", "--preload", "--import", "--require", "-r", "--cafile", "--registry", "--package", "-p", "--filter", "--minimum-release-age", "--ca", "--outdir", "--outfile", "--coverage-dir", "--target", "--format", "--reporter", "--coverage-reporter", "--tag", "--access", "--destination", "--filename":
				if !attached {
					i++
					if i >= len(ws) {
						unknown = true
						return
					}
					v = ws[i]
				}
				if v == "" {
					unknown = true
				}
				switch f {
				case "--config", "--env-file", "--cwd":
					row(f, v)
				case "-c", "--cafile":
					read(v)
				case "--preload", "--import", "--require", "-r":
					row("--preload", v)
					run(v)
				case "--registry":
					registry = v
				case "--outdir", "--outfile":
					if build {
						row(f, v)
						flags[f] = true
					} else {
						unknown = true
					}
				case "--coverage-dir":
					if op == "test" {
						coverage = v
						flags["--coverage"] = true
					} else {
						unknown = true
					}
				case "--destination", "--filename":
					if op == "pm pack" {
						write(v)
					} else {
						unknown = true
					}
				case "--package", "-p":
					if op != "x" {
						unknown = true
					}
				}
			case "--global", "-g":
				row(f, "")
			case "--no-script", "--ignore-scripts", "--no-install", "--no-save", "--frozen-lockfile", "--production", "--silent", "--verbose", "--dev", "-d", "-D", "--exact", "--optional", "--peer", "--watch", "--hot", "--bun", "-b", "--if-present", "--workspaces", "--parallel", "--sequential", "--yes", "-y", "--minimal", "--minify", "--compile", "--check", "--fix", "--coverage", "--dry-run", "--trust", "--lockfile-only":
				flags[f] = true
				if attached {
					unknown = true
				}
			default:
				unknown = true
			}
		}
	}
	if op != "" {
		end := len(words) - len(inv.Args)
		switch op {
		case "eval", "print", "aot": // inline payload is not a flag
		case "auto", "run", "x":
			if inv.Target != "" {
				end--
				if end > 0 && words[end] == "--" {
					end--
				}
			}
			scan(words[:end], true)
		case "exec":
			operands = inv.Args
		case "version", "revision", "help":
		default:
			scan(words[:end], true)
			scan(inv.Args, false)
		}
	}
	first := func(fallback string) string {
		if len(operands) > 0 {
			return operands[0]
		}
		return fallback
	}
	const manifest = "package.json"
	const store = "node_modules"
	switch op {
	case "version", "help", "revision", "getcompletes":
		row("--version", "")
	case "auto", "run", "aot":
		if inv.Target != "-" && (op == "aot" || strings.ContainsAny(inv.Target, "./\\")) {
			read(inv.Target)
		} else if inv.Target != "-" {
			read(manifest)
		}
		run(inv.Target)
	case "eval", "print":
		run(inv.Target)
		if op == "print" {
			row("-v", "")
		}
	case "exec":
		run(first(""))
	case "repl":
		run("")
	case "x":
		pkg := inv.Package
		if pkg == "" {
			pkg = inv.Target
		}
		if !flags["--no-install"] {
			row("add", pkg)
		}
		row("x", inv.Target)
		run(inv.Target)
	case "install", "ci", "add", "update", "remove", "link", "unlink":
		read(manifest)
		read("bun.lock")
		// Named packages already identify the store mutation. Use project
		// defaults only for the operandless form.
		if len(operands) == 0 || op == "ci" {
			if !flags["--lockfile-only"] {
				write(store)
			}
			if !flags["--no-save"] && !flags["--frozen-lockfile"] && op != "ci" {
				write("bun.lock")
			}
		}
		if len(operands) == 0 || registry != "" {
			switch op {
			case "install", "ci", "add", "update":
				network()
			}
		}
		for _, pkg := range operands {
			if op == "ci" {
				unknown = true
				continue
			}
			row(op, pkg)
			if op == "remove" || op == "unlink" {
				row("prune", pkg)
			}
		}
		if !flags["--ignore-scripts"] && (flags["--trust"] || len(operands) == 0 || op == "link") {
			unknown = true
		}
	case "prune", "dedupe":
		read(manifest)
		write(store)
		row("prune", store)
		write("bun.lock")
	case "patch", "patch-commit":
		read(first(store))
		write(store)
		write("patches")
		write(manifest)
	case "publish":
		read(manifest)
		read(first("."))
		if !flags["--dry-run"] {
			network()
		}
		unknown = !flags["--ignore-scripts"] || unknown
	case "init":
		row(op, manifest)
		write(first("."))
		if !flags["--no-install"] {
			write(store)
			network()
			unknown = true
		}
	case "create":
		dest := "."
		if len(operands) > 1 {
			dest = operands[1]
		}
		row(op, dest)
		network()
		run(first(""))
	case "build", "compile", "test", "check", "lint", "fmt":
		if len(operands) == 0 {
			operands = []string{"."}
		}
		for _, path := range operands {
			row(op, path)
			if op == "fmt" && !flags["--check"] {
				write(path)
			}
			if op == "lint" && flags["--fix"] {
				row("--fix", path)
			}
		}
		if build {
			if (op == "compile" || flags["--compile"]) && !flags["--outfile"] && !flags["--outdir"] {
				write("")
			}
			unknown = true
		}
		if op == "test" {
			if flags["--coverage"] {
				row("--coverage", coverage)
			}
			unknown = true
		}
	case "upgrade":
		row(op, "bun")
		network()
		unknown = true
	case "outdated", "info", "pm view", "pm whoami":
		network()
	case "audit", "pm diff", "pm fetch":
		read(manifest)
		network()
		if op == "pm fetch" {
			write("")
		}
	case "why", "pm why", "pm ls", "pm scan", "pm licenses", "pm untrusted", "pm default-trusted", "pm pkg", "pm pkg get", "pm bin":
		read(manifest)
		read(first(store))
	case "pm hash", "pm hash-string", "pm hash-print":
		read("bun.lock")
	case "pm pkg set", "pm pkg delete", "pm pkg fix", "pm version", "pm trust":
		read(manifest)
		write(manifest)
		if op == "pm trust" || op == "pm version" {
			unknown = true
		}
	case "pm migrate":
		read(".")
		write("bun.lock")
	case "pm pack":
		read(".")
		write("")
		unknown = true
	case "pm cache":
		row("-v", "")
	case "pm cache rm", "pm cache prune":
		row("prune", "")
		write("")
	case "pm cache pack":
		read("")
		write(first(""))
	case "pm cache unpack":
		read(first(""))
		write("")
	case "discord":
		network()
		unknown = true
	case "completions":
		row("-v", "")
		write("")
		unknown = true
	default:
		unknown = true
	}
	if unknown || len(r.Effects) == 0 {
		emit(topEffect(engine.ModeDirect), atoms)
		r.Conservative = true
		r.Notes = append(r.Notes, "bun: unresolved execution, dispatch or options; assuming ⊤ (CodeExec)")
	}
	return r
}
