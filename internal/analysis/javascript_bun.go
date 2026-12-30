package analysis

import (
	"path"
	"strings"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
	"github.com/v0lka/flowsh/front/js"
)

// jsSpawnFacts accumulates the program facts the Bun.spawn sink gate reads
// through bash.SinkGateState, in resolution order: the JS program's effects so
// far (a `Bun.write(Bun.file("pip.py"), …)` is the module-shadowing write the
// bash spelling's `echo evil > pip.py` is) and its earlier invocations — spawn
// invocations and composed Bun.$ shell children's executed command log alike
// (a tar/unzip extraction earlier in the program, in either spelling, can
// place the shadowing module into the working directory). It is the
// JavaScript counterpart of the shell interpreter's SinkGateState
// implementation: the package-manager exception's stateful conditions read
// the same kinds of facts from both frontends, so the
// `Bun.spawn(["python","-m",…])` spelling degrades exactly like the bash one.
type jsSpawnFacts struct {
	effects []engine.Effect
	spawns  []*bash.Command
	// cwd is the working directory the spawn's relative write targets resolve
	// against. "" is unknown and refuses the package-manager exception.
	cwd string
	// truncated marks a fact log that hit maxJSMetadata: an unrecorded write
	// or spawn may be the shadowing one, so the shadow scan fails closed.
	truncated bool
}

// newJSSpawnFacts seeds the spawn facts from the JS abstract context. The
// default context leaves the cwd unknown, but the spawn gate resolves
// relative write targets against the tracked working directory the shell
// frontend's own default state assumes (NewState seeds PWD "/") — the exact
// assumption the Bun.$ spelling's child interpreter runs under — so both JS
// spellings of one command degrade together. A caller-supplied context
// contributes its cwd; an invalid one leaves it unknown and fails closed.
func newJSSpawnFacts(ctx bind.JSContext, valid bool) *jsSpawnFacts {
	f := &jsSpawnFacts{cwd: "/"}
	if !valid {
		f.cwd = ""
	} else if ctx.Cwd != "" {
		f.cwd = ctx.Cwd
	}
	return f
}

// observe records one resolved call site's effects as prior facts. The
// JS-side resolution carries each call's binding effects (finishJS), and
// composeBunShell adds the composed shell child's effects before the closure
// returns, so a prior `Bun.write` or `Bun.$` payload write is visible to a
// later spawn's shadow scan exactly as it is to the bash interpreter's own
// effect log.
func (f *jsSpawnFacts) observe(effs []engine.Effect) {
	if f == nil {
		return
	}
	if len(f.effects) >= maxJSMetadata {
		f.truncated = true
		return
	}
	if remaining := maxJSMetadata - len(f.effects); len(effs) > remaining {
		effs = effs[:remaining]
		f.truncated = true
	}
	f.effects = append(f.effects, effs...)
}

// recordSpawn records one resolved spawn invocation as a prior fact, for the
// archive-extraction scan: an earlier `Bun.spawn(["tar","-xf",…])` can place
// a module-shadowing file into the working directory exactly as the bash
// spelling's `tar -xf …` does.
func (f *jsSpawnFacts) recordSpawn(name string, args []bind.Arg) {
	if f == nil {
		return
	}
	if len(f.spawns) >= maxJSMetadata {
		f.truncated = true
		return
	}
	c := &bash.Command{Name: name}
	for _, a := range args {
		c.Args = append(c.Args, &bash.Word{Value: a.Value, Literal: a.Literal})
	}
	f.spawns = append(f.spawns, c)
}

// recordChildCmds records a composed Bun.$ shell child's executed command log
// (bash.ExecChild's resolved invocations, payload commands included) as prior
// spawn facts: an earlier composed extraction (tar -xf …) can place a
// module-shadowing file into the working directory exactly as the
// `Bun.spawn(["tar",…])` and bash spellings do, so a later spawn's — or a
// later composed child's — sink gate must see it. The log is bounded by
// maxJSMetadata with the truncation flag, so an unrecorded command fails the
// shadow scan closed; the child's own log carries the interpreter's
// maxRecorded bound, the same bound the bash spelling's own gate reads.
func (f *jsSpawnFacts) recordChildCmds(cmds []*bash.Command) {
	if f == nil {
		return
	}
	for _, c := range cmds {
		if len(f.spawns) >= maxJSMetadata {
			f.truncated = true
			return
		}
		f.spawns = append(f.spawns, c)
	}
}

// StdinFed reports whether the invocation's standard input is fed by the
// program: a Bun.spawn stdin option is not modelled by command binding (the
// options reason degrades that call site first), so the fact is always false.
func (f *jsSpawnFacts) StdinFed() bool { return false }

// PythonStartupEnvSet reports whether an earlier environment write of the JS
// program set a PYTHON* variable. The JS env-write model degrades every
// mutation to ⊤ (bindJSValue's "JavaScript environment mutation is
// unmodelled" reason), so a program that performed one is already
// conservative; the scan keeps the gate sound if that model ever becomes
// non-degrading. An unknown write target counts: it may name a PYTHON*
// startup variable.
func (f *jsSpawnFacts) PythonStartupEnvSet() bool {
	if f == nil {
		return false
	}
	for _, e := range f.effects {
		if e.Kind != engine.KindEnvWrite {
			continue
		}
		if e.Target.IsTop() {
			return true
		}
		for _, t := range e.Target.Targets() {
			if strings.HasPrefix(t, "PYTHON") {
				return true
			}
		}
	}
	return false
}

// WorkingDirKnown reports whether the tracked working directory is known.
func (f *jsSpawnFacts) WorkingDirKnown() bool { return f != nil && f.cwd != "" }

// PythonModuleShadowed applies the shared module-shadowing rule to the JS
// program's facts: its effect log (bash.ModuleShadowingWrite) and its prior
// spawn invocations (bash.ArchiveExtractsIntoPWD). A truncated fact log
// fails closed: an unrecorded write may be the shadowing one.
func (f *jsSpawnFacts) PythonModuleShadowed(module string) bool {
	if f == nil {
		return true
	}
	if f.truncated {
		return true
	}
	cwd := path.Clean(f.cwd)
	return bash.ModuleShadowingWrite(module, cwd, f.effects) || bash.ArchiveExtractsIntoPWD(f.spawns, cwd)
}

// jsSpawnCallState is the per-invocation view of the spawn facts: the
// accumulated program facts plus this invocation's own NAME=value operands.
// The bash frontend binds a command's prefix and wrapper-donated assignments
// transiently into Σ before its dispatch (previewPrefixAssigns), so its sink
// gate's startup scan sees `env PYTHONPATH=/x python -m pip …` as a set
// PYTHON* variable; the JS gate reads the invocation's own operands the same
// way, including the known-empty-PYTHONPATH exception of the shared rule.
type jsSpawnCallState struct {
	facts   *jsSpawnFacts
	assigns []string
}

func (s jsSpawnCallState) StdinFed() bool { return s.facts.StdinFed() }

func (s jsSpawnCallState) PythonStartupEnvSet() bool {
	if s.facts.PythonStartupEnvSet() {
		return true
	}
	for _, w := range s.assigns {
		eq := strings.IndexByte(w, '=')
		if eq <= 0 {
			continue
		}
		name, value := w[:eq], w[eq+1:]
		if !strings.HasPrefix(name, "PYTHON") {
			continue
		}
		if name == "PYTHONPATH" && value == "" {
			continue // a known empty PYTHONPATH clears the search path.
		}
		return true
	}
	return false
}

func (s jsSpawnCallState) WorkingDirKnown() bool { return s.facts.WorkingDirKnown() }

func (s jsSpawnCallState) PythonModuleShadowed(module string) bool {
	return s.facts.PythonModuleShadowed(module)
}

// bindBunSpawn enriches one JS call site without interpreting argv as shell text.
func (a *Analyzer) bindBunSpawn(call js.Call, out *bind.JSResult, facts *jsSpawnFacts) {
	r, b := &out.Resolution, &out.Binding
	if len(call.Args) == 0 {
		return // BindJS already reports the missing argv.
	}
	first := call.Args[0]
	cmd, record := first.Property("cmd")
	if record {
		first = cmd
	}
	argv, _ := first.Elements()
	words := make([]bind.Arg, len(argv))
	for i, v := range argv {
		text, known := v.String()
		if call.Charge != nil {
			call.Charge(1 + len(text))
		}
		literal := known && !v.Symbolic() && !strings.ContainsRune(text, 0)
		if !literal {
			text = ""
			if r.Reason == "" {
				r.Reason = "unknown spawn argument"
			}
		}
		words[i] = bind.Arg{Value: text, Literal: literal, Taint: v.Taint, Pos: call.Loc}
	}
	operands := words[min(1, len(words)):]
	// The effective invocation: an env-prefixed argv execs its operand after
	// env's own option run and NAME=value assignments (bash.ParseEnvExec, the
	// string-level twin of the shell frontend's wrapper peel), so an
	// env-wrapped spawn resolves exactly like the `env python …` spelling the
	// shell normalization dispatches: the child binds the operand's row, env's
	// assignments lower through the binder's environment channel, and the
	// shared sink gate reads the interpreter's own words instead of env's
	// option run. An env option run the analysis cannot statically resolve
	// fails closed: the invocation is not known to name a bounded command.
	form := bash.ParseEnvExec(argAt(words, 0), argValues(operands))
	var child *bind.Result
	switch {
	case form.Unresolved:
		if r.Reason == "" {
			r.Reason = "spawn env option run is not statically understood"
		}
		facts.recordSpawn(argAt(words, 0), operands)
	case form.Execs():
		child = a.binder.Bind(&bind.Call{
			Style: bind.StyleBash, Name: operands[form.Command].Value, NameOK: true,
			NamePresent: true, Args: operands[form.Command+1:],
			Env: envAssigns(operands, form.Assigns, call.Loc), Pos: call.Loc,
		})
		facts.recordSpawn(operands[form.Command].Value, operands[form.Command+1:])
	default:
		if name := argAt(words, 0); name != "" {
			child = a.binder.Bind(&bind.Call{
				Style: bind.StyleBash, Name: name, NameOK: true,
				NamePresent: true, Args: operands, Pos: call.Loc,
			})
		}
		facts.recordSpawn(argAt(words, 0), operands)
	}
	// A code-execution sink as the spawned executable — an interpreter or
	// shell whose argv operands are code the analysis cannot bound — never
	// binds the interpreter's bounded KB signature: those row effects model a
	// payload the analyzer did not derive, so the call site degrades to a
	// conservative, reason-carrying ⊤ exactly like the `Bun.$` spelling of
	// the same command. bash.SinkGate is the shared sink gate — the very
	// predicate the shell dispatch consumes — so the effective program is
	// resolved identically (basename for a path-qualified spelling, env
	// peeling for an env-wrapped one), the bounded exceptions match (the
	// sink's package-manager forms `bun add …`/`python -m pip …` and the
	// direct Bun CLI spellings the binder's own dispatch owns), and their
	// stateful startup conditions read this program's facts (jsSpawnFacts): a
	// module-shadowing write, a PYTHON* startup variable or an unknown
	// working directory refuses the package-manager exception exactly as the
	// bash spelling's interpreter state does. The gate runs before the
	// unknown-command path so a sink name the binder has no row for at all
	// (bash: a sink, not a knowledge-base command) degrades as the sink it
	// is. The child's bounded effects still merge beside the ⊤, like the
	// bash payload walk.
	sink := r.Reason == "" && bash.SinkGate(argAt(words, 0), argValues(operands), jsSpawnCallState{facts: facts, assigns: assignWords(operands, form.Assigns)})
	if sink {
		r.Reason = "spawn command is a code-execution sink"
	}
	if child == nil || child.Resolution.Kind == bind.ResolveUnknown {
		if !sink {
			// An executable the binder cannot resolve at all is an unknown
			// spawned process, so the JS model's own ProcSpawn effect widens
			// to ⊤. A gate-refused sink keeps its specific spawn targets: the
			// spawned binary is known, only its payload is not.
			for i := range b.Effects {
				if b.Effects[i].Kind == engine.KindProcSpawn {
					b.Effects[i].Target = engine.ScopeTop()
					b.Derivations[i].Effect = b.Effects[i]
				}
			}
			if r.Reason == "" {
				r.Reason = "unknown spawn command"
			}
		}
		return
	}
	if r.Reason == "" && (record || len(call.Args) > 1) {
		r.Reason = "spawn options are not modelled by command binding"
	}
	if r.Reason == "" && child.Conservative {
		r.Reason = "conservative spawn command binding"
	}
	b.Effects = append(b.Effects, child.Effects...)
	b.Derivations = append(b.Derivations, child.Derivations...)
	b.Destructive = append(b.Destructive, child.Destructive...)
	b.Destructiveness = b.Destructiveness.Join(child.Destructiveness)
	b.Notes = append(b.Notes, child.Notes...)
	r.Effects, r.Derivations = b.Effects, b.Derivations
}

// argAt returns the i-th word's value, "" when the word list is shorter.
func argAt(words []bind.Arg, i int) string {
	if i < len(words) {
		return words[i].Value
	}
	return ""
}

// argValues returns the operand words' values.
func argValues(words []bind.Arg) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w.Value
	}
	return out
}

// assignWords returns the values of the indexed operand words.
func assignWords(operands []bind.Arg, indexes []int) []string {
	if len(indexes) == 0 {
		return nil
	}
	out := make([]string, 0, len(indexes))
	for _, i := range indexes {
		out = append(out, operands[i].Value)
	}
	return out
}

// envAssigns lowers env's NAME=value operand words to the binder's
// environment assignments, so the peeled spawn binds them through the same
// channel the shell frontend's env wrapper uses (envAssignEffects: the write
// plus any exec-channel effect the variable name carries).
func envAssigns(operands []bind.Arg, indexes []int, pos engine.SourceLoc) []bind.EnvAssign {
	if len(indexes) == 0 {
		return nil
	}
	out := make([]bind.EnvAssign, 0, len(indexes))
	for _, i := range indexes {
		eq := strings.IndexByte(operands[i].Value, '=')
		if eq <= 0 {
			continue // ParseEnvExec already validated the NAME=value shape.
		}
		out = append(out, bind.EnvAssign{
			Name:  operands[i].Value[:eq],
			Value: bind.Arg{Value: operands[i].Value[eq+1:], Literal: operands[i].Literal, Taint: operands[i].Taint, Pos: pos},
			Via:   "env",
			Pos:   pos,
		})
	}
	return out
}

// bunShellMethod requires the original receiver even for an extracted builtin.
// text consumes it; quiet and nothrow configure the same promise without
// executing the payload again.
func bunShellMethod(c js.Call) js.Resolution {
	if !c.Receiver.IsShellPromise() {
		return js.Resolution{}
	}
	switch c.Export {
	case "quiet", "nothrow", "text":
		if c.Kind == "property" {
			return js.Resolution{Handled: true, Value: js.BuiltinValue("ShellPromise", c.Export)}
		}
		if c.Module == "ShellPromise" && c.Kind == "" && !c.Tagged && len(c.Args) == 0 {
			v := c.Receiver
			if c.Export == "text" {
				v = js.PromiseValue(js.Value{Taint: v.Taint})
			}
			return js.Resolution{Handled: true, Value: v, MayThrow: true}
		}
	}
	return js.Resolution{}
}

// composeBunShell augments the binder's CodeExec, never replaces it. The
// synthetic source is only parsed, never run. One single-quoted operand
// enters Bash's existing child-shell path at depth one, including its shared
// payload depth checks and mode propagation. Never use the lossy projection.
// The child is analysed as a composed child program (bash.ExecChild): its own
// statements and effect fold, with the JS program's observed effects and prior
// spawn invocations visible to the stateful gate conditions — the payload runs
// in the same working directory after the program's own writes, so a
// module-shadowing write refuses the package-manager exception here exactly
// like it does for the Bun.spawn spelling. The child's executed command log
// is recorded back into the spawn facts (recordChildCmds), so an extraction
// composed through a child shell (a Bun.$ tar -xf …) is a prior fact for a
// later spawn's or a later composed child's gate, exactly like the
// `Bun.spawn(["tar",…])` and bash spellings of the same extraction.
func (a *Analyzer) composeBunShell(c js.Call, bound *bind.JSResult, facts *jsSpawnFacts) *Report {
	r := &bound.Resolution
	if !c.Tagged || bound.Binding.Resolution.Name != "bun.$" || !r.Handled || r.Reason != "" || len(c.Args) != 1 {
		return nil
	}
	arg := c.Args[0]
	text, known := arg.String()
	if !known || arg.Symbolic() || strings.ContainsRune(text, 0) {
		r.Reason = "unknown Bun shell command"
		return nil
	}
	// Reserve work for each fresh interpreter even on tiny repeated tags,
	// plus the exact encoded byte count before allocating the quoted source.
	const setupWork = 1024
	c.Charge(setupWork + len("bash -c ''") + len(text) + 3*strings.Count(text, "'"))
	src := "bash -c '" + strings.ReplaceAll(text, "'", `'\''`) + "'"
	var priorEffs []engine.Effect
	var priorCmds []*bash.Command
	if facts != nil {
		priorEffs, priorCmds = facts.effects, facts.spawns
	}
	child, childCmds := a.analyzeBashChild(VariantBash, LangBash, src, c.Loc.File, nil, priorEffs, priorCmds)
	// The composed child's executed commands become prior spawn facts for a
	// later invocation's sink gate: a composed extraction (tar -xf …) places
	// module-shadowing files into the working directory exactly as the
	// `Bun.spawn(["tar",…])` and bash spellings do, so the composed
	// child→later-gate channel must not be a hole between them.
	facts.recordChildCmds(childCmds)
	c.Charge(child.Commands + len(child.Effects) + len(child.Destructive) + len(child.Notes))
	// The promise settles to the command's standard output, so its value
	// carries the child's read provenance — everything the composed command
	// read, with the secret label attached when a read names a credential
	// location (readProvenance, the same fold the remote-write rule applies)
	// — joined with the template's own taint. bunShellMethod's `.text()`
	// settles the promise to that taint, so `await Bun.$`cat ~/.ssh/id_rsa`.text()`
	// yields a secret-tainted value exactly like `$(cat ~/.ssh/id_rsa)`, and a
	// write of it taints the destination like `cat x > dst` does.
	r.Value = js.ShellPromiseValue(js.Value{Taint: arg.Taint.Join(readProvenance(child.Effects))})
	for _, eff := range child.Effects {
		eff.Taint = eff.Taint.Join(arg.Taint)
		r.Effects = append(r.Effects, eff)
		r.Derivations = append(r.Derivations, engine.Derivation{Effect: eff, Atoms: []engine.Atom{{Kind: engine.AtomCommand, Text: "bun.$", Loc: &c.Loc}}})
	}
	if (child.Top || child.Conservative) && !hasCanonicalTop(child.Effects) {
		r.Reason = "incomplete Bun shell command analysis"
	}
	bound.Binding.Destructiveness = bound.Binding.Destructiveness.Join(child.Destructiveness)
	bound.Binding.Notes = append(bound.Binding.Notes, child.Notes...)
	return child
}
