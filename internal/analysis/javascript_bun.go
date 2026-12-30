package analysis

import (
	"strings"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/js"
)

// bindBunSpawn enriches one JS call site without interpreting argv as shell text.
func (a *Analyzer) bindBunSpawn(call js.Call, out *bind.JSResult) {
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
	var child *bind.Result
	if len(words) > 0 && words[0].Value != "" {
		child = a.binder.Bind(&bind.Call{
			Style: bind.StyleBash, Name: words[0].Value, NameOK: true,
			NamePresent: true, Args: words[1:], Pos: call.Loc,
		})
	}
	if child == nil || child.Resolution.Kind == bind.ResolveUnknown {
		for i := range b.Effects {
			if b.Effects[i].Kind == engine.KindProcSpawn {
				b.Effects[i].Target = engine.ScopeTop()
				b.Derivations[i].Effect = b.Effects[i]
			}
		}
		if r.Reason == "" {
			r.Reason = "unknown spawn command"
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
func (a *Analyzer) composeBunShell(c js.Call, bound *bind.JSResult) *Report {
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
	child := a.analyzeBash(VariantBash, LangBash, src, c.Loc.File, nil)
	c.Charge(child.Commands + len(child.Effects) + len(child.Destructive) + len(child.Notes))
	r.Value = js.ShellPromiseValue(js.Value{Taint: arg.Taint})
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
