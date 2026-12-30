package bind

import (
	"strings"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/js"
	"github.com/v0lka/flowsh/kb"
)

// emitJS is the sole effect/derivation creation site for JS. Destination
// arguments are explicit, so even single-label hosts use the lenient tier.
func (out *JSResult) emitJS(call js.Call, model *kb.JSCall, kind engine.EffectKind, index int, value js.Value, target engine.Scope, taint engine.Taint) {
	if kind == engine.KindNetEgress {
		filtered, keep := engine.FilterEgressTargets(target, true)
		if !keep {
			out.Resolution.Reason = "unsupported JavaScript network destination"
			return
		}
		target = filtered
	}
	effect := kb.Effect{Kind: kind, Mode: engine.ModeDirect}.EngineEffect(target, taint, engine.CertaintyCertain)
	loc := call.Loc
	if index >= 0 && index < len(call.ArgLocs) {
		loc = call.ArgLocs[index]
	}
	atoms := []engine.Atom{{Kind: engine.AtomCommand, Text: model.Module + "." + model.Export, Loc: &call.Loc}, {Kind: engine.AtomLiteral, Text: jsEvidence(value), Loc: &loc}}
	out.Binding.Effects = append(out.Binding.Effects, effect)
	out.Binding.Derivations = append(out.Binding.Derivations, engine.Derivation{Effect: effect, Atoms: atoms, Rules: []string{"js.kb." + model.Operation}})
}

func jsTarget(v js.Value) engine.Scope {
	if text, ok := v.String(); ok && !v.Symbolic() && text != "" && !strings.ContainsRune(text, 0) {
		return engine.ScopeOf(text)
	}
	return engine.ScopeTop()
}

func bindJSValue(call js.Call, model *kb.JSCall) JSResult {
	var out JSResult
	out.Resolution.Handled = true
	out.Binding.Resolution = Resolution{Invoked: call.Callee, Kind: ResolveBuiltin, Name: model.Module + "." + model.Export}
	key := js.StringValue(call.Export)
	target := jsTarget(key)
	if target.IsTop() {
		out.Resolution.Reason = "unknown JavaScript property key"
	}
	for _, e := range model.Effects {
		taint := call.Receiver.Taint
		switch e.Kind {
		case engine.KindStdio:
			out.Resolution.Value = js.FileRefValue(key, true)
		case engine.KindEnvRead:
			taint = taint.Join(engine.TaintOf(engine.TaintEnv))
			if target.IsTop() || engine.SecretEnvName(call.Export) {
				taint = taint.Join(engine.TaintOf(engine.TaintSecret))
			}
			out.Resolution.Value.Taint = taint
		case engine.KindEnvWrite:
			taint = taint.Join(jsArg(call.Args, 0).Taint)
			out.Resolution.Reason = "JavaScript environment mutation is unmodelled"
		}
		out.emitJS(call, model, e.Kind, e.Arg, key, target, taint)
	}
	return out.finishJS(model)
}

func (out *JSResult) lowerBun(call js.Call, model *kb.JSCall, ctx JSContext) {
	args := call.Args
	first := jsArg(args, 0)
	options := js.UndefinedValue()
	if model.Options >= 0 && model.Options < len(args) {
		options = args[model.Options]
	}
	cmdRecord := false
	if model.Operation == "spawn" {
		if cmd, ok := first.Property("cmd"); ok {
			cmdRecord = true
			options, first = first, cmd
			if len(args) != 1 {
				out.Resolution.Reason = "unsupported spawn options overload"
			}
		}
		argv, ok := first.Elements()
		if !ok || len(argv) == 0 {
			out.Resolution.Reason = "expected a nonempty spawn argv"
		}
		command := jsArg(argv, 0)
		command.Taint = command.Taint.Join(first.Taint).Join(options.Taint)
		for _, arg := range argv {
			text, known := arg.String()
			if call.Charge != nil && cmdRecord {
				call.Charge(1 + len(text))
			}
			if !known || arg.Symbolic() || strings.ContainsRune(text, 0) {
				out.Resolution.Reason = "unknown spawn argument"
			}
		}
		first = command
	}
	valid := jsBunOptions(options, model, cmdRecord)
	if !valid {
		out.Resolution.Reason = "unknown or unsupported Bun options"
	}
	switch model.Operation {
	case "filesystem":
		out.bunFile(call, model, ctx)
		return
	case "connect", "listen":
		first = jsOption(options, "hostname")
	case "ffi":
		if model.Export == "dlsym" {
			out.Resolution.Reason = "unverified bun:ffi.dlsym export"
		} else if _, ok := jsArg(args, 1).Keys(); !ok {
			out.Resolution.Reason = "unsupported FFI symbol table"
		}
	case "sqlite":
		if path, ok := first.String(); ok && !first.Symbolic() && (path == ":memory:" || path == "") {
			return
		}
	}
	readonly, _ := jsOption(options, "readonly").Boolean()
	for _, e := range model.Effects {
		value := first
		if e.Arg != 0 {
			value = jsArg(args, e.Arg)
		}
		if e.Target == "path" {
			if model.Operation == "sqlite" && valid && readonly && e.Kind == engine.KindFSWrite && len(args) == 2 {
				continue
			}
			out.bunPath(call, model, ctx, e.Kind, e.Arg, value, engine.TaintBottom())
			continue
		}
		target := jsTarget(value)
		if target.IsTop() {
			out.Resolution.Reason = "unknown Bun " + model.Operation + " target"
		}
		out.emitJS(call, model, e.Kind, e.Arg, value, target, value.Taint)
	}
}

func (out *JSResult) bunFile(call js.Call, model *kb.JSCall, ctx JSContext) {
	switch model.Return {
	case "fileref":
		path := jsArg(call.Args, 0)
		if jsTarget(path).IsTop() {
			out.Resolution.Reason = "unknown Bun file path"
		}
		out.Resolution.Value = js.FileRefValue(path, false)
		return
	case "content":
		out.Resolution.Value = js.ContentValue()
	case "boolean":
		out.Resolution.Value = js.UnknownBoolean()
	}
	source := engine.TaintBottom()
	if model.DataArg >= 0 {
		data := jsArg(call.Args, model.DataArg)
		source = data.Taint
		switch data.Kind() {
		case "fileref":
			source = out.bunPath(call, model, ctx, engine.KindFSRead, model.DataArg, data, source)
		case "string", "content":
		default:
			out.Resolution.Reason = "unsupported Bun write data"
		}
	}
	for _, e := range model.Effects {
		v := jsArg(call.Args, e.Arg)
		if e.Target == "receiver" {
			v = call.Receiver
			if v.Kind() != "fileref" {
				v = js.Value{}
			}
		}
		out.bunPath(call, model, ctx, e.Kind, e.Arg, v, source)
	}
}

func (out *JSResult) bunPath(call js.Call, model *kb.JSCall, ctx JSContext, kind engine.EffectKind, index int, v js.Value, source engine.Taint) engine.Taint {
	stream := false
	if model.Operation == "filesystem" && v.Kind() == "fileref" {
		v, stream = v.FileRef()
		if call.Charge != nil {
			call.Charge(len(ctx.Home))
		}
	}
	target := jsPathScope(v, ctx)
	if target.IsTop() {
		out.Resolution.Reason = "unknown Bun filesystem path or receiver"
	}
	taint := v.Taint
	if kind == engine.KindFSRead {
		if stream {
			// Standard-stream content arrives from outside the program —
			// the process's own input channel — so reading it yields
			// untrusted data, the provenance the bash read builtin gives the
			// variable it fills from the same channel. A stream source in
			// write then taints the destination like any other untrusted
			// source.
			taint = taint.Join(engine.TaintOf(engine.TaintUntrusted))
		} else {
			taint = jsReadTaint(taint, target)
		}
		out.Resolution.Value.Taint = out.Resolution.Value.Taint.Join(taint)
	} else if kind == engine.KindFSWrite {
		taint = taint.Join(source)
	}
	if stream {
		kind = engine.KindStdio
	}
	out.emitJS(call, model, kind, index, v, target, taint)
	return taint
}
