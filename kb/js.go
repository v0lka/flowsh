package kb

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/v0lka/flowsh/engine"
)

// JSModule is an offline builtin namespace. An internal one is
// reachable only via another module's property, never via require.
type JSModule struct {
	Name       string
	Aliases    []string
	Properties map[string]string
	Constants  map[string]int64
	Internal   bool
	Env        bool // internal: env; dynamic environment property access
}

// JSCall describes a builtin export's arguments and effects.
type JSCall struct {
	Module, Export, Style, Operation, Return string
	MinArgs, MaxArgs, Options                int
	ModeArg, DataArg                         int
	OptionShape                              string
	OptionKeys                               []string
	FlagOption, FlagDefault                  string
	Effects                                  []JSEffect
	Destructive                              []JSDestructive
}

// JSEffect selects a positional argument, the receiver or an implicit target.
type JSEffect struct {
	Kind   engine.EffectKind
	Arg    int
	Target string
}

// JSDestructive classifies true or unknown boolean options.
type JSDestructive struct {
	Option string
	Class  DestructiveClass
	Reason string
}

// JSModule looks up a builtin module or alias.
func (k *KB) JSModule(name string) (*JSModule, bool) { m, ok := k.jsModules[name]; return m, ok }

// JSCall looks up a canonical module/export pair.
func (k *KB) JSCall(module, export string) (*JSCall, bool) {
	c, ok := k.jsCalls[jsCallKey(module, export)]
	return c, ok
}

func jsCallKey(module, export string) string { return module + "\x00" + export }

func (k *KB) buildJS() error {
	slices.SortFunc(k.JSModules, func(a, b JSModule) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(k.JSCalls, func(a, b JSCall) int {
		return cmp.Or(cmp.Compare(a.Module, b.Module), cmp.Compare(a.Export, b.Export))
	})
	k.jsModules = map[string]*JSModule{}
	k.jsCalls = map[string]*JSCall{}
	for i := range k.JSModules {
		m := &k.JSModules[i]
		for _, name := range append([]string{m.Name}, m.Aliases...) {
			if name == "" || k.jsModules[name] != nil {
				return fmt.Errorf("kb: empty or duplicate JS module/alias %q", name)
			}
			k.jsModules[name] = m
		}
	}
	for i := range k.JSCalls {
		c := &k.JSCalls[i]
		key := jsCallKey(c.Module, c.Export)
		if k.jsCalls[key] != nil {
			return fmt.Errorf("kb: duplicate JS call %s.%s", c.Module, c.Export)
		}
		k.jsCalls[key] = c
	}
	return nil
}

func (k *KB) validateJS() error {
	targets := map[string]bool{}
	for _, m := range k.JSModules {
		for _, target := range m.Properties {
			targets[target] = true
		}
	}
	for _, m := range k.JSModules {
		if !validJSName(m.Name) {
			return fmt.Errorf("kb: invalid JS module %q", m.Name)
		}
		if m.Internal && len(m.Aliases) > 0 {
			return fmt.Errorf("kb: internal JS module %q cannot declare aliases", m.Name)
		}
		if m.Internal && !targets[m.Name] {
			return fmt.Errorf("kb: internal JS module %q is not a module property target", m.Name)
		}
		for _, alias := range m.Aliases {
			if !validJSName(alias) {
				return fmt.Errorf("kb: invalid JS module alias %q", alias)
			}
		}
		for _, property := range slices.Sorted(maps.Keys(m.Properties)) {
			target := m.Properties[property]
			ref, ok := k.JSModule(target)
			if !validJSName(property) || !ok || ref.Name != target {
				return fmt.Errorf("kb: invalid JS module property %s.%s", m.Name, property)
			}
			if _, conflict := k.JSCall(m.Name, property); conflict {
				return fmt.Errorf("kb: conflicting JS property/export %s.%s", m.Name, property)
			}
		}
		for _, constant := range slices.Sorted(maps.Keys(m.Constants)) {
			if !validJSName(constant) {
				return fmt.Errorf("kb: invalid JS module constant %s.%s", m.Name, constant)
			}
			if value := m.Constants[constant]; value > maxJSConstant || value < -maxJSConstant {
				return fmt.Errorf("kb: JS module constant %s.%s exceeds the exact integer range", m.Name, constant)
			}
			if _, conflict := m.Properties[constant]; conflict {
				return fmt.Errorf("kb: conflicting JS constant/property %s.%s", m.Name, constant)
			}
			if _, conflict := k.JSCall(m.Name, constant); conflict {
				return fmt.Errorf("kb: conflicting JS constant/export %s.%s", m.Name, constant)
			}
		}
	}
	for _, c := range k.JSCalls {
		m, ok := k.JSModule(c.Module)
		if !ok || m.Name != c.Module || !validJSName(c.Export) {
			return fmt.Errorf("kb: invalid JS call identity %s.%s", c.Module, c.Export)
		}
		if err := c.validate(); err != nil {
			return fmt.Errorf("kb: JS %s.%s: %w", c.Module, c.Export, err)
		}
	}
	return nil
}

// maxJSConstant bounds constants to integers exact in float64.
const maxJSConstant = 1 << 53

func validJSName(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsAny(s, " \t\r\n\x00")
}

type jsOperation struct {
	styles []string
	kinds  []engine.EffectKind
	keys   []string
}

func jsOperationFor(op string) (jsOperation, bool) {
	switch op {
	case "join", "resolve", "dirname", "basename", "homedir":
		return jsOperation{styles: []string{"pure"}}, true
	case "filesystem":
		return jsOperation{
			styles: []string{"sync", "promise", "callback", "stream"},
			kinds:  []engine.EffectKind{engine.KindFSRead, engine.KindFSWrite, engine.KindFSMeta},
			keys:   []string{"encoding", "flag", "flags", "mode", "recursive", "force", "maxRetries", "retryDelay", "bigint", "throwIfNoEntry", "flush", "autoClose", "emitClose", "start", "end", "highWaterMark", "fd", "fs", "signal", "type", "createPath"},
		}, true
	case "shell":
		return jsOperation{styles: []string{"tagged", "value"}, kinds: []engine.EffectKind{engine.KindCodeExec}}, true
	case "spawn":
		return jsOperation{
			styles: []string{"sync", "promise"}, kinds: []engine.EffectKind{engine.KindProcSpawn},
			keys: []string{"cmd", "cwd", "env", "stdin", "stdout", "stderr", "stdio", "signal", "timeout", "killSignal", "onExit", "ipc", "detached", "lazy", "windowsHide", "windowsVerbatimArguments", "argv0", "maxBuffer"},
		}, true
	case "ffi":
		return jsOperation{styles: []string{"sync"}, kinds: []engine.EffectKind{engine.KindCodeExec, engine.KindFSRead}}, true
	case "listen", "connect":
		rule := jsOperation{
			styles: []string{"sync"}, kinds: []engine.EffectKind{engine.KindNetIngress},
			keys: []string{"hostname", "port", "unix", "socket", "tls", "data", "binaryType", "allowHalfOpen"},
		}
		if op == "connect" {
			rule.styles = []string{"promise", "sync"}
			rule.kinds = []engine.EffectKind{engine.KindNetEgress}
		} else {
			rule.keys = append(rule.keys, "reusePort", "exclusive", "ipv6Only", "fetch", "error", "websocket", "development", "idleTimeout", "maxRequestBodySize", "routes")
		}
		return rule, true
	case "dns":
		return jsOperation{styles: []string{"promise", "sync"}, kinds: []engine.EffectKind{engine.KindNetEgress}, keys: []string{"family", "backend", "socketType", "flags", "protocol", "port"}}, true
	case "env":
		return jsOperation{styles: []string{"value", "sync"}, kinds: []engine.EffectKind{engine.KindEnvRead, engine.KindEnvWrite}}, true
	case "stdio":
		return jsOperation{styles: []string{"value", "stream", "sync", "promise"}, kinds: []engine.EffectKind{engine.KindStdio}}, true
	case "sqlite":
		return jsOperation{styles: []string{"construct"}, kinds: []engine.EffectKind{engine.KindFSRead, engine.KindFSWrite}, keys: []string{"readonly", "readwrite", "create", "strict", "safeIntegers"}}, true
	}
	return jsOperation{}, false
}

func (c JSCall) validTarget(e JSEffect) bool {
	positional := e.Arg >= 0 && e.Arg < c.MinArgs
	switch e.Kind {
	case engine.KindFSRead, engine.KindFSWrite, engine.KindFSMeta:
		if c.Operation == "filesystem" && e.Target == "receiver" {
			return e.Arg == -1
		}
		return positional && (e.Target == "path" || (c.Operation == "filesystem" && e.Target == "prefix"))
	default:
		return (positional && e.Target == "value") || (c.MinArgs == 0 && e.Arg == -1 && e.Target == "implicit")
	}
}

func (c JSCall) validate() error {
	rule, ok := jsOperationFor(c.Operation)
	if !ok {
		return fmt.Errorf("invalid operation %q", c.Operation)
	}
	if !slices.Contains(rule.styles, c.Style) {
		return fmt.Errorf("invalid style %q for %s", c.Style, c.Operation)
	}
	if c.ModeArg < -1 || c.ModeArg >= c.MinArgs || c.DataArg < -1 || c.DataArg >= c.MinArgs {
		return fmt.Errorf("invalid mode selector")
	}
	if c.MinArgs < 0 || c.MaxArgs < c.MinArgs || c.MaxArgs > 1024 || c.Options < -1 || c.Options >= c.MaxArgs {
		return fmt.Errorf("invalid argument/option selector")
	}
	if c.Operation != "filesystem" && (c.ModeArg >= 0 || c.DataArg >= 0 || c.FlagOption != "" || len(c.Destructive) != 0) {
		return fmt.Errorf("filesystem selectors not allowed for %s", c.Operation)
	}
	if c.Return == "fileref" {
		if c.Operation != "stdio" && !(c.Operation == "filesystem" && c.Style == "sync" && c.MinArgs >= 1 && len(c.Effects) == 0) {
			return fmt.Errorf("fileref requires stdio or a lazy synchronous filesystem path")
		}
	} else if !slices.Contains([]string{"unknown", "undefined", "content", "boolean"}, c.Return) {
		return fmt.Errorf("invalid return model %q", c.Return)
	}
	if !slices.Contains([]string{"record", "encoding", "mode", "number"}, c.OptionShape) {
		return fmt.Errorf("invalid options shape %q", c.OptionShape)
	}
	if c.Options < 0 && len(c.OptionKeys) > 0 {
		return fmt.Errorf("option keys require an options selector")
	}
	keys := map[string]bool{}
	for _, key := range c.OptionKeys {
		if !slices.Contains(rule.keys, key) || keys[key] {
			return fmt.Errorf("invalid or duplicate option %q", key)
		}
		keys[key] = true
	}
	if c.FlagOption != "" && (c.Options < 0 || !keys[c.FlagOption] || c.FlagDefault == "") {
		return fmt.Errorf("invalid flag selector")
	}
	if c.FlagOption == "" && c.FlagDefault != "" {
		return fmt.Errorf("flag default requires a flag selector")
	}
	if len(rule.kinds) == 1 && len(c.Effects) != 1 {
		return fmt.Errorf("%s requires exactly one %s effect", c.Operation, rule.kinds[0])
	}
	if len(rule.kinds) == 0 && len(c.Effects) != 0 {
		return fmt.Errorf("path operation must be pure")
	}
	if len(rule.kinds) > 1 && len(c.Effects) == 0 && c.Return != "fileref" {
		return fmt.Errorf("%s operation requires effects", c.Operation)
	}
	effects := map[JSEffect]bool{}
	seen := map[engine.EffectKind]bool{}
	for _, eff := range c.Effects {
		if !slices.Contains(rule.kinds, eff.Kind) {
			return fmt.Errorf("invalid effect kind %q for %s", eff.Kind, c.Operation)
		}
		if effects[eff] || (c.Operation != "filesystem" && seen[eff.Kind]) {
			return fmt.Errorf("duplicate effect selector")
		}
		if !c.validTarget(eff) {
			return fmt.Errorf("invalid %s effect selector target=%q arg=%d", eff.Kind, eff.Target, eff.Arg)
		}
		effects[eff] = true
		seen[eff.Kind] = true
	}
	if c.Operation == "ffi" && !seen[engine.KindCodeExec] {
		return fmt.Errorf("ffi requires a CodeExec effect")
	}
	destructive := map[string]bool{}
	for _, d := range c.Destructive {
		if !keys[d.Option] || !slices.Contains([]string{"recursive", "force"}, d.Option) || !d.Class.Valid() || d.Reason == "" || destructive[d.Option] {
			return fmt.Errorf("invalid destructive predicate")
		}
		destructive[d.Option] = true
	}
	return nil
}
