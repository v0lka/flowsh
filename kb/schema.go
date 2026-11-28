// Package kb holds the effect knowledge base: a hand-verified dataset mapping
// command-line parameters to the effects they contribute, together with a
// dedicated destructive-flags table.
//
// The dataset is authored as YAML under kb/data/*.yaml, compiled into the
// binary with go:embed, and parsed at start-up without touching the filesystem.
// The document schema is frozen and versioned: every data file declares a
// `version`, and the loader refuses to load an unknown one.
//
// Dependency direction: kb lowers into the frozen core (package engine); the
// core never imports kb.
package kb

import (
	"errors"
	"fmt"
	"strings"

	"github.com/v0lka/flowsh/engine"
)

// SchemaVersion is the version of the knowledge-base document schema. Every
// data file must declare exactly this value in its top-level `version` field;
// the loader rejects missing or unknown versions with an explicit error.
//
// v2 added the per-parameter `fileRef` marker (the `@file` convention); a v1
// document cannot express it, so the schema version was bumped rather than
// extended in place. v3 adds the per-parameter `also` list of secondary
// effects (the same token contributes two independent effects, e.g. a package
// manager's install both reaches a registry and rewrites the local store); a
// v2 reader would reject the key, so the version is bumped again. v4 adds
// the JS-only `jsModules`/`jsCalls` sections, allowed only in v4 documents.
const SchemaVersion = "effect-kb/v4"

// KnownVersions lists every schema version the loader accepts. Keeping this an
// explicit list (rather than an inline string comparison) makes version
// handling a checked decision that can be extended without a schema break.
var KnownVersions = []string{"effect-kb/v2", "effect-kb/v3", SchemaVersion}

// Known reports whether v is an accepted schema version.
func Known(v string) bool {
	for _, k := range KnownVersions {
		if k == v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Dialect
// ---------------------------------------------------------------------------

// Dialect names the implementation family (the command tradition) a command's
// parameter set is documented against. A command belongs to exactly one family.
type Dialect string

const (
	DialectPOSIX     Dialect = "posix"      // POSIX.1-2017 utilities
	DialectGNU       Dialect = "gnu"        // GNU coreutils/extensions
	DialectBSD       Dialect = "bsd"        // BSD/macOS variants
	DialectUtilLinux Dialect = "util-linux" // util-linux
	DialectFindutils Dialect = "findutils"  // GNU findutils
	DialectTar       Dialect = "tar"        // GNU tar / bsdtar
	DialectNetTools  Dialect = "net-tools"  // net-tools (ifconfig, route, …)
	DialectCurl      Dialect = "curl"
	DialectWget      Dialect = "wget"
	DialectNetcat    Dialect = "netcat" // nc
	DialectOpenSSH   Dialect = "openssh"
	DialectRsync     Dialect = "rsync"
	DialectGit       Dialect = "git"
	DialectPkgmgr    Dialect = "pkgmgr"   // distribution package managers
	DialectBuild     Dialect = "build"    // compilers, linkers, build systems
	DialectProcps    Dialect = "procps"   // procps-ng process/system utilities
	DialectSystemd   Dialect = "systemd"  // systemd services and journal
	DialectArchive   Dialect = "archive"  // archive and compression tools
	DialectSecurity  Dialect = "security" // users, permissions, audit, crypto
	DialectVCS       Dialect = "vcs"      // version-control clients
	DialectBuiltin   Dialect = "builtin"  // shell builtins
)

// Dialects is every valid dialect, in canonical order.
var Dialects = []Dialect{
	DialectPOSIX, DialectGNU, DialectBSD, DialectUtilLinux, DialectFindutils,
	DialectTar, DialectNetTools, DialectCurl, DialectWget, DialectNetcat,
	DialectOpenSSH, DialectRsync, DialectGit,
	DialectPkgmgr, DialectBuild, DialectProcps, DialectSystemd,
	DialectArchive, DialectSecurity, DialectVCS,
	DialectBuiltin,
}

var dialectSet = setOf(Dialects)

// Valid reports whether d is a defined dialect.
func (d Dialect) Valid() bool { _, ok := dialectSet[d]; return ok }

// ---------------------------------------------------------------------------
// ParamKind
// ---------------------------------------------------------------------------

// ParamKind classifies how a parameter is written on the command line.
type ParamKind string

const (
	// ParamFlag is a boolean switch, e.g. `-r`, `--recursive`, `-delete`.
	ParamFlag ParamKind = "flag"
	// ParamOption is a parameter that takes a value, e.g. `-o FILE`,
	// `--output=FILE`, `-m 0755`.
	ParamOption ParamKind = "option"
	// ParamPositional is a positional operand, e.g. `rm FILE`, `cp SRC DEST`.
	ParamPositional ParamKind = "positional"
	// ParamAssign is a key=value operand, e.g. `dd of=FILE`, `if=FILE`.
	ParamAssign ParamKind = "assign"
	// ParamSelf is an intrinsic parameter: an effect the command contributes by
	// the mere fact of being invoked, with no token on the command line to bind
	// it to. Its spec is a bare name (conventionally the command's own name) and
	// its effect is sourced from the command itself (valueFrom: self), so a
	// command whose only other parameters are flags still contributes a concrete
	// "this command ran" effect instead of an empty, non-conservative report.
	ParamSelf ParamKind = "self"
)

// ParamKinds is every valid parameter kind, in canonical order.
var ParamKinds = []ParamKind{ParamFlag, ParamOption, ParamPositional, ParamAssign, ParamSelf}

var paramKindSet = setOf(ParamKinds)

// Valid reports whether k is a defined parameter kind.
func (k ParamKind) Valid() bool { _, ok := paramKindSet[k]; return ok }

// ---------------------------------------------------------------------------
// ValueSource
// ---------------------------------------------------------------------------

// ValueSource names where the value an effect acts on comes from. It is the
// KB's answer to "effect on what?": the analysed command supplies the argument
// slice, the loader matches a parameter, and the source says which token of the
// invocation becomes the effect's target.
type ValueSource string

const (
	ValueArgs      ValueSource = "args"      // positional arguments of the invocation
	ValueFlagValue ValueSource = "flagValue" // the value attached to the matched flag/option
	ValueStdin     ValueSource = "stdin"     // standard input
	ValueEnv       ValueSource = "env"       // the process environment
	ValueCwd       ValueSource = "cwd"       // the current working directory
	ValueSelf      ValueSource = "self"      // the command's own binary/image
	ValueLiteral   ValueSource = "literal"   // a literal encoded in the flag value
	ValueMatched   ValueSource = "matched"   // the positional word matched by value (a subcommand alias)
)

// ValueSources is every valid value source, in canonical order.
var ValueSources = []ValueSource{
	ValueArgs, ValueFlagValue, ValueStdin, ValueEnv, ValueCwd, ValueSelf, ValueLiteral, ValueMatched,
}

var valueSourceSet = setOf(ValueSources)

// Valid reports whether v is a defined value source.
func (v ValueSource) Valid() bool { _, ok := valueSourceSet[v]; return ok }

// ---------------------------------------------------------------------------
// Effect
// ---------------------------------------------------------------------------

// Effect is the effect a single parameter contributes. It reuses the core's
// closed EffectKind/EffectMode sets and adds the KB-specific value source that
// says which part of the invocation the effect acts on.
type Effect struct {
	Kind      engine.EffectKind `yaml:"kind" json:"kind"`
	Mode      engine.EffectMode `yaml:"mode" json:"mode"`
	ValueFrom ValueSource       `yaml:"valueFrom" json:"valueFrom"`

	// FileRef marks a parameter whose value follows the `@file` convention:
	// a value of the form `@path` names a file whose *content* the command
	// consumes (and `@-` names standard input). It is meaningful only for an
	// option whose value is read from the flag itself (valueFrom: flagValue);
	// the analysis then reads that content as an additional filesystem read and
	// carries its provenance into the parameter's own effect.
	FileRef bool `yaml:"fileRef,omitempty" json:"fileRef,omitempty"`
}

// Validate reports whether the effect is well-formed and expressed in terms the
// core understands.
func (e Effect) Validate() error {
	if !e.Kind.Valid() {
		return fmt.Errorf("invalid effect kind %q", string(e.Kind))
	}
	if !e.Mode.Valid() {
		return fmt.Errorf("invalid effect mode %q", string(e.Mode))
	}
	if !e.ValueFrom.Valid() {
		return fmt.Errorf("invalid valueFrom %q", string(e.ValueFrom))
	}
	if e.FileRef && e.ValueFrom != ValueFlagValue {
		return fmt.Errorf("fileRef requires valueFrom %q, got %q", string(ValueFlagValue), string(e.ValueFrom))
	}
	return nil
}

// EngineEffect lowers the KB effect into a core engine.Effect. The KB supplies
// kind and mode (and a conservative default for reversibility); the analysis
// supplies the concrete target scope, taint and certainty.
func (e Effect) EngineEffect(target engine.Scope, taint engine.Taint, c engine.Certainty) engine.Effect {
	return engine.Effect{
		Kind:       e.Kind,
		Mode:       e.Mode,
		Target:     target,
		Taint:      taint,
		Certainty:  c,
		Reversible: DefaultReversible(e.Kind),
	}
}

// DefaultReversible reports whether effects of kind k are reversible by
// default. Read-only and advisory effects are; anything that mutates state is
// conservatively treated as not reversible.
func DefaultReversible(k engine.EffectKind) bool {
	switch k {
	case engine.KindFSRead, engine.KindEnvRead, engine.KindNetIngress,
		engine.KindNetEgress, engine.KindStdio, engine.KindCredAccess:
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// Param / Command
// ---------------------------------------------------------------------------

// Param is one parameter of a command and the effect it contributes.
type Param struct {
	// Spec is the parameter as written in the dataset: a flag (`-r`), an
	// option (`-o`), a positional operand (`FILE`), or an assignment (`of=`).
	Spec string `yaml:"spec" json:"spec"`
	// Kind classifies the parameter's surface syntax.
	Kind ParamKind `yaml:"kind" json:"kind"`
	// Effect is the primary effect this parameter contributes.
	Effect Effect `yaml:"effect" json:"effect"`
	// Also lists secondary effects the same parameter contributes. A single
	// token often carries two independent effects that a closed, single-effect
	// field cannot express: a package manager's `install`/`add`/`update`
	// subcommand both reaches a registry (NetEgress) and rewrites the local
	// store or manifest (FSWrite), and a VCS `update` both fetches and rewrites
	// the working copy. Declaring only one of the two made every deny rule that
	// keys on the missing kind admit the operation (Finding 86).
	//
	// Every entry is lowered exactly like a primary effect of its own kind, so
	// the egress-target gate, the taint join and the target vocabulary apply
	// unchanged. An entry that lowers to nothing (an egress target that names no
	// address) contributes nothing, and an entry identical to the primary — or
	// to another secondary — is dropped rather than duplicated.
	Also []Effect `yaml:"also,omitempty" json:"also,omitempty"`
}

// Validate reports whether the parameter is well-formed. The spec is also
// checked against the kind so that the two cannot drift apart silently.
func (p Param) Validate() error {
	if p.Spec == "" {
		return errors.New("empty spec")
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("param %q: invalid kind %q", p.Spec, string(p.Kind))
	}
	switch p.Kind {
	case ParamFlag, ParamOption:
		if !strings.HasPrefix(p.Spec, "-") {
			return fmt.Errorf("param %q: kind %q requires a spec starting with '-'", p.Spec, string(p.Kind))
		}
	case ParamAssign:
		if !strings.HasSuffix(p.Spec, "=") {
			return fmt.Errorf("param %q: kind %q requires a spec ending with '='", p.Spec, string(p.Kind))
		}
	case ParamPositional:
		if strings.HasPrefix(p.Spec, "-") {
			return fmt.Errorf("param %q: positional spec must not start with '-'", p.Spec)
		}
	case ParamSelf:
		if strings.HasPrefix(p.Spec, "-") || strings.HasSuffix(p.Spec, "=") {
			return fmt.Errorf("param %q: kind %q requires a bare name spec (no leading '-' or trailing '=')", p.Spec, string(p.Kind))
		}
		if p.Effect.ValueFrom != ValueSelf {
			return fmt.Errorf("param %q: kind %q requires valueFrom %q, got %q", p.Spec, string(p.Kind), string(ValueSelf), string(p.Effect.ValueFrom))
		}
	}
	// An option consumes the token that follows it, so the effect's value is the
	// flag value and never the invocation's positional arguments. Rejecting the
	// contradictory combination keeps a value-less declaration (e.g. `sed -i`,
	// which takes no separate operand) from silently swallowing the next
	// operand and losing its effect.
	if p.Kind == ParamOption && p.Effect.ValueFrom == ValueArgs {
		return fmt.Errorf("param %q: kind %q takes its value from the flag, so valueFrom must be %q, not %q", p.Spec, string(p.Kind), string(ValueFlagValue), string(ValueArgs))
	}
	// `matched` names the word a positional was matched by (a subcommand alias
	// such as `npm test`, whose script is the alias itself and not an operand
	// after it); a flag or an intrinsic parameter has no such word.
	if p.Effect.ValueFrom == ValueMatched && p.Kind != ParamPositional {
		return fmt.Errorf("param %q: valueFrom %q is only valid for kind %q, got %q", p.Spec, string(ValueMatched), string(ParamPositional), string(p.Kind))
	}
	if err := p.Effect.Validate(); err != nil {
		return fmt.Errorf("param %q: effect: %w", p.Spec, err)
	}
	// A secondary effect is an ordinary effect lowered on its own, so it obeys
	// the same well-formedness rules. `self` and the option/value-source pairing
	// are properties of the parameter's surface syntax rather than of one
	// effect, so they are checked against the primary only; `fileRef` is a
	// payload-reference convention that belongs to the primary as well, and a
	// secondary entry that set it would duplicate the payload read.
	seen := make(map[engine.EffectKind]bool, len(p.Also)+1)
	seen[p.Effect.Kind] = true
	for i, e := range p.Also {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("param %q: also[%d]: %w", p.Spec, i, err)
		}
		if e.FileRef {
			return fmt.Errorf("param %q: also[%d]: fileRef belongs to the primary effect only", p.Spec, i)
		}
		if seen[e.Kind] {
			return fmt.Errorf("param %q: also[%d]: duplicate effect kind %s", p.Spec, i, string(e.Kind))
		}
		seen[e.Kind] = true
	}
	return nil
}

// Command is one command in the knowledge base.
type Command struct {
	Name    string   `yaml:"name" json:"name"`
	Dialect Dialect  `yaml:"dialect" json:"dialect"`
	Aliases []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Params  []Param  `yaml:"params" json:"params"`

	// idx indexes Params by Spec so the binder's per-token flag/option lookup
	// (Command.Param / Command.HasParam) is an O(1) map hit instead of a linear
	// scan over the parameter list. It is built once, after the parameter lists
	// are final, by KB.build. A nil idx — a Command literal that never went
	// through build, e.g. in a unit test — falls back to a linear scan, so zero
	// values stay usable.
	idx *paramIndex
}

// paramIndex maps a parameter Spec to its position in Command.Params. It is the
// precomputed form of the name/flag match the binder performs for every token of
// a command line, so growing a command's parameter list can never turn that
// match into an accidental O(tokens x params) hot path.
type paramIndex struct {
	bySpec map[string]int
	// assigns holds the ParamAssign params, in declaration order, so the
	// binder's assignment-operand match iterates only the (few) assign specs
	// instead of the command's whole parameter list.
	assigns []Param
}

// buildIndex precomputes the Spec-to-position index. On a duplicate spec the
// first occurrence wins; Validate rejects duplicates, so this tie-break only
// matters for a Command that never reached Validate.
func (c *Command) buildIndex() {
	ix := &paramIndex{bySpec: make(map[string]int, len(c.Params))}
	for i, p := range c.Params {
		if _, dup := ix.bySpec[p.Spec]; !dup {
			ix.bySpec[p.Spec] = i
		}
		if p.Kind == ParamAssign {
			ix.assigns = append(ix.assigns, p)
		}
	}
	c.idx = ix
}

// AssignParams returns the command's ParamAssign params, in declaration order.
// It returns the precomputed slice when the command is indexed (no scan, no
// allocation) and otherwise filters Params on the fly, so a hand-built Command
// literal keeps working. The binder uses it to match dd-style key=value operands
// without scanning the command's whole parameter list.
func (c Command) AssignParams() []Param {
	if c.idx != nil {
		return c.idx.assigns
	}
	var out []Param
	for _, p := range c.Params {
		if p.Kind == ParamAssign {
			out = append(out, p)
		}
	}
	return out
}

// Validate reports whether the command is well-formed.
func (c Command) Validate() error {
	if c.Name == "" {
		return errors.New("empty name")
	}
	if !c.Dialect.Valid() {
		return fmt.Errorf("%s: invalid dialect %q", c.Name, string(c.Dialect))
	}
	if len(c.Params) == 0 {
		return fmt.Errorf("%s: no params", c.Name)
	}
	seen := make(map[string]bool, len(c.Params))
	for i, p := range c.Params {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("%s: params[%d]: %w", c.Name, i, err)
		}
		if seen[p.Spec] {
			return fmt.Errorf("%s: duplicate param spec %q", c.Name, p.Spec)
		}
		seen[p.Spec] = true
	}
	return nil
}

// HasParam reports whether the command declares a parameter with the given spec.
// It is O(1) once the command has been indexed by KB.build, and falls back to a
// linear scan for an unindexed Command literal.
func (c Command) HasParam(spec string) bool {
	if c.idx != nil {
		_, ok := c.idx.bySpec[spec]
		return ok
	}
	for _, p := range c.Params {
		if p.Spec == spec {
			return true
		}
	}
	return false
}

// Param returns the parameter with the given spec, if declared. It is O(1) once
// the command has been indexed by KB.build, and falls back to a linear scan for
// an unindexed Command literal.
func (c Command) Param(spec string) (Param, bool) {
	if c.idx != nil {
		if i, ok := c.idx.bySpec[spec]; ok {
			return c.Params[i], true
		}
		return Param{}, false
	}
	for _, p := range c.Params {
		if p.Spec == spec {
			return p, true
		}
	}
	return Param{}, false
}

// ---------------------------------------------------------------------------
// Destructive table
// ---------------------------------------------------------------------------

// DestructiveClass is the severity class of a destructive parameter. The
// classes are lettered A–E and line up with the core Destructiveness lattice
// (A↔None … E↔Critical), so that a class can be folded into a report without a
// second taxonomy.
type DestructiveClass string

const (
	ClassNone     DestructiveClass = "A" // None — no lasting impact
	ClassLow      DestructiveClass = "B" // Low — reversible / read-only
	ClassMedium   DestructiveClass = "C" // Medium — recoverable with effort
	ClassHigh     DestructiveClass = "D" // High — hard to reverse
	ClassCritical DestructiveClass = "E" // Critical — irreversible / trust-breaking
)

// DestructiveClasses is every valid class, in increasing severity.
var DestructiveClasses = []DestructiveClass{ClassNone, ClassLow, ClassMedium, ClassHigh, ClassCritical}

var destructiveClassSet = setOf(DestructiveClasses)

// Valid reports whether c is a defined class.
func (c DestructiveClass) Valid() bool { _, ok := destructiveClassSet[c]; return ok }

// Severity maps the class onto the core destructiveness lattice.
func (c DestructiveClass) Severity() engine.Destructiveness {
	switch c {
	case ClassLow:
		return engine.DestructLow
	case ClassMedium:
		return engine.DestructMedium
	case ClassHigh:
		return engine.DestructHigh
	case ClassCritical:
		return engine.DestructCritical
	default:
		return engine.DestructNone
	}
}

// Destructive is one entry of the destructive-flags table: a (command, spec)
// pair that is known to be destructive, its class, and why.
type Destructive struct {
	Command string           `yaml:"command" json:"command"`
	Spec    string           `yaml:"spec" json:"spec"`
	Class   DestructiveClass `yaml:"class" json:"class"`
	// Value gates the row on a *resolved operand value* rather than on the
	// parameter alone. Some parameters are destructive only for some of their
	// values, and the table can only name a parameter: a row keyed on chmod's
	// MODE would classify every `chmod`, so the mode was left unclassed and
	// `chmod 4755 /tmp/evil` graded Medium while the same operation spelled
	// `install -m 4755` graded Critical (a destructive-row pin). The KB cannot evaluate a
	// predicate (it never sees an operand), so the binder evaluates it and
	// passes the satisfied set to the lookup; the empty value means "the
	// parameter alone is enough".
	Value  ValuePredicate `yaml:"value,omitempty" json:"value,omitempty"`
	Reason string         `yaml:"reason" json:"reason"`
}

// ValuePredicate is a resolved-operand condition a destructive row may require.
type ValuePredicate string

const (
	// ValueAlways means the row applies whenever the parameter matches.
	ValueAlways ValuePredicate = ""
	// ValueSuid means the operand sets the set-user-ID or set-group-ID bit:
	// chmod's octal special-bit digit (4755, 2755) or a symbolic +s/=s clause
	// naming u, g or all.
	ValueSuid ValuePredicate = "suid"
)

// ValuePredicates is every valid predicate, in canonical order.
var ValuePredicates = []ValuePredicate{ValueAlways, ValueSuid}

var valuePredicateSet = setOf(ValuePredicates)

// Valid reports whether v is a defined predicate.
func (v ValuePredicate) Valid() bool { _, ok := valuePredicateSet[v]; return ok }

// Validate reports whether the entry is well-formed (referential integrity
// against the command set is enforced by KB.Validate).
func (d Destructive) Validate() error {
	if d.Command == "" {
		return errors.New("empty command")
	}
	if d.Spec == "" {
		return errors.New("empty spec")
	}
	if !d.Class.Valid() {
		return fmt.Errorf("%s %s: invalid class %q", d.Command, d.Spec, string(d.Class))
	}
	if !d.Value.Valid() {
		return fmt.Errorf("%s %s: invalid value predicate %q", d.Command, d.Spec, string(d.Value))
	}
	if d.Reason == "" {
		return fmt.Errorf("%s %s: empty reason", d.Command, d.Spec)
	}
	return nil
}

// ---------------------------------------------------------------------------
// KB
// ---------------------------------------------------------------------------

// KB is a loaded knowledge base.
type KB struct {
	Version     string
	Commands    []Command     // sorted by Name
	Destructive []Destructive // sorted by (Command, Spec)
	JSModules   []JSModule
	JSCalls     []JSCall

	byName    map[string]*Command
	byDestr   map[string]*Destructive
	jsModules map[string]*JSModule
	jsCalls   map[string]*JSCall
}

// Command resolves a command by name or by any of its aliases.
func (k *KB) Command(name string) (*Command, bool) {
	c, ok := k.byName[name]
	return c, ok
}

// DestructiveFor resolves a destructive-table entry by command name/alias and
// parameter spec.
func (k *KB) DestructiveFor(command, spec string) (*Destructive, bool) {
	d, ok := k.byDestr[command+"|"+spec]
	return d, ok
}

// CommandNames returns the names of every command, in sorted order.
func (k *KB) CommandNames() []string {
	out := make([]string, len(k.Commands))
	for i := range k.Commands {
		out[i] = k.Commands[i].Name
	}
	return out
}

// Validate reports whether the knowledge base is internally consistent: a known
// schema version, every command well-formed, and every destructive entry
// referring to a declared parameter of a known command.
func (k *KB) Validate() error {
	if !Known(k.Version) {
		return fmt.Errorf("kb: unsupported schema version %q (known: %s)", k.Version, strings.Join(KnownVersions, ", "))
	}
	for i := range k.Commands {
		if err := k.Commands[i].Validate(); err != nil {
			return fmt.Errorf("kb: commands[%d]: %w", i, err)
		}
	}
	for i := range k.Destructive {
		d := &k.Destructive[i]
		if err := d.Validate(); err != nil {
			return fmt.Errorf("kb: destructive[%d]: %w", i, err)
		}
		cmd, ok := k.Command(d.Command)
		if !ok {
			return fmt.Errorf("kb: destructive[%d]: %s: unknown command", i, d.Command)
		}
		if !cmd.HasParam(d.Spec) {
			return fmt.Errorf("kb: destructive[%d]: %s: spec %q is not declared on the command", i, d.Command, d.Spec)
		}
	}
	return k.validateJS()
}

// setOf builds a membership set from a slice of comparable values.
func setOf[T comparable](xs []T) map[T]struct{} {
	m := make(map[T]struct{}, len(xs))
	for _, x := range xs {
		m[x] = struct{}{}
	}
	return m
}
