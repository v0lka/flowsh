package ps_test

// Support helpers shared by the ps pin suites: parse/lower the source
// through the public entry points and inspect the resulting effects.

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/ps"
	"github.com/v0lka/flowsh/internal/testutil"
)

// parseTolerant parses src under the production budget, tolerating a
// host-load parse-budget trip (ADR-0019, ADR-0022): a ⊤ whose reason names the
// budget is re-parsed sequentially, and the first parse that does not trip is
// the result. A concrete result is never second-guessed; a ⊤ carrying any other
// reason is returned immediately. Only a host that trips the budget on every
// sequential attempt — it cannot give even a ~30 ms parse 250 ms of CPU — skips
// the assertion, because the parse result is unmeasurable there.
func parseTolerant(t *testing.T, name, src string) *ps.Program {
	t.Helper()
	var p *ps.Program
	top, reason, calls := testutil.RetryParseBudget(func() (bool, string) {
		p = ps.Parse(name, src)
		return p.Top, p.Reason
	})
	if testutil.ParseBudgetTop(top, reason) {
		t.Skipf("%s: the PowerShell parse budget expired on all %d sequential attempts (%s): this host cannot give the source its parse budget, so the parse result is unmeasurable here",
			name, calls, reason)
	}
	if calls > 1 {
		t.Logf("%s: the parse budget expired on a loaded host; sequential attempt %d parsed the source", name, calls)
	}
	return p
}

func parseOK(t *testing.T, src string) *ps.Program {
	t.Helper()
	p := parseTolerant(t, "t", src)
	if p.Top {
		t.Fatalf("Parse(%q) unexpectedly top: %s", src, p.Reason)
	}
	return p
}

func lowerOK(t *testing.T, src string) *ps.Result {
	t.Helper()
	return ps.Lower(parseOK(t, src))
}

// effectsOfKind returns the effects of r with the given kind.
func effectsOfKind(r *ps.Result, k engine.EffectKind) []engine.Effect {
	var out []engine.Effect
	for _, e := range r.Effects {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

func hasKind(r *ps.Result, k engine.EffectKind) bool { return len(effectsOfKind(r, k)) > 0 }

// targetHas reports whether any effect of kind k targets the given string.
func targetHas(r *ps.Result, k engine.EffectKind, want string) bool {
	for _, e := range effectsOfKind(r, k) {
		if e.Target.Contains(want) {
			return true
		}
	}
	return false
}

// targetHasExact reports whether any effect of kind k targets exactly want,
// ignoring the ⊤ scope. Target.Contains is true for ⊤, so a plain Contains
// assertion is satisfied by an unrelated ⊤ effect of the same kind and cannot
// fail; this helper can (⊤ is not a match).
func targetHasExact(r *ps.Result, k engine.EffectKind, want string) bool {
	for _, e := range effectsOfKind(r, k) {
		if e.Target.IsTop() {
			continue
		}
		for _, t := range e.Target.Targets() {
			if t == want {
				return true
			}
		}
	}
	return false
}

// targetContainsRaw reports whether any effect of kind k carries a target
// containing sub, ⊤ excluded: it is the "no fabricated pseudo-literal target"
// assertion.
func targetContainsRaw(r *ps.Result, k engine.EffectKind, sub string) bool {
	for _, e := range effectsOfKind(r, k) {
		if e.Target.IsTop() {
			continue
		}
		for _, t := range e.Target.Targets() {
			if strings.Contains(t, sub) {
				return true
			}
		}
	}
	return false
}

func notesContain(r *ps.Result, sub string) bool {
	for _, n := range r.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func firstAssign(t *testing.T, src string) *ps.Assign {
	t.Helper()
	p := parseOK(t, src)
	for _, s := range p.Stmts {
		if s.Kind == ps.KindAssignment && s.Assign != nil {
			return s.Assign
		}
	}
	t.Fatalf("no assignment statement in %q", src)
	return nil
}
