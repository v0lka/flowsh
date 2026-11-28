package ps_test

// Support helpers shared by the ps pin suites: parse/lower the source
// through the public entry points and inspect the resulting effects.

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/ps"
)

func parseOK(t *testing.T, src string) *ps.Program {
	t.Helper()
	p := ps.Parse("t", src)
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

// onlyKinds asserts the result has exactly the given effect kinds (order-free).
func onlyKinds(t *testing.T, r *ps.Result, kinds ...engine.EffectKind) {
	t.Helper()
	want := map[engine.EffectKind]int{}
	for _, k := range kinds {
		want[k]++
	}
	got := map[engine.EffectKind]int{}
	for _, e := range r.Effects {
		got[e.Kind]++
	}
	if len(got) != len(want) {
		t.Fatalf("effect kinds: got %v want %v (effects: %+v, notes: %v)", got, want, r.Effects, r.Notes)
	}
	for k, n := range want {
		if got[k] != n {
			t.Fatalf("effect kind %s: got %d want %d (effects: %+v, notes: %v)", k, got[k], n, r.Effects, r.Notes)
		}
	}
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
