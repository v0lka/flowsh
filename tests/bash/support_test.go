package bash_test

import (
	"sort"
	"testing"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
	bash "github.com/v0lka/flowsh/front/bash"
)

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
