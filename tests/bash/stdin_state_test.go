package bash_test

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
	bash "github.com/v0lka/flowsh/front/bash"
)

func TestStdinWalkUsesExternalShellState(t *testing.T) {
	r := newResolver(t)
	hasRead := func(res *bash.ExecResult, path string) bool {
		for _, e := range res.Effects {
			if e.Kind == engine.KindFSRead && !e.Target.IsTop() && e.Target.Contains(path) {
				return true
			}
		}
		return false
	}
	// These strings are only inputs to the analyzer; no shell is launched.
	local := bash.ExecBash(`local_path=/tmp/from-local
bash <<'EOF'
cat "$local_path"
EOF
`, r)
	if hasRead(local, "/tmp/from-local") || !local.Conservative || !local.HasTop() {
		t.Errorf("the local path must not resolve in the child; effects=%v", effectKeys(local))
	}

	src := `export EXPORTED_PATH=/tmp/from-export
mark_func() { cat /tmp/from-parent-function; }
shopt -s expand_aliases
alias mark_alias='cat /tmp/from-parent-alias'
LAUNCH_PATH=/tmp/from-launch bash <<'EOF'
cat "$EXPORTED_PATH"
cat "$LAUNCH_PATH"
mark_func
mark_alias
mark_func() { cat /tmp/from-child-function; }
mark_func
EOF
`
	res := bash.ExecBash(src, r)
	for _, path := range []string{"/tmp/from-export", "/tmp/from-launch", "/tmp/from-child-function"} {
		if !hasRead(res, path) {
			t.Errorf("missing read of %s; effects=%v", path, effectKeys(res))
		}
	}
	for _, path := range []string{"/tmp/from-parent-alias", "/tmp/from-parent-function"} {
		if hasRead(res, path) {
			t.Errorf("child must not inherit the parent binding for %s; effects=%v", path, effectKeys(res))
		}
	}
	if !res.Conservative || !res.HasTop() {
		t.Error("the stdin execution sink must remain conservative")
	}
	res = bash.ExecBash(src+"mark_func\n", r)
	if !hasRead(res, "/tmp/from-parent-function") {
		t.Errorf("the child redefinition must not escape to the parent; effects=%v", effectKeys(res))
	}

	res = bash.ExecBash(`for item in one; do
  bash <<'EOF'
break
cat /tmp/from-child
EOF
  break
  cat /tmp/unreachable
 done
`, r)
	if !hasRead(res, "/tmp/from-child") || hasRead(res, "/tmp/unreachable") {
		t.Errorf("loop control must stay in its own shell; effects=%v", effectKeys(res))
	}
}
