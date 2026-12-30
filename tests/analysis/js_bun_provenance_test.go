package analysis_test

import (
	"slices"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
)

// effectTaint returns the taint of the first effect of the given kind whose
// target set contains target, failing the test when none matches.
func effectTaint(t *testing.T, r *api.Report, kind engine.EffectKind, target string) engine.Taint {
	t.Helper()
	for _, e := range r.Effects {
		if e.Kind == kind && slices.Contains(e.Target.Targets(), target) {
			return e.Taint
		}
	}
	t.Fatalf("no %s effect on %q in canonical key %q", kind, target, r.Canonical.Key)
	return engine.TaintBottom()
}

// TestBunShellOutputProvenance pins the Bun shell promise's read provenance:
// the promise settles to the command's standard output, so its value carries
// everything the composed command read, with the secret label attached when a
// read names a credential location — exactly like the bash command
// substitution $(cat ~/.ssh/id_rsa) taints its result, so a write of the
// awaited text taints the destination like `cat ~/.ssh/id_rsa > /tmp/out`.
func TestBunShellOutputProvenance(t *testing.T) {
	for _, src := range []string{
		"Bun.write(Bun.file(\"/tmp/out\"), await Bun.$`cat ~/.ssh/id_rsa`.text())",
		"const s = await Bun.$`cat ~/.ssh/id_rsa`.quiet().nothrow().text(); Bun.write(Bun.file(\"/tmp/out\"), s)",
	} {
		t.Run(src, func(t *testing.T) {
			r, err := api.Analyze(api.LangJavaScript, src)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			if got := effectTaint(t, r, engine.KindFSRead, "/root/.ssh/id_rsa"); !got.Contains(engine.TaintSecret) {
				t.Errorf("Analyze(js, %q) FSRead[/root/.ssh/id_rsa] taint = %v, want it to contain %q", src, got, engine.TaintSecret)
			}
			if got := effectTaint(t, r, engine.KindFSWrite, "/tmp/out"); !got.Contains(engine.TaintSecret) {
				t.Errorf("Analyze(js, %q) FSWrite[/tmp/out] taint = %v, want it to contain %q like the bash redirect of the same read", src, got, engine.TaintSecret)
			}
		})
	}
}

// TestBunStdinProvenance pins the standard-input read provenance: stream
// content arrives from outside the program, so reading it yields untrusted
// data — the provenance the bash read builtin gives the variable it fills —
// and a write of it taints the destination like any other untrusted source.
func TestBunStdinProvenance(t *testing.T) {
	const src = "Bun.write(Bun.file(\"/tmp/out\"), await Bun.stdin.text())"
	r, err := api.Analyze(api.LangJavaScript, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := effectTaint(t, r, engine.KindStdio, "stdin"); !got.Contains(engine.TaintUntrusted) {
		t.Errorf("Analyze(js, %q) Stdio[stdin] taint = %v, want it to contain %q", src, got, engine.TaintUntrusted)
	}
	if got := effectTaint(t, r, engine.KindFSWrite, "/tmp/out"); !got.Contains(engine.TaintUntrusted) {
		t.Errorf("Analyze(js, %q) FSWrite[/tmp/out] taint = %v, want it to contain %q", src, got, engine.TaintUntrusted)
	}
	if r.Conservative || r.HasTop() {
		t.Errorf("Analyze(js, %q) conservative = %t, HasTop = %t, want a bounded stream read", src, r.Conservative, r.HasTop())
	}
}
