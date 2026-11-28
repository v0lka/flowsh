package engine_test

import "github.com/v0lka/flowsh/engine"

// Unit tests for the cross-command staging rule (Finding 94).

import "testing"

// TestPathKey pins the comparison key the staging rule uses: lexical
// normalisation, plus case folding only for a Windows-shaped spelling.
func TestPathKey(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/tmp/x", "/tmp/x"},
		{"/tmp//x", "/tmp/x"},
		{"/tmp/./x", "/tmp/x"},
		{"/tmp/sub/../x", "/tmp/x"},
		{"/tmp/X", "/tmp/X"}, // POSIX is case-sensitive
		{`C:\Temp\X`, "c:/temp/x"},
		{`C:\Temp\..\X`, "c:/x"},
	}
	for _, c := range cases {
		if got := engine.PathKey(c.in); got != c.want {
			t.Errorf("PathKey(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestApplySecretStaging pins the two halves of the rule and their order.
func TestApplySecretStaging(t *testing.T) {
	read := engine.Effect{Kind: engine.KindFSRead, Target: engine.ScopeOf("/etc/shadow"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}
	write := engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/x"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}

	// A command that reads a credential and writes a file stages the file.
	staged := map[string]bool{}
	stmt := []engine.Effect{read, write}
	engine.ApplySecretStaging(stmt, staged)
	if !stmt[1].Taint.Contains(engine.TaintSecret) {
		t.Errorf("the write of a credential carries no secret label: %v", stmt[1].Taint)
	}
	if !staged[engine.PathKey("/tmp/x")] {
		t.Errorf("the staged path is not recorded: %v", staged)
	}

	// A later read of that path is a secret read.
	back := []engine.Effect{{Kind: engine.KindFSRead, Target: engine.ScopeOf("/tmp//x"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}}
	engine.ApplySecretStaging(back, staged)
	if !engine.IsSecretRead(back[0]) {
		t.Errorf("the read-back of a staged credential is not a secret source: %v", back[0].Taint)
	}

	// An archiver row that binds its operands as writes (`7z a ARCHIVE SECRET`
	// reports FSWrite over both) still handles credential material: a target
	// that names a credential location is evidence enough.
	staged = map[string]bool{}
	sevenZip := []engine.Effect{
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/x.7z", "/etc/shadow"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(sevenZip, staged)
	if !staged[engine.PathKey("/tmp/x.7z")] {
		t.Errorf("an archiver naming a credential did not stage its archive: %v", staged)
	}

	// A credential carried as data rather than read — the value came from an
	// earlier command — is staged the same way (`x=$(cat key); printf '%s' "$x"
	// > /tmp/k`): the statement's own effect carries the label.
	staged = map[string]bool{}
	carried := []engine.Effect{
		{Kind: engine.KindStdio, Target: engine.ScopeBottom(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain,
			Taint: engine.TaintOf(engine.TaintSecret, engine.TaintUntrusted)},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/k"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(carried, staged)
	if !staged[engine.PathKey("/tmp/k")] {
		t.Errorf("a credential carried as data did not stage the write: %v", staged)
	}

	// An unknown (⊤) *label* alone is not evidence of credential material: a
	// write whose provenance is unknown must not be staged, or every unknown
	// write would be relabelled. (A ⊤-tainted *read* is a different matter: the
	// analysis already treats it as a secret source — see IsSecretRead — so the
	// write derived from it is staged by step 2, exactly as the pairing rule
	// requires.)
	staged = map[string]bool{}
	unknown := []engine.Effect{
		{Kind: engine.KindEnvWrite, Target: engine.ScopeOf("Y"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain,
			Taint: engine.TaintTop()},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/k"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain,
			Taint: engine.TaintTop()},
	}
	engine.ApplySecretStaging(unknown, staged)
	if len(staged) != 0 {
		t.Errorf("an unknown label staged %v", staged)
	}

	// A directory write stages its children: `cp -r ~/.ssh /tmp/k` writes
	// /tmp/k, and a read of /tmp/k/id_rsa reads staged material.
	staged = map[string]bool{}
	apply := []engine.Effect{
		{Kind: engine.KindFSRead, Target: engine.ScopeOf("/root/.ssh"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/k"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(apply, staged)
	child := []engine.Effect{{Kind: engine.KindFSRead, Target: engine.ScopeOf("/tmp/k/id_rsa"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}}
	engine.ApplySecretStaging(child, staged)
	if !engine.IsSecretRead(child[0]) {
		t.Errorf("a read under a staged directory is not a secret source: %v", child[0].Taint)
	}

	// A generated-name prefix stages the names built from it: `split FILE
	// /tmp/x.` writes /tmp/x.aa while the model names only the prefix.
	staged = map[string]bool{}
	split := []engine.Effect{
		{Kind: engine.KindFSRead, Target: engine.ScopeOf("/etc/shadow"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/x."), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(split, staged)
	chunk := []engine.Effect{{Kind: engine.KindFSRead, Target: engine.ScopeOf("/tmp/x.aa"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}}
	engine.ApplySecretStaging(chunk, staged)
	if !engine.IsSecretRead(chunk[0]) {
		t.Errorf("a read of a generated chunk is not a secret source: %v", chunk[0].Taint)
	}

	// The prefix rule cannot leak across names: staging /tmp/x must not match a
	// read of /tmp/xyz.
	staged = map[string]bool{}
	exact := []engine.Effect{
		{Kind: engine.KindFSRead, Target: engine.ScopeOf("/etc/shadow"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/x"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(exact, staged)
	sibling := []engine.Effect{{Kind: engine.KindFSRead, Target: engine.ScopeOf("/tmp/xyz"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}}
	engine.ApplySecretStaging(sibling, staged)
	if engine.IsSecretRead(sibling[0]) {
		t.Errorf("a sibling name matched a staged path: %v", sibling[0].Taint)
	}

	// Precision: a command that reads no credential stages nothing, however
	// much it writes.
	staged = map[string]bool{}
	plain := []engine.Effect{
		{Kind: engine.KindFSRead, Target: engine.ScopeOf("/tmp/notes.txt"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/y"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(plain, staged)
	if len(staged) != 0 {
		t.Errorf("a non-credential read staged %v", staged)
	}
	if plain[1].Taint.Contains(engine.TaintSecret) {
		t.Errorf("a non-credential write is labelled secret: %v", plain[1].Taint)
	}

	// Order: the read-back consults the set as it stood before the command, so
	// a command that both reads and writes the same path does not stage its own
	// read (an archiver naming its own archive).
	staged = map[string]bool{}
	self := []engine.Effect{
		{Kind: engine.KindFSRead, Target: engine.ScopeOf("/etc/shadow", "/tmp/a.tgz"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
		{Kind: engine.KindFSWrite, Target: engine.ScopeOf("/tmp/a.tgz"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain},
	}
	engine.ApplySecretStaging(self, staged)
	// The scan itself is the /etc/shadow read, already a secret source; what
	// matters is that the write is staged for a LATER read, not that this
	// command's own read was relabelled by its own write.
	if !staged[engine.PathKey("/tmp/a.tgz")] {
		t.Errorf("the archive is not staged for a later upload: %v", staged)
	}
}
