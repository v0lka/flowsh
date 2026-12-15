// Package api_test is an EXTERNAL test package for the embedding surface. It
// imports the public api package through its module path — exactly as an
// external Go module would — and touches only exported symbols. If a symbol the
// embedding caller needs were unexported, this file would not compile.
package api_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/v0lka/flowsh/api"
)

func TestParseShellSurface(t *testing.T) {
	src := `set -e
echo "$HOME" '$literal' >| /tmp/out
cat <<'EOF'
body line
EOF
bash -c 'rm -rf /tmp/x'
`
	s, err := api.Parse(api.LangBash, src)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != api.SurfaceVersion || s.Top {
		t.Fatalf("surface header: %+v", s)
	}
	if len(s.Segments) != 4 {
		t.Fatalf("segments: got %d want 4 (%+v)", len(s.Segments), s.Segments)
	}

	echo := s.Segments[1]
	if echo.Binary != "echo" || len(echo.Fields) != 3 {
		t.Fatalf("echo segment: %+v", echo)
	}
	if echo.Fields[1].Text != "$HOME" || echo.Fields[1].Quote != api.QuoteKindDouble || !echo.Fields[1].Quoted {
		t.Errorf("double-quoted field provenance lost: %+v", echo.Fields[1])
	}
	if echo.Fields[2].Text != "$literal" || echo.Fields[2].Quote != api.QuoteKindSingle || !echo.Fields[2].LiteralDollar {
		t.Errorf("single-quoted literal dollar lost: %+v", echo.Fields[2])
	}
	if len(echo.Redirects) != 1 || echo.Redirects[0].Op != ">|" || echo.Redirects[0].Target != "/tmp/out" {
		t.Errorf("redirect op lost: %+v", echo.Redirects)
	}

	cat := s.Segments[2]
	if len(cat.Redirects) != 1 || cat.Redirects[0].Op != "<<" || cat.Redirects[0].Target != "EOF" || cat.Redirects[0].Body != "body line\n" {
		t.Errorf("heredoc body lost: %+v", cat.Redirects)
	}

	if len(s.Payloads) != 1 || s.Payloads[0].Text != "rm -rf /tmp/x" || s.Payloads[0].Via != "bash" || s.Payloads[0].Depth != 0 {
		t.Errorf("shell payload lost: %+v", s.Payloads)
	}
}

func TestParsePOSIX(t *testing.T) {
	s, err := api.Parse(api.LangPOSIX, `echo "$X" | grep x`)
	if err != nil {
		t.Fatal(err)
	}
	if s.Variant != api.VariantPOSIX || len(s.Segments) != 2 {
		t.Fatalf("posix surface: %+v", s)
	}
}

func TestParseUnsupportedLang(t *testing.T) {
	for _, lang := range []api.Lang{api.LangPowerShell, api.LangJavaScript} {
		s, err := api.Parse(lang, `anything`)
		if s != nil || !errors.Is(err, api.ErrParseUnsupportedLang) {
			t.Errorf("%s: got surface=%v err=%v", lang, s, err)
		}
	}
}

func TestParseDegradesToTop(t *testing.T) {
	s, err := api.Parse(api.LangBash, `echo "unterminated`)
	if err != nil {
		t.Fatalf("parse error must degrade to top, got %v", err)
	}
	if !s.Top || s.Reason == "" || len(s.Segments) != 0 || s.ErrPos == nil {
		t.Fatalf("top surface: %+v", s)
	}
}

func TestParseQuoteStepper(t *testing.T) {
	var q api.QuoteStepper
	if next, en, left := q.Advance(`"a"`, 0); next != 1 || en != api.QuoteNone || left != api.QuoteDouble {
		t.Fatalf("open: next=%d en=%v left=%v", next, en, left)
	}
	if q.State() != api.QuoteDouble {
		t.Fatalf("state: %v", q.State())
	}
	if !strings.Contains(string(api.QuoteKindMixed), "mixed") {
		t.Fatalf("quote kind constant: %q", api.QuoteKindMixed)
	}
}

func TestParseSurfaceV2(t *testing.T) {
	src := `FOO=1 sudo env BAR=2 bash -c 'rm -rf /tmp/x'
(x=1); (x=2)
echo $(uptime)
export A=1
env -S 'sqlite3' t.db 'DROP TABLE y'
watch -n 5 'id'
{env,} -S 'sh' -c 'npm install x'
`
	s, err := api.Parse(api.LangBash, src)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != api.SurfaceVersion || s.Top {
		t.Fatalf("surface header: %+v", s)
	}
	if api.SurfaceVersion != "parse-surface/v2" {
		t.Fatalf("SurfaceVersion: got %q want parse-surface/v2", api.SurfaceVersion)
	}
	if len(s.Segments) != 9 {
		t.Fatalf("segments: got %d want 9 (%+v)", len(s.Segments), s.Segments)
	}

	// Peeled command view, scope and top-level payload association.
	seg := s.Segments[0]
	if seg.Name != "bash" || seg.Binary != "bash" || seg.Invoked != "sudo" {
		t.Fatalf("peel: %+v", seg)
	}
	if got := texts(seg.Args); strings.Join(got, "|") != "-c|rm -rf /tmp/x" {
		t.Errorf("args: %q", got)
	}
	if got := texts(seg.Env); strings.Join(got, "|") != "FOO=1|BAR=2" {
		t.Errorf("env: %q", got)
	}
	if len(seg.Wrappers) != 2 || seg.Wrappers[0].Name != "sudo" || seg.Wrappers[1].Name != "env" {
		t.Errorf("wrappers: %+v", seg.Wrappers)
	}
	if len(seg.Scope) != 1 || seg.Scope[0] != 0 {
		t.Errorf("scope: %v", seg.Scope)
	}
	if len(seg.Payloads) != 1 || seg.Payloads[0] != 0 {
		t.Errorf("segment payloads: %v", seg.Payloads)
	}
	p := s.Payloads[0]
	if p.Text != "rm -rf /tmp/x" || p.Via != "bash" || p.Depth != 0 ||
		p.Kind != api.PayloadKindShellC || p.SegmentIndex != 0 || p.ParentIndex != -1 {
		t.Errorf("shell-c payload: %+v", p)
	}

	// Subshell and command-substitution scope paths.
	if got := s.Segments[1].Scope; len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Errorf("subshell 1 scope: %v", got)
	}
	if got := s.Segments[2].Scope; len(got) != 2 || got[0] != 0 || got[1] != 2 {
		t.Errorf("subshell 2 scope: %v", got)
	}
	if got := s.Segments[4].Scope; len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Errorf("command-substitution scope: %v", got)
	}

	// Declaration clause: args after keyword, no env or wrappers.
	decl := s.Segments[5]
	if decl.Name != "export" || len(decl.Env) != 0 || len(decl.Wrappers) != 0 ||
		strings.Join(texts(decl.Args), "|") != "A=1" {
		t.Errorf("declaration clause: %+v", decl)
	}

	// env -S, watch and nested payload association.
	envSeg := s.Segments[6]
	if len(envSeg.Payloads) != 1 || envSeg.Payloads[0] != 1 {
		t.Fatalf("env segment payloads: %v", envSeg.Payloads)
	}
	ep := s.Payloads[1]
	if ep.Text != "sqlite3 't.db' 'DROP TABLE y'" || ep.Kind != api.PayloadKindEnvS ||
		ep.Via != "env" || ep.SegmentIndex != 6 || ep.ParentIndex != -1 {
		t.Errorf("env-s payload: %+v", ep)
	}
	watchSeg := s.Segments[7]
	if len(watchSeg.Payloads) != 1 || watchSeg.Payloads[0] != 2 {
		t.Fatalf("watch segment payloads: %v", watchSeg.Payloads)
	}
	wp := s.Payloads[2]
	if wp.Text != "id" || wp.Kind != api.PayloadKindWatch || wp.Via != "watch" ||
		wp.SegmentIndex != 7 || wp.ParentIndex != -1 {
		t.Errorf("watch payload: %+v", wp)
	}
	braceSeg := s.Segments[8]
	if len(braceSeg.Wrappers) != 1 || braceSeg.Wrappers[0].Name != "env" {
		t.Errorf("brace-alternative env wrapper: %+v", braceSeg.Wrappers)
	}
	if len(braceSeg.Payloads) != 1 || braceSeg.Payloads[0] != 3 {
		t.Fatalf("brace env segment payloads: %v", braceSeg.Payloads)
	}
	if len(s.Payloads) != 5 {
		t.Fatalf("payloads: got %d want 5 (%+v)", len(s.Payloads), s.Payloads)
	}
	outer := s.Payloads[3]
	if outer.Text != "sh '-c' 'npm install x'" || outer.Kind != api.PayloadKindEnvS ||
		outer.Via != "env" || outer.Depth != 0 || outer.SegmentIndex != 8 || outer.ParentIndex != -1 {
		t.Errorf("outer env-s payload: %+v", outer)
	}
	nested := s.Payloads[4]
	if nested.Text != "npm install x" || nested.Kind != api.PayloadKindShellC ||
		nested.Via != "sh" || nested.Depth != 1 || nested.SegmentIndex != -1 || nested.ParentIndex != 3 {
		t.Errorf("nested shell-c payload: %+v", nested)
	}

	// The kind constants are copied values.
	for _, tc := range []struct {
		got  api.PayloadKind
		want string
	}{
		{api.PayloadKindShellC, "shell-c"},
		{api.PayloadKindCommandString, "command-string"},
		{api.PayloadKindEval, "eval"},
		{api.PayloadKindEnvS, "env-s"},
		{api.PayloadKindWatch, "watch"},
	} {
		if string(tc.got) != tc.want {
			t.Errorf("payload kind constant: got %q want %q", tc.got, tc.want)
		}
	}
	var summary api.WrapperSummary
	summary.Name = "sudo"
	_ = summary
}

func texts(fs []api.Field) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Text
	}
	return out
}
