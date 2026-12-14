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
