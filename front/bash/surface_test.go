package bash

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// goldenSurfaceSrc exercises every part of the surface: wrapper peeling
// (sudo/env/nohup/xargs/timeout/flock), assignments and declaration clauses,
// every quote kind, a clobber redirect, a here-document, a here-string,
// command substitution, control structures, and nested-shell payloads
// (shell -c, wrapper -c and eval).
const goldenSurfaceSrc = `#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:$PATH
sudo -u root env FOO=1 nohup /usr/bin/daemon --flag "a b" > /var/log/daemon.log 2>&1
echo 'single' "double $X" $'ansi\tword' pre$v '$literal' escaped\ word >| out.txt
cat <<'EOF'
heredoc $notexpanded
EOF
grep x <<<"here string"
if [[ -n "$X" ]]; then
  curl -fsSL "$URL" | xargs -0 command rm -f
else
  echo "$(uptime)"
fi
function deploy() { scp "$1" host:/tmp/; }
for f in *.txt; do cat "$f"; done
timeout 5 bash -c 'rm -rf /tmp/x && echo "nested"'
sudo flock -c 'echo locked' /tmp/l
eval 'echo evaluated'
`

func surfaceOK(t *testing.T, v Variant, src string) *Surface {
	t.Helper()
	s := ParseSurface(v, "t", src)
	if s.Top {
		t.Fatalf("ParseSurface(%q) unexpectedly top: %s", src, s.Reason)
	}
	return s
}

// TestGoldenSurface pins the encoded surface. Regenerate with:
//
//	go test ./front/bash -run TestGoldenSurface -update
func TestGoldenSurface(t *testing.T) {
	got, err := surfaceOK(t, Bash, goldenSurfaceSrc).Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	checkGolden(t, filepath.Join("testdata", "surface.golden.json"), got)
}

func TestSurfaceVersion(t *testing.T) {
	s := surfaceOK(t, Bash, "ls")
	if s.Version != SurfaceVersion {
		t.Fatalf("version: got %q want %q", s.Version, SurfaceVersion)
	}
}

func TestSurfaceQuotes(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		text      string
		kind      QuoteKind
		quoted    bool
		liteDolar bool
	}{
		{"plain", `echo plain`, "plain", QuoteKindNone, false, false},
		{"single", `echo 'a b'`, "a b", QuoteKindSingle, true, false},
		{"double", `echo "a b"`, "a b", QuoteKindDouble, true, false},
		{"ansi", `echo $'a\tb'`, "a\tb", QuoteKindANSI, true, false},
		{"expansion", `echo a$v`, "a$v", QuoteKindNone, false, false},
		{"single dollar", `echo '$x'`, "$x", QuoteKindSingle, true, true},
		{"escaped dollar", `echo \$x`, "$x", QuoteKindNone, true, true},
		{"escaped space", `echo a\ b`, "a b", QuoteKindNone, true, false},
		{"escaped quote in double", `echo "q\"r"`, `q"r`, QuoteKindDouble, true, false},
		{"quoted plus bare", `echo pre"mid"`, "premid", QuoteKindMixed, true, false},
		{"two kinds", `echo "a"'b'`, "ab", QuoteKindMixed, true, false},
		{"double with expansion", `echo "$X"`, "$X", QuoteKindDouble, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := surfaceOK(t, Bash, tc.src)
			if len(s.Segments) != 1 || len(s.Segments[0].Fields) != 2 {
				t.Fatalf("shape: %+v", s.Segments)
			}
			f := s.Segments[0].Fields[1]
			if f.Text != tc.text || f.Quote != tc.kind || f.Quoted != tc.quoted || f.LiteralDollar != tc.liteDolar {
				t.Fatalf("field: got %+v want text=%q quote=%q quoted=%v literalDollar=%v",
					f, tc.text, tc.kind, tc.quoted, tc.liteDolar)
			}
		})
	}
}

func TestSurfaceRedirects(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		op      string
		fd      string
		target  string
		targetQ QuoteKind
		body    string
	}{
		{"write", `echo hi > out`, ">", "", "out", QuoteKindNone, ""},
		{"append", `echo hi >> out`, ">>", "", "out", QuoteKindNone, ""},
		{"fd write", `echo hi 2>err`, ">", "2", "err", QuoteKindNone, ""},
		{"clobber", `echo hi >| out`, ">|", "", "out", QuoteKindNone, ""},
		{"both streams", `echo hi &> out`, "&>", "", "out", QuoteKindNone, ""},
		{"dup", `echo hi 2>&1`, ">&", "2", "1", QuoteKindNone, ""},
		{"quoted target", `echo hi > "a b"`, ">", "", "a b", QuoteKindDouble, ""},
		{"heredoc", "cat <<EOF\nbody line\nEOF\n", "<<", "", "EOF", QuoteKindNone, "body line\n"},
		{"quoted heredoc", "cat <<'EOF'\nbody $x\nEOF\n", "<<", "", "EOF", QuoteKindSingle, "body $x\n"},
		{"empty heredoc", "cat <<EOF\nEOF\n", "<<", "", "EOF", QuoteKindNone, ""},
		{"dash heredoc", "cat <<-EOF\n\tbody\n\tEOF\n", "<<-", "", "EOF", QuoteKindNone, "\tbody\n"},
		{"herestring", `grep x <<<"here string"`, "<<<", "", "here string", QuoteKindDouble, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := surfaceOK(t, Bash, tc.src)
			seg := s.Segments[0]
			if len(seg.Redirects) != 1 {
				t.Fatalf("redirects: %+v", seg.Redirects)
			}
			r := seg.Redirects[0]
			if r.Op != tc.op || r.Fd != tc.fd || r.Target != tc.target || r.TargetQuote != tc.targetQ || r.Body != tc.body {
				t.Fatalf("redirect: got %+v want op=%q fd=%q target=%q targetQuote=%q body=%q",
					r, tc.op, tc.fd, tc.target, tc.targetQ, tc.body)
			}
		})
	}
}

func TestSurfaceRedirectOnlyCommand(t *testing.T) {
	s := surfaceOK(t, Bash, "> created.txt")
	if len(s.Segments) != 1 {
		t.Fatalf("segments: %+v", s.Segments)
	}
	seg := s.Segments[0]
	if len(seg.Fields) != 0 || len(seg.Redirects) != 1 || seg.Redirects[0].Target != "created.txt" {
		t.Fatalf("redirect-only segment: %+v", seg)
	}
}

func TestSurfaceSegments(t *testing.T) {
	cases := []struct {
		src  string
		want []string
	}{
		{`a && b; c | d`, []string{"a", "b", "c", "d"}},
		{`(x); { y; }`, []string{"x", "y"}},
		{`if p; then t; else e; fi`, []string{"p", "t", "e"}},
		{`while p; do c; done`, []string{"p", "c"}},
		{`for f in a b; do c; done`, []string{"c"}},
		{`case x in a) c;; esac`, []string{"c"}},
		{`f() { g; }`, []string{"g"}},
		{`echo $(date)`, []string{"echo $(date)", "date"}},
		{`echo <(ls)`, []string{"echo <(ls)", "ls"}},
		{`> only.txt`, []string{"> only.txt"}},

		// Compound-statement redirections are emitted as redirect-only
		// segments after the enclosed commands.
		{`{ cat /etc/passwd; } > /tmp/leak`, []string{"cat /etc/passwd", "> /tmp/leak"}},
		{`( echo hi ) > /tmp/sub`, []string{"echo hi", "> /tmp/sub"}},
		{`while :; do x; done > /tmp/loop`, []string{":", "x", "> /tmp/loop"}},
		{`if p; then t; fi > /tmp/f`, []string{"p", "t", "> /tmp/f"}},
		{`for f in a; do c; done > /tmp/f`, []string{"c", "> /tmp/f"}},
		{`case x in a) c;; esac > /tmp/f`, []string{"c", "> /tmp/f"}},
		{`f() { g; } > /tmp/f`, []string{"g", "> /tmp/f"}},

		// Substitutions in `[[ ]]`, `(( ))`, `let`, case subject/patterns and
		// for/select in-lists are walked too.
		{`[[ -n "$(secret_cmd)" ]] && echo hi`, []string{"secret_cmd", "echo hi"}},
		{`(( $(arith_cmd2) ))`, []string{"arith_cmd2"}},
		{`let "x=$(let_cmd)"`, []string{"let_cmd"}},
		{`case $(case_cmd) in a) echo b;; esac`, []string{"case_cmd", "echo b"}},
		{`case x in $(pat)) echo b;; esac`, []string{"pat", "echo b"}},
		{`for f in $(for_cmd); do :; done`, []string{"for_cmd", ":"}},
		{`select f in $(select_cmd); do :; done`, []string{"select_cmd", ":"}},
		{`for ((i=$(cmd_e); i<3; i++)); do echo hi; done`, []string{"cmd_e", "echo hi"}},

		// Substitutions in parameter-expansion values, array literals and
		// assignment subscripts.
		{`echo ${x:-$(cmd_a)}`, []string{"echo ${x:-$(cmd_a)}", "cmd_a"}},
		{`echo ${x/pat/$(cmd_c)}`, []string{"echo ${x/pat/$(cmd_c)}", "cmd_c"}},
		{`echo ${x:$(cmd_s):1}`, []string{"echo ${x:$(cmd_s):1}", "cmd_s"}},
		{`arr=($(cmd_z))`, []string{"arr=($(cmd_z))", "cmd_z"}},
		{`declare -a arr=($(cmd_g))`, []string{"declare -a arr=($(cmd_g))", "cmd_g"}},
		{`a[$(echo idx)]=v`, []string{"a[$(echo idx)]=v", "echo idx"}},
		{`declare arr[$(echo i)]=v`, []string{"declare arr[$(echo i)]=v", "echo i"}},
		{`local x=$(echo a)`, []string{"local x=$(echo a)", "echo a"}},
		{`declare x=$(echo a) >$(echo b)`, []string{"declare x=$(echo a) >$(echo b)", "echo a", "echo b"}},
	}
	for _, tc := range cases {
		s := surfaceOK(t, Bash, tc.src)
		var got []string
		for _, seg := range s.Segments {
			got = append(got, strings.TrimSpace(seg.Text))
		}
		if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("%q: got %q want %q", tc.src, got, tc.want)
		}
	}
}

func TestSurfaceWrapperPeel(t *testing.T) {
	s := surfaceOK(t, Bash, `sudo -u root env FOO=1 xargs -0 command rm -rf /x`)
	if len(s.Segments) != 1 {
		t.Fatalf("segments: %+v", s.Segments)
	}
	seg := s.Segments[0]
	if seg.Invoked != "sudo" || seg.Name != "rm" || seg.Binary != "rm" {
		t.Fatalf("peel: invoked=%q name=%q binary=%q", seg.Invoked, seg.Name, seg.Binary)
	}
	if !strings.Contains(seg.Text, "sudo -u root env FOO=1 xargs -0 command rm -rf /x") {
		t.Fatalf("text is not the raw segment: %q", seg.Text)
	}
}

func TestSurfaceBraceAlternativePeel(t *testing.T) {
	for _, src := range []string{
		`{sudo,nice} rm -rf /tmp/x`,
		`{nice,} rm -rf /tmp/x`,
		`{env,nice} rm -rf /tmp/x`,
		`sudo {env,} rm -rf /tmp/x`,
	} {
		s := surfaceOK(t, Bash, src)
		if len(s.Segments) != 1 {
			t.Fatalf("%q: segments: %+v", src, s.Segments)
		}
		seg := s.Segments[0]
		if seg.Name != "rm" || seg.Binary != "rm" {
			t.Errorf("%q: peel: invoked=%q name=%q binary=%q", src, seg.Invoked, seg.Name, seg.Binary)
		}
	}
}

func TestSurfaceCompoundRedirectSegment(t *testing.T) {
	s := surfaceOK(t, Bash, `{ cat /etc/passwd; } > /tmp/leak`)
	if len(s.Segments) != 2 {
		t.Fatalf("segments: %+v", s.Segments)
	}
	seg := s.Segments[1]
	if len(seg.Fields) != 0 || seg.Invoked != "" || seg.Name != "" || len(seg.Redirects) != 1 {
		t.Fatalf("redirect-only compound segment: %+v", seg)
	}
	r := seg.Redirects[0]
	if r.Op != ">" || r.Target != "/tmp/leak" {
		t.Fatalf("redirect: %+v", r)
	}

	s = surfaceOK(t, Bash, `{ cat; } > $(mkfile)`)
	if len(s.Segments) != 3 || strings.TrimSpace(s.Segments[2].Text) != "mkfile" {
		t.Fatalf("compound redirect substitution segments: %+v", s.Segments)
	}
}

func TestSurfaceDeclRedirectSubstitution(t *testing.T) {
	// A here-document body on a declaration clause is scanned for command
	// substitutions like a call's redirections.
	s := surfaceOK(t, Bash, "declare x=1 <<EOF\n$(cmd_h)\nEOF\n")
	found := false
	for _, seg := range s.Segments {
		if strings.TrimSpace(seg.Text) == "cmd_h" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("here-document substitution segment missing: %+v", s.Segments)
	}
}

func TestSurfacePayloads(t *testing.T) {
	cases := []struct {
		name   string
		src    string
		want   []string
		via    []string
		depths []int
	}{
		{
			"shell -c", `sh -c 'echo hi'`,
			[]string{"echo hi"}, []string{"sh"}, []int{0},
		},
		{
			"combined flags", `bash -ec 'ls -la'`,
			[]string{"ls -la"}, []string{"bash"}, []int{0},
		},
		{
			"cluster after c", `bash -ce 'rm -rf /home'`,
			[]string{"rm -rf /home"}, []string{"bash"}, []int{0},
		},
		{
			"option after c", `bash -c -e 'rm -rf /tmp/x'`,
			[]string{"rm -rf /tmp/x"}, []string{"bash"}, []int{0},
		},
		{
			"attached spelling is rejected", `bash -c'ls'`,
			nil, nil, nil,
		},
		{
			"cluster c then value option", `bash -co 'echo hi'`,
			nil, nil, nil,
		},
		{
			"cluster value option then c", `bash -oc 'echo hi'`,
			nil, nil, nil,
		},
		{
			"dash terminator", `bash -c -- 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"sh dash terminator", `sh -c -- 'rm -rf /tmp/x'`,
			[]string{"rm -rf /tmp/x"}, []string{"sh"}, []int{0},
		},
		{
			"nested dash terminator", `bash -c 'bash -c -- "echo deep"'`,
			[]string{`bash -c -- "echo deep"`, "echo deep"}, []string{"bash", "bash"}, []int{0, 1},
		},
		{
			"o separate value", `bash -o errexit -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"O separate value", `bash -O extglob -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"o attached value", `zsh -opipefail -c 'echo hi'`,
			[]string{"echo hi"}, []string{"zsh"}, []int{0},
		},
		{
			"plus prefixed option", `bash +e -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"rcfile", `bash --rcfile /tmp/r -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"init-file", `bash --init-file /tmp/r -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"rcfile attached", `bash --rcfile=/tmp/r -c 'echo hi'`,
			[]string{"echo hi"}, []string{"bash"}, []int{0},
		},
		{
			"mksh is not an exec-side shell", `mksh -c 'rm -rf /x'`,
			nil, nil, nil,
		},
		{
			"yash is not an exec-side shell", `yash -c 'rm -rf /x'`,
			nil, nil, nil,
		},
		{
			"wrapped shell", `timeout 5 env FOO=1 bash -c 'rm -rf /x'`,
			[]string{"rm -rf /x"}, []string{"bash"}, []int{0},
		},
		{
			"su -c", `sudo su -c 'id'`,
			[]string{"id"}, []string{"su"}, []int{0},
		},
		{
			"su user then -c", `su root -c 'id'`,
			[]string{"id"}, []string{"su"}, []int{0},
		},
		{
			"su attached --command", `su --command='id'`,
			[]string{"id"}, []string{"su"}, []int{0},
		},
		{
			"su positional command is not a payload", `su postgres psql -c 'SELECT 1'`,
			nil, nil, nil,
		},
		{
			"runuser positional command is not a payload", `runuser postgres psql -c 'SELECT 1'`,
			nil, nil, nil,
		},
		{
			"runuser user then -c", `runuser root -c 'id'`,
			[]string{"id"}, []string{"runuser"}, []int{0},
		},
		{
			"flock -c", `flock -c 'echo locked' /tmp/l`,
			[]string{"echo locked"}, []string{"flock"}, []int{0},
		},
		{
			"sudo flock -c", `sudo flock -c 'echo locked' /tmp/l`,
			[]string{"echo locked"}, []string{"flock"}, []int{0},
		},
		{
			"eval", `eval 'echo a' 'echo b'`,
			[]string{"echo a echo b"}, []string{"eval"}, []int{0},
		},
		{
			"nested", `bash -c 'sh -c "echo deep"'`,
			[]string{`sh -c "echo deep"`, "echo deep"}, []string{"bash", "sh"}, []int{0, 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := surfaceOK(t, Bash, tc.src)
			if len(s.Payloads) != len(tc.want) {
				t.Fatalf("payloads: got %+v want %q", s.Payloads, tc.want)
			}
			for i, p := range s.Payloads {
				if p.Text != tc.want[i] || p.Via != tc.via[i] || p.Depth != tc.depths[i] {
					t.Errorf("payload[%d]: got %+v want text=%q via=%q depth=%d",
						i, p, tc.want[i], tc.via[i], tc.depths[i])
				}
			}
		})
	}
}

func TestSurfacePayloadsAreBounded(t *testing.T) {
	for _, src := range []string{`bash -c "$X"`, `eval 'echo' "$X"`, `bash -c`} {
		s := surfaceOK(t, Bash, src)
		if len(s.Payloads) != 0 {
			t.Errorf("%q: unbounded payload surfaced: %+v", src, s.Payloads)
		}
	}
}

func TestSurfaceTop(t *testing.T) {
	for _, src := range []string{`echo "unterminated`, `if`, `)`} {
		s := ParseSurface(Bash, "t", src)
		if !s.Top || s.Reason == "" || len(s.Segments) != 0 || s.ErrPos == nil {
			t.Errorf("%q: got top=%v reason=%q segments=%d errPos=%v",
				src, s.Top, s.Reason, len(s.Segments), s.ErrPos)
		}
	}
}

func TestSurfaceUnknownVariant(t *testing.T) {
	s := ParseSurface(Variant("zsh"), "t", "ls")
	if !s.Top || !strings.Contains(s.Reason, "unknown shell variant") {
		t.Fatalf("got %+v", s)
	}
}

func TestSurfaceNestingCap(t *testing.T) {
	s := ParseSurface(Bash, "t", strings.Repeat("(", maxNestingDepth+1)+"ls")
	if !s.Top || s.Reason != "input nesting too deep" {
		t.Fatalf("got %+v", s)
	}
}

func TestSurfacePOSIX(t *testing.T) {
	s := surfaceOK(t, POSIX, `echo "$X" | grep x`)
	if s.Variant != POSIX || len(s.Segments) != 2 {
		t.Fatalf("posix surface: %+v", s)
	}
}

func TestSurfaceJSONShape(t *testing.T) {
	// A parsed source always carries a non-nil segments array in JSON, so a
	// consumer never has to tell null from empty.
	data, err := json.Marshal(surfaceOK(t, Bash, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"segments":[]`) {
		t.Fatalf("empty surface JSON: %s", data)
	}
}

func TestQuoteStepper(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		var q QuoteStepper
		next, en, left := q.Advance("'a'", 0)
		if next != 1 || en != QuoteNone || left != QuoteSingle || q.State() != QuoteSingle {
			t.Fatalf("open: next=%d en=%v left=%v state=%v", next, en, left, q.State())
		}
		next, en, left = q.Advance("'a'", 1)
		if next != 2 || en != QuoteSingle || left != QuoteSingle {
			t.Fatalf("data: next=%d en=%v left=%v", next, en, left)
		}
		next, en, left = q.Advance("'a'", 2)
		if next != 3 || en != QuoteSingle || left != QuoteNone || q.State() != QuoteNone {
			t.Fatalf("close: next=%d en=%v left=%v state=%v", next, en, left, q.State())
		}
	})

	t.Run("ansi escaped apostrophe", func(t *testing.T) {
		const s = `$'x\'y'`
		var q QuoteStepper
		// $' opener.
		if next, en, left := q.Advance(s, 0); next != 2 || en != QuoteNone || left != QuoteANSIC {
			t.Fatalf("opener: next=%d en=%v left=%v", next, en, left)
		}
		// Data byte.
		if next, _, _ := q.Advance(s, 2); next != 3 {
			t.Fatalf("data: next=%d", next)
		}
		// Backslash-apostrophe is an escape pair, not the closer.
		if next, en, left := q.Advance(s, 3); next != 5 || en != QuoteANSIC || left != QuoteANSIC {
			t.Fatalf("escape: next=%d en=%v left=%v", next, en, left)
		}
		// Data byte 'y'.
		if next, en, left := q.Advance(s, 5); next != 6 || en != QuoteANSIC || left != QuoteANSIC {
			t.Fatalf("data y: next=%d en=%v left=%v", next, en, left)
		}
		// The real closer.
		if next, _, left := q.Advance(s, 6); next != 7 || left != QuoteNone {
			t.Fatalf("close: next=%d left=%v", next, left)
		}
	})

	t.Run("escape pair outside quotes", func(t *testing.T) {
		var q QuoteStepper
		next, en, left := q.Advance(`\x`, 0)
		if next != 2 || en != QuoteNone || left != QuoteNone {
			t.Fatalf("escape: next=%d en=%v left=%v", next, en, left)
		}
	})
}
