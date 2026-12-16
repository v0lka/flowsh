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
	for _, src := range []string{`bash -c "$X"`, `eval 'echo' "$X"`, `bash -c`, `env -S "$X"`, `env -S 'sh' "$X"`, `env -S ''`, `env -S`, `watch "$X"`, `watch -n 5 "$X"`, `watch -n`} {
		s := surfaceOK(t, Bash, src)
		if len(s.Payloads) != 0 {
			t.Errorf("%q: unbounded payload surfaced: %+v", src, s.Payloads)
		}
	}
}

func TestSurfaceV2Scope(t *testing.T) {
	cases := []struct {
		src  string
		want [][]int
	}{
		{`true; echo hi`, [][]int{{0}, {0}}},
		{`(x=1); (x=2)`, [][]int{{0, 1}, {0, 2}}},
		{`echo $(cmd)`, [][]int{{0}, {0, 1}}},
		{`(echo $(cmd))`, [][]int{{0, 1}, {0, 1, 1}}},
		{`{ echo a; }`, [][]int{{0}}},
		{`echo <(ls)`, [][]int{{0}, {0, 1}}},
		{"echo `cmd`", [][]int{{0}, {0, 1}}},
		{`echo $(a) $(b)`, [][]int{{0}, {0, 1}, {0, 2}}},
		{`(echo a); echo b; (echo c)`, [][]int{{0, 1}, {0}, {0, 2}}},
		{`echo $(( (1+2) ))`, [][]int{{0}}},
		{`case x in a) echo b;; esac`, [][]int{{0}}},
		{`( echo hi ) > out`, [][]int{{0, 1}, {0}}},
		{"cat <<EOF\n$(cmd_h)\nEOF\n", [][]int{{0}, {0, 1}}},
	}
	for _, tc := range cases {
		t.Run(tc.src, func(t *testing.T) {
			s := surfaceOK(t, Bash, tc.src)
			var got [][]int
			for _, seg := range s.Segments {
				got = append(got, seg.Scope)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("scope paths: got %v want %v", got, tc.want)
			}
			for i := range got {
				if len(got[i]) != len(tc.want[i]) {
					t.Fatalf("scope[%d]: got %v want %v", i, got[i], tc.want[i])
				}
				for j := range got[i] {
					if got[i][j] != tc.want[i][j] {
						t.Fatalf("scope[%d]: got %v want %v", i, got[i], tc.want[i])
					}
				}
			}
		})
	}
}

func TestSurfaceV2PeeledView(t *testing.T) {
	t.Run("leading assigns and wrapped env", func(t *testing.T) {
		s := surfaceOK(t, Bash, `FOO=1 sudo env BAR=2 bash -c 'rm -rf /x'`)
		if len(s.Segments) != 1 {
			t.Fatalf("segments: %+v", s.Segments)
		}
		seg := s.Segments[0]
		if seg.Invoked != "sudo" || seg.Name != "bash" || seg.Binary != "bash" {
			t.Fatalf("peel: %+v", seg)
		}
		if got := fieldTexts(seg.Args); strings.Join(got, "|") != "-c|rm -rf /x" {
			t.Errorf("args: %q", got)
		}
		if got := fieldTexts(seg.Env); strings.Join(got, "|") != "FOO=1|BAR=2" {
			t.Errorf("env: %q", got)
		}
		if len(seg.Env) != 2 || seg.Env[0].Text != "FOO=1" || seg.Env[1].Text != "BAR=2" {
			t.Errorf("env fields: %+v", seg.Env)
		}
		if len(seg.Wrappers) != 2 || seg.Wrappers[0].Name != "sudo" || seg.Wrappers[1].Name != "env" {
			t.Errorf("wrappers: %+v", seg.Wrappers)
		}
		if len(seg.Wrappers[0].Options) != 0 || len(seg.Wrappers[1].Options) != 0 {
			t.Errorf("wrapper options: %+v", seg.Wrappers)
		}
		if len(seg.Payloads) != 1 || seg.Payloads[0] != 0 {
			t.Errorf("segment payloads: %v", seg.Payloads)
		}
		p := s.Payloads[0]
		if p.Kind != PayloadKindShellC || p.Via != "bash" || p.SegmentIndex != 0 || p.ParentIndex != -1 {
			t.Errorf("payload association: %+v", p)
		}
	})

	t.Run("wrapper options and fixed args", func(t *testing.T) {
		s := surfaceOK(t, Bash, `sudo -u root timeout 5 xargs -0 command rm -f /x`)
		seg := s.Segments[0]
		if seg.Name != "rm" || seg.Binary != "rm" {
			t.Fatalf("name: %+v", seg)
		}
		if got := fieldTexts(seg.Args); strings.Join(got, "|") != "-f|/x" {
			t.Errorf("args: %q", got)
		}
		if len(seg.Wrappers) != 4 {
			t.Fatalf("wrappers: %+v", seg.Wrappers)
		}
		if seg.Wrappers[0].Name != "sudo" || strings.Join(seg.Wrappers[0].Options, "|") != "-u|root" {
			t.Errorf("sudo wrapper: %+v", seg.Wrappers[0])
		}
		if seg.Wrappers[1].Name != "timeout" || len(seg.Wrappers[1].Args) != 1 || seg.Wrappers[1].Args[0].Text != "5" {
			t.Errorf("timeout wrapper: %+v", seg.Wrappers[1])
		}
		if seg.Wrappers[2].Name != "xargs" || strings.Join(seg.Wrappers[2].Options, "|") != "-0" {
			t.Errorf("xargs wrapper: %+v", seg.Wrappers[2])
		}
		if seg.Wrappers[3].Name != "command" {
			t.Errorf("command wrapper: %+v", seg.Wrappers[3])
		}
	})

	t.Run("env literal dollar provenance", func(t *testing.T) {
		s := surfaceOK(t, Bash, `env FOO='$x' bash -c true`)
		seg := s.Segments[0]
		if len(seg.Env) != 1 {
			t.Fatalf("env: %+v", seg.Env)
		}
		e := seg.Env[0]
		if e.Text != "FOO=$x" || !e.Quoted || !e.LiteralDollar {
			t.Errorf("env provenance: %+v", e)
		}
	})

	t.Run("declaration clause", func(t *testing.T) {
		s := surfaceOK(t, Bash, `export FOO=1 BAR='$x'`)
		seg := s.Segments[0]
		if seg.Name != "export" || seg.Binary != "export" {
			t.Fatalf("decl: %+v", seg)
		}
		if got := fieldTexts(seg.Args); strings.Join(got, "|") != "FOO=1|BAR=$x" {
			t.Errorf("decl args: %q", got)
		}
		if len(seg.Env) != 0 || len(seg.Wrappers) != 0 || len(seg.Scope) != 1 || seg.Scope[0] != 0 {
			t.Errorf("decl shape: %+v", seg)
		}
	})

	t.Run("redirect-only segment", func(t *testing.T) {
		s := surfaceOK(t, Bash, `> out`)
		seg := s.Segments[0]
		if seg.Name != "" || seg.Binary != "" || len(seg.Args) != 0 || len(seg.Env) != 0 || len(seg.Wrappers) != 0 {
			t.Errorf("redirect-only: %+v", seg)
		}
		if len(seg.Scope) != 1 || seg.Scope[0] != 0 {
			t.Errorf("redirect-only scope: %v", seg.Scope)
		}
	})

	t.Run("peel consumed whole line", func(t *testing.T) {
		s := surfaceOK(t, Bash, `env FOO=1`)
		seg := s.Segments[0]
		if seg.Name != "" || seg.Binary != "" || len(seg.Args) != 0 {
			t.Errorf("consumed peel: %+v", seg)
		}
		if got := fieldTexts(seg.Env); strings.Join(got, "|") != "FOO=1" {
			t.Errorf("consumed env: %q", got)
		}
	})

	t.Run("brace alternative heads", func(t *testing.T) {
		s := surfaceOK(t, Bash, `{sudo,nice} rm -rf /tmp/x`)
		seg := s.Segments[0]
		if seg.Name != "rm" || seg.Binary != "rm" {
			t.Fatalf("brace peel: %+v", seg)
		}
		if got := fieldTexts(seg.Args); strings.Join(got, "|") != "-rf|/tmp/x" {
			t.Errorf("brace args: %q", got)
		}
		if len(seg.Wrappers) != 2 || seg.Wrappers[0].Name != "sudo" || seg.Wrappers[1].Name != "nice" {
			t.Errorf("brace wrappers: %+v", seg.Wrappers)
		}

		s = surfaceOK(t, Bash, `{timeout,} 5 rm -rf /x`)
		seg = s.Segments[0]
		if seg.Name != "rm" || len(seg.Wrappers) != 1 || seg.Wrappers[0].Name != "timeout" {
			t.Fatalf("brace timeout peel: %+v", seg)
		}
		if len(seg.Wrappers[0].Args) != 1 || seg.Wrappers[0].Args[0].Text != "5" {
			t.Errorf("brace timeout args: %+v", seg.Wrappers[0].Args)
		}
		if got := fieldTexts(seg.Args); strings.Join(got, "|") != "-rf|/x" {
			t.Errorf("brace timeout command args: %q", got)
		}
	})
}

func TestSurfaceV2PayloadKindsAndAssociation(t *testing.T) {
	type wantPayload struct {
		text   string
		via    string
		depth  int
		kind   PayloadKind
		segIdx int
		parent int
	}
	cases := []struct {
		name string
		src  string
		want []wantPayload
	}{
		{
			"shell -c", `sh -c 'echo hi'`,
			[]wantPayload{{"echo hi", "sh", 0, PayloadKindShellC, 0, -1}},
		},
		{
			"wrapped shell -c", `sudo bash -c 'ls'`,
			[]wantPayload{{"ls", "bash", 0, PayloadKindShellC, 0, -1}},
		},
		{
			"command string wrapper", `su root -c 'id'`,
			[]wantPayload{{"id", "su", 0, PayloadKindCommandString, 0, -1}},
		},
		{
			"flock command string", `flock -c 'echo locked' /tmp/l`,
			[]wantPayload{{"echo locked", "flock", 0, PayloadKindCommandString, 0, -1}},
		},
		{
			"eval", `eval 'echo a' 'echo b'`,
			[]wantPayload{{"echo a echo b", "eval", 0, PayloadKindEval, 0, -1}},
		},
		{
			"env -S trailing operands", `env -S 'sqlite3' t.db 'DROP TABLE y'`,
			[]wantPayload{{"sqlite3 't.db' 'DROP TABLE y'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env --split-string attached", `env --split-string='sh' -c 'npm install x'`,
			[]wantPayload{
				{"sh '-c' 'npm install x'", "env", 0, PayloadKindEnvS, 0, -1},
				{"npm install x", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
		{
			// GNU env resolves any unambiguous getopt_long prefix of
			// --split-string; the surface must resolve the same spellings or
			// the payload of an abbreviated form is silently not surfaced.
			"env split-string abbreviated attached", `env --split-str='sh' -c 'npm install x'`,
			[]wantPayload{
				{"sh '-c' 'npm install x'", "env", 0, PayloadKindEnvS, 0, -1},
				{"npm install x", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
		{
			"env split-string shortest abbreviation", `env --s='sh' x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env split-string abbreviated separated", `env --split-s 'sh' x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env abbreviated value options before split string", `env --un FOO --ch /tmp --ar y --split-str 'sh' x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			// An abbreviated value option consumes a command-like value word
			// exactly like the full spelling does; it is data, not a command.
			"env abbreviated value option consumes command-like value", `env --un ls --split-str 'sh' x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env flag abbreviations before split string", `env --ignore-e --deb --split-str='sh' x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env short cluster", `env -iS 'sh' -c 'echo hi'`,
			[]wantPayload{
				{"sh '-c' 'echo hi'", "env", 0, PayloadKindEnvS, 0, -1},
				{"echo hi", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
		{
			"env attached short value", `env -Scmd`,
			[]wantPayload{{"cmd", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env option value before -S", `env -u FOO -S sh x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env long option value before -S", `env --env0-from X -P Y -S sh x`,
			[]wantPayload{{"sh 'x'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"env extra options stop at split string", `env -i -S 'sh' -c 'npm install x'`,
			[]wantPayload{
				{"sh '-c' 'npm install x'", "env", 0, PayloadKindEnvS, 0, -1},
				{"npm install x", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
		{
			"env trailing quote escaping", `env -S 'sh' "a'b"`,
			[]wantPayload{{`sh 'a'\''b'`, "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"watch operand", `watch -n 5 'echo hi'`,
			[]wantPayload{{"echo hi", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"watch long attached interval", `watch --interval=5 ls -la`,
			[]wantPayload{{"ls -la", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"watch short attached token is a flag", `watch -n5 rm -rf /x`,
			[]wantPayload{{"rm -rf /x", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"watch dash terminator", `watch -- ls`,
			[]wantPayload{{"ls", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"watch quoted operands joined", `watch 'echo' 'a b'`,
			[]wantPayload{{"echo a b", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"wrapped watch", `sudo watch -n 1 'id'`,
			[]wantPayload{{"id", "watch", 0, PayloadKindWatch, 0, -1}},
		},
		{
			"brace alternative env -S", `{env,} -S 'sqlite3' t.db 'DROP TABLE y'`,
			[]wantPayload{{"sqlite3 't.db' 'DROP TABLE y'", "env", 0, PayloadKindEnvS, 0, -1}},
		},
		{
			"nested shell payloads", `bash -c 'sh -c "echo deep"'`,
			[]wantPayload{
				{`sh -c "echo deep"`, "bash", 0, PayloadKindShellC, 0, -1},
				{"echo deep", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
		{
			"nested env-s to shell-c", `env -S 'sh' -c 'echo hi'`,
			[]wantPayload{
				{"sh '-c' 'echo hi'", "env", 0, PayloadKindEnvS, 0, -1},
				{"echo hi", "sh", 1, PayloadKindShellC, -1, 0},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := surfaceOK(t, Bash, tc.src)
			if len(s.Payloads) != len(tc.want) {
				t.Fatalf("payloads: got %+v want %+v", s.Payloads, tc.want)
			}
			for i, w := range tc.want {
				p := s.Payloads[i]
				if p.Text != w.text || p.Via != w.via || p.Depth != w.depth ||
					p.Kind != w.kind || p.SegmentIndex != w.segIdx || p.ParentIndex != w.parent {
					t.Errorf("payload[%d]: got %+v want %+v", i, p, w)
				}
			}
			checkPayloadAssociation(t, s)
		})
	}
}

func TestSurfaceV2NoEnvSplitPayloadOutsidePrefix(t *testing.T) {
	for _, src := range []string{
		`env FOO=1 -S 'sh'`,
		`env -- -S 'sh'`,
		`env - -S 'sh'`,
		`env -S`,
		`env -S ''`,
		`env a -S 'sh'`,
		// A long spelling that names no env option, or more than one, leaves
		// the words after it unplaced: nothing is surfaced (never a guess).
		`env --foo='sh' x`,
		`env --d 'sh' x`,
		`env --i -S 'sh'`,
		`env --=x 'sh'`,
		`env ---s='sh'`,
	} {
		s := surfaceOK(t, Bash, src)
		if len(s.Payloads) != 0 {
			t.Errorf("%q: payload surfaced: %+v", src, s.Payloads)
		}
	}
}

func TestSurfaceV2AssociationInvariants(t *testing.T) {
	sources := []string{
		`sudo env FOO=1 bash -c 'sh -c "echo deep"'`,
		`sh -c 'env -S "sh" -c "id"'`,
		`eval 'bash -c "echo hi"'`,
		`watch -n 1 'bash -c "ls"'`,
		`(echo $(date)); echo $(whoami)`,
		`cat <<EOF
$(cmd_in_heredoc)
EOF`,
	}
	for _, src := range sources {
		s := surfaceOK(t, Bash, src)
		checkPayloadAssociation(t, s)
		if _, err := s.Encode(); err != nil {
			t.Errorf("%q: encode: %v", src, err)
		}
	}
}

// checkPayloadAssociation verifies the contract's association invariants:
// a top-level payload carries SegmentIndex of its emitting segment and
// ParentIndex -1; a nested payload carries ParentIndex of its container and
// SegmentIndex -1; and Segment.Payloads lists exactly the segment's direct
// top-level payloads.
func checkPayloadAssociation(t *testing.T, s *Surface) {
	t.Helper()
	listed := map[int]map[int]bool{}
	for si, seg := range s.Segments {
		for _, pi := range seg.Payloads {
			if pi < 0 || pi >= len(s.Payloads) {
				t.Errorf("segment %d payload index out of range: %d", si, pi)
				continue
			}
			p := s.Payloads[pi]
			if p.SegmentIndex != si || p.ParentIndex != -1 || p.Depth != 0 {
				t.Errorf("segment %d payload %d not top-level: %+v", si, pi, p)
			}
			if listed[si] == nil {
				listed[si] = map[int]bool{}
			}
			listed[si][pi] = true
		}
	}
	for pi, p := range s.Payloads {
		if p.ParentIndex == -1 {
			if p.SegmentIndex < 0 || p.SegmentIndex >= len(s.Segments) {
				t.Errorf("payload %d: top-level SegmentIndex out of range: %+v", pi, p)
				continue
			}
			if !listed[p.SegmentIndex][pi] {
				t.Errorf("payload %d: top-level not listed by segment %d", pi, p.SegmentIndex)
			}
			if p.Depth != 0 {
				t.Errorf("payload %d: top-level Depth=%d", pi, p.Depth)
			}
			continue
		}
		if p.SegmentIndex != -1 {
			t.Errorf("payload %d: nested payload has SegmentIndex=%d", pi, p.SegmentIndex)
		}
		if p.ParentIndex < 0 || p.ParentIndex >= len(s.Payloads) {
			t.Errorf("payload %d: ParentIndex out of range: %+v", pi, p)
			continue
		}
		if got, want := p.Depth, s.Payloads[p.ParentIndex].Depth+1; got != want {
			t.Errorf("payload %d: Depth=%d want parent depth+1=%d", pi, got, want)
		}
	}
}

func TestSurfaceV2AdversarialNoPanic(t *testing.T) {
	inputs := []string{
		`env -S`,
		`env -S "$(x)"`,
		`env -SVALUE`,
		`env -u`,
		`env -uS`,
		`env --split-string=`,
		`env --split-string='a b'`,
		`env --s=`,
		`env --split-s`,
		`env --d=`,
		`env --=x`,
		`env ---s='sh'`,
		`env --env0-from X -S 'sh' -c x`,
		`watch -n`,
		`watch -n5`,
		`watch --interval`,
		`watch --interval=`,
		`watch ''`,
		`watch ' '`,
		`watch -n 5`,
		`watch "$(x)"`,
		`sudo env FOO=1`,
		`{env,nice} -S 'sh' -c 'echo hi'`,
		`bash -c 'bash -c "bash -c \"bash -c \\\"bash -c \\\\\\\\\\\\\\\"x\\\\\\\\\\\\\\\"\\\"\\\""'`,
		`echo $(`,
		`((((`,
	}
	for _, src := range inputs {
		for _, v := range []Variant{Bash, POSIX} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s %q: panicked: %v", v, src, r)
					}
				}()
				s := ParseSurface(v, "adv", src)
				if s == nil {
					t.Fatalf("%s %q: nil surface", v, src)
					return
				}
				if s.Top {
					if s.Reason == "" || len(s.Segments) != 0 {
						t.Errorf("%s %q: bad top surface: %+v", v, src, s)
					}
					return
				}
				if _, err := s.Encode(); err != nil {
					t.Errorf("%s %q: encode: %v", v, src, err)
				}
				checkPayloadAssociation(t, s)
			}()
		}
	}
}

func fieldTexts(fs []Field) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Text
	}
	return out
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
