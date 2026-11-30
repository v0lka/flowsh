package ps

// Pins for the source normalizer (normalize.go). They live inside the package
// because normalizeSource and posMapper are not part of the public surface.

import "testing"

// ---------------------------------------------------------------------------
// the operator shorthand is rewritten into the call form
// ---------------------------------------------------------------------------

func TestNormalizeRewritesOperatorShorthand(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{
			"pyenv-win shape",
			"$p = $xs.Where{ $_ -ne $b }\n",
			"$p = $xs.Where({ $_ -ne $b })\n",
		},
		{
			"chained shorthand",
			"$n = $xs.Where{ $_ -ne $a }.Where{ $_ -ne $b }\n",
			"$n = $xs.Where({ $_ -ne $a }).Where({ $_ -ne $b })\n",
		},
		{
			"inside a function, case-insensitive member",
			"Function F() {\n    $n = $xs.where{ $_ }\n}\n",
			"Function F() {\n    $n = $xs.where({ $_ })\n}\n",
		},
	} {
		got, m := normalizeSource(tc.src)
		if got != tc.want {
			t.Errorf("%s: normalizeSource\n = %q\nwant %q", tc.name, got, tc.want)
		}
		if m == nil || len(m.inserts) == 0 {
			t.Errorf("%s: expected insertion records for the rewritten source", tc.name)
		}
	}
}

// ---------------------------------------------------------------------------
// an unaffected source is byte-for-byte unchanged
// ---------------------------------------------------------------------------

func TestNormalizeLeavesUnaffectedSourceAlone(t *testing.T) {
	for _, src := range []string{
		"Get-ChildItem -Recurse\n",
		"$a.Where({ $_ })\n",            // already the call form
		"$a.ForEach({ $_ }, 'First')\n", // call form with arguments
		"$total/$count\n",               // division, not a path
		"",                              // empty
	} {
		got, m := normalizeSource(src)
		if got != src {
			t.Errorf("normalizeSource(%q) = %q: an unaffected source must be unchanged", src, got)
		}
		if m != nil {
			t.Errorf("normalizeSource(%q) returned a mapper: no rewrites, no mapper", src)
		}
	}
}

// ---------------------------------------------------------------------------
// the pattern is never matched inside strings or comments
// ---------------------------------------------------------------------------

func TestNormalizeSkipsStringsAndComments(t *testing.T) {
	for _, tc := range []struct{ name, src string }{
		{"double-quoted string", `$s = "use .Where{ here } literally"` + "\n"},
		{"single-quoted string", `$s = '.Where{ x }'` + "\n"},
		{"line comment", "# the .Where{ form is shorthand\nGet-Content f\n"},
		{"block comment", "<# .ForEach{ x } #>\nGet-Content f\n"},
		{"here-string", "$h = @'\n.Where{ inside }\n'@\n"},
		{"CRLF here-string", "$h = @'\r\n.Where{ inside }\r\n'@\r\n"},
	} {
		got, m := normalizeSource(tc.src)
		if got != tc.src {
			t.Errorf("%s: normalizeSource rewrote payload: %q", tc.name, got)
		}
		if m != nil {
			t.Errorf("%s: expected no mapper for an unrewritten source", tc.name)
		}
	}
}

// ---------------------------------------------------------------------------
// the member pattern is anchored on the dot: an identifier whose name merely
// ends in "where" is not a member access, even when a real `.Where{` appears
// elsewhere in the same source
// ---------------------------------------------------------------------------

func TestNormalizeNeverRewritesNonDotLookalikes(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"identifier tail, no real shorthand", "x9where{ 1 }\n", "x9where{ 1 }\n"},
		{"underscore tail, no real shorthand", "foo_where{ Get-Content f }\n", "foo_where{ Get-Content f }\n"},
		// the corruption case: the scan only runs when a real `.where` exists,
		// and it must rewrite that one and still not touch the look-alike
		{"identifier tail beside a real shorthand",
			"$xs.Where{ $_ }\nx9where{ 1 }\n",
			"$xs.Where({ $_ })\nx9where{ 1 }\n"},
		{"underscore tail beside a real shorthand",
			"$xs.Where{ $_ }\nfoo_where{ x }\n",
			"$xs.Where({ $_ })\nfoo_where{ x }\n"},
	} {
		got, _ := normalizeSource(tc.src)
		if got != tc.want {
			t.Errorf("%s: normalizeSource\n = %q\nwant %q: a non-member `where` tail is not a shorthand", tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// a CRLF script recovers the shorthand exactly like an LF one: the here-string
// opener is recognized across the CRLF terminator, so payload is never lexed
// as code and a real shorthand after the block is still rewritten
// ---------------------------------------------------------------------------

func TestNormalizeCRLFScript(t *testing.T) {
	src := "$h = @'\r\nit's payload\r\n'@\r\n$n = $xs.Where{ $_ }\r\n"
	got, m := normalizeSource(src)
	want := "$h = @'\r\nit's payload\r\n'@\r\n$n = $xs.Where({ $_ })\r\n"
	if got != want {
		t.Errorf("normalizeSource (CRLF script)\n = %q\nwant %q", got, want)
	}
	if m == nil || len(m.inserts) == 0 {
		t.Errorf("CRLF script: expected insertion records for the rewritten source")
	}
}

// ---------------------------------------------------------------------------
// an unterminated script block is left for the grammar to report
// ---------------------------------------------------------------------------

func TestNormalizeLeavesUnterminatedBlockAlone(t *testing.T) {
	src := "$xs.Where{ $_ -ne $b\n"
	got, m := normalizeSource(src)
	if got != src {
		t.Errorf("normalizeSource(%q) = %q: an unterminated block must be untouched", src, got)
	}
	if m != nil {
		t.Errorf("unterminated block: expected no mapper")
	}
}

// ---------------------------------------------------------------------------
// positions map back onto the original bytes
// ---------------------------------------------------------------------------

func TestPosMapperMapsBackToOriginal(t *testing.T) {
	src := "Function F() {\n    $n = $xs.Where{ $_ }\n}\n"
	norm, m := normalizeSource(src)
	if m == nil {
		t.Fatal("expected a mapper for a rewritten source")
	}
	// The rewritten `(` sits inside line 2, one byte before the `{`; every
	// position after it on that line shifts by exactly one byte.
	openAt := -1
	for i := 0; i+1 < len(norm); i++ {
		if norm[i] == '(' && norm[i+1] == '{' {
			openAt = i
			break
		}
	}
	if openAt == -1 {
		t.Fatalf("rewritten source %q lost the synthesized '(' before '{'", norm)
	}
	// A position one byte past the insertion maps one byte back.
	p := Pos{Line: 2, Col: 23, Offset: openAt + 1}
	got := m.orig(p)
	if got.Offset != p.Offset-1 {
		t.Errorf("orig(Offset=%d) = %d, want %d (one inserted byte before the position)", p.Offset, got.Offset, p.Offset-1)
	}
	// The column is recomputed from the original offset, so it points at the
	// same original byte the pre-rewrite position pointed at.
	lineStart := len("Function F() {\n")
	if want := p.Offset - 1 - lineStart + 1; got.Col != want {
		t.Errorf("orig col = %d, want %d", got.Col, want)
	}
	// Positions before the first insertion are untouched.
	early := Pos{Line: 1, Col: 4, Offset: 3}
	if got := m.orig(early); got != early {
		t.Errorf("orig(%+v) = %+v: a position before every insertion is identity", early, got)
	}
	// A nil mapper is an identity.
	var nilMap *posMapper
	if got := nilMap.orig(p); got != p {
		t.Errorf("nil mapper must be identity, got %+v", got)
	}
}
