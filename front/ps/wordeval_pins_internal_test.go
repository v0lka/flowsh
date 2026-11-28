package ps

// Word-evaluation pins that exercise the unexported word evaluator; they
// live inside the package because evaluatedWord and evalWordText are not
// part of the public surface.

import "testing"

// ---------------------------------------------------------------------------
// a word that merely starts with a quote is not a quoted literal
// ---------------------------------------------------------------------------

func TestQuotePrefixedConcatenationIsNotALiteral(t *testing.T) {
	// The value of `'x' + $y` is not the text between the first pair of
	// quotes, so a word that starts with one and continues past it is unknown.
	for _, text := range []string{`'x' + $y`, `'a.txt','b.txt'`, `"a" + "b"`, `'a' 'b'`} {
		if got := evalOf(t, text, map[string]string{"y": "z"}); got.Known {
			t.Errorf("eval(%q) = %q (known), want unknown: the word is a concatenation, not one literal",
				text, got.Text)
		}
	}
	// A genuinely whole-word quoted literal still resolves.
	for _, tc := range []struct{ text, want string }{
		{`'a.txt'`, "a.txt"},
		{`"a.txt"`, "a.txt"},
		{`'it''s'`, "it's"},
		{`"pre$(cmd)post"`, ""}, // interpolated sub-expression: known=false
	} {
		got := evalOf(t, tc.text, nil)
		if tc.want == "" {
			if got.Known {
				t.Errorf("eval(%q) must stay unknown", tc.text)
			}
			continue
		}
		if !got.Known || got.Text != tc.want {
			t.Errorf("eval(%q) = (%q, known=%v), want (%q, true)", tc.text, got.Text, got.Known, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// the $(…) scan consumes its closing parenthesis
// ---------------------------------------------------------------------------

func TestSubexpressionScanWidth(t *testing.T) {
	got := evalOf(t, `"a$(cmd)b"`, nil)
	if got.Known {
		t.Fatalf("a sub-expression is not statically known: %+v", got)
	}
	if got.Text != "ab" {
		t.Fatalf("the closing ')' leaked into the literal tail: Text = %q, want %q", got.Text, "ab")
	}
	// The same reference followed by more literal text keeps the tail intact.
	if got := evalOf(t, `"a$(cmd)b$(cmd)c"`, nil); got.Text != "abc" {
		t.Fatalf("scanning two sub-expressions: Text = %q, want %q", got.Text, "abc")
	}
}
