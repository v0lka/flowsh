package ps

import (
	"sort"
	"strings"
)

// ===========================================================================
// Source normalization: the collection-operator shorthand
// ===========================================================================
//
// PowerShell's ForEach and Where "operators" (about_Methods) have two
// spellings: the call form `$xs.Where({ … })` and the shorthand
// `$xs.Where{ … }`, whose script-block argument is written with braces and no
// parentheses. The two spellings denote one and the same call, but the
// grammar only models the call form: the shorthand leaves an ERROR node, the
// walker refuses the program, and every fact in the script collapses into one
// ⊤ (parse.go, "a command could not be parsed from the source"). pyenv-win's
// official installer uses the shorthand inside plain functions
// (`$PathParts.Where{ $_ -ne $BinPath }`), which is exactly that collapse.
//
// normalizeSource rewrites the shorthand into the call form the grammar
// models. The rewrite is semantics-preserving by construction — the braces
// spelling IS the parenthesized call — and deliberately narrow:
//
//   - the pattern is recognised only in code: never inside a string literal
//     (including here-strings) or a comment, which a first-class lexer
//     annotation pass guarantees;
//   - the member pattern must directly follow an expression the member can
//     hang off (a variable, a literal, a closing bracket/brace/paren, a
//     quote's end);
//   - the script block's closing brace is located by brace counting over
//     code-state bytes only, so a `}` inside a string never terminates the
//     match early, and an unterminated block is left untouched (the grammar
//     reports it as before);
//   - nothing else is rewritten. The parenthesized `$xs.ForEach( … )` call
//     fails to parse for a different, grammar-level reason (the `foreach`
//     keyword lexes as the statement keyword even in member position) and is
//     intentionally left alone — a source using it degrades to ⊤ loudly, per
//     the degradation-not-drop contract.
//
// Every insertion is a single character, so the pass records enough to map a
// parsed position back onto the original source bytes (posMapper.orig): the
// walker reports locations of the script the user wrote, not of the
// normalized copy it parsed.

// srcInsert records one single-character insertion the normalizer made: `at`
// is the byte offset of the inserted character in the rewritten source.
type srcInsert struct {
	at int
}

// posMapper maps positions in the rewritten (normalized) source back onto the
// original source. nil means the source was not rewritten and parsed
// positions already address the original bytes.
type posMapper struct {
	// inserts are the recorded insertions, sorted by `at` ascending.
	inserts []srcInsert
	// lineStart[k] is the byte offset of the first byte of original line k+1.
	lineStart []int
}

// orig maps a parsed position in the rewritten source onto the original
// source. Line numbers never change (no insertion introduces a newline); the
// column is recomputed from the original byte offset so inserted characters
// on the same line do not shift it.
func (m *posMapper) orig(p Pos) Pos {
	if m == nil || len(m.inserts) == 0 {
		return p
	}
	// Insertions strictly before the position shift it by one byte each; an
	// insertion exactly at the position belongs to the rewritten copy (the
	// synthesized parenthesis itself), not to any original byte.
	before := sort.Search(len(m.inserts), func(i int) bool { return m.inserts[i].at >= p.Offset })
	off := p.Offset - before
	if p.Line-1 < len(m.lineStart) {
		if col := off - m.lineStart[p.Line-1] + 1; col > 0 {
			p.Col = col
		}
	}
	p.Offset = off
	return p
}

// Source lexer states. A byte's state is what the lexer was in *while
// reading it*: code-state bytes are syntax, everything else is payload the
// normalizer never matches inside.
const (
	stCode = iota
	stSingle
	stDouble
	stHereSingle
	stHereDouble
	stLineComment
	stBlockComment
)

// statesOf annotates src with the lexer state of every byte in one
// deterministic left-to-right pass. Only the constructs that can hide the
// pattern or a brace are tracked: single- and double-quoted strings (the
// latter with backtick escapes), both here-string forms (which open with
// @' or @" followed by a newline and close with a line-initial '@ or "@),
// line comments, and block comments.
func statesOf(src string) []uint8 {
	st := make([]uint8, len(src))
	var cur uint8 = stCode
	for i := 0; i < len(src); i++ {
		st[i] = cur
		c := src[i]
		switch cur {
		case stCode:
			switch {
			case c == '\'':
				cur = stSingle
			case c == '"':
				cur = stDouble
			case c == '`':
				if i+1 < len(src) {
					st[i+1] = stCode
				}
				i++
			case c == '<' && i+1 < len(src) && src[i+1] == '#':
				st[i+1] = stBlockComment
				cur = stBlockComment
				i++
			case c == '#':
				cur = stLineComment
			case c == '@' && i+1 < len(src) && (src[i+1] == '\'' || src[i+1] == '"') &&
				i+2 < len(src) && src[i+2] == '\n':
				if src[i+1] == '\'' {
					cur = stHereSingle
				} else {
					cur = stHereDouble
				}
				st[i+1] = cur
				st[i+2] = cur
				i += 2
			}
		case stSingle:
			// PowerShell doubles an embedded quote to escape it.
			if c == '\'' {
				if i+1 < len(src) && src[i+1] == '\'' {
					st[i+1] = stSingle
					i++
				} else {
					cur = stCode
				}
			}
		case stDouble:
			switch c {
			case '`':
				if i+1 < len(src) {
					st[i+1] = stDouble
				}
				i++
			case '"':
				cur = stCode
			}
		case stHereSingle:
			if c == '\n' && i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '@' {
				// The terminator may be followed by arbitrary end-of-line
				// bytes; closing here consumes exactly the '@ so a trailing
				// comment stays line-comment state of the next pass.
				st[i+1] = stCode
				st[i+2] = stCode
				cur = stCode
				i += 2
			}
		case stHereDouble:
			if c == '\n' && i+2 < len(src) && src[i+1] == '"' && src[i+2] == '@' {
				st[i+1] = stCode
				st[i+2] = stCode
				cur = stCode
				i += 2
			}
		case stLineComment:
			if c == '\n' {
				cur = stCode
			}
		case stBlockComment:
			if c == '#' && i+1 < len(src) && src[i+1] == '>' {
				st[i+1] = stCode
				cur = stCode
				i++
			}
		}
	}
	return st
}

// memberPrev reports whether the byte before a member dot can end the
// expression the member hangs off: an identifier character, a variable's `$`,
// a closing `}`, `]` or `)`, or a string's closing quote.
func memberPrev(prev byte) bool {
	switch {
	case prev >= 'a' && prev <= 'z', prev >= 'A' && prev <= 'Z', prev >= '0' && prev <= '9':
		return true
	case prev == '_', prev == '$', prev == '}', prev == ']', prev == ')', prev == '"', prev == '\'':
		return true
	}
	return false
}

// operatorShorthandAt reports whether src[i:] begins the `.Where{`/`.ForEach{`
// shorthand at a code-state dot: `.` + the member name (case-insensitive) +
// optional blanks + `{`, all in code state. It returns the length of the
// member name and the offset of the opening brace.
func operatorShorthandAt(src string, st []uint8, i int) (nameLen, braceAt int, ok bool) {
	if st[i] != stCode || i == 0 || !memberPrev(src[i-1]) {
		return 0, 0, false
	}
	rest := strings.ToLower(src[i+1:])
	if !strings.HasPrefix(rest, "where") {
		return 0, 0, false
	}
	name := "where"
	nameEnd := i + 1 + len(name)
	if nameEnd-1 >= len(st) || st[nameEnd-1] != stCode {
		return 0, 0, false
	}
	k := nameEnd
	for k < len(src) && (src[k] == ' ' || src[k] == '\t') {
		if st[k] != stCode {
			return 0, 0, false
		}
		k++
	}
	if k >= len(src) || src[k] != '{' || st[k] != stCode {
		return 0, 0, false
	}
	return len(name), k, true
}

// normalizeSource rewrites the `.Where{ … }` operator shorthand into the
// equivalent call form (see the section comment above). The `.ForEach{ … }`
// shorthand is deliberately NOT rewritten: the `foreach` keyword lexes as the
// statement keyword even in member position, so no spelling of a `.ForEach`
// member call parses and the rewrite would not help — such a source degrades
// to ⊤ loudly, per the degradation-not-drop contract.
//
// It returns the rewritten source and, when anything was rewritten, the
// mapper that maps parsed positions back onto the original bytes; an
// unaffected source comes back byte-for-byte unchanged with a nil mapper.
func normalizeSource(src string) (string, *posMapper) {
	lower := strings.ToLower(src)
	if !strings.Contains(lower, ".where") {
		return src, nil
	}
	st := statesOf(src)

	var b strings.Builder
	b.Grow(len(src) + 4)
	var m posMapper
	// Line starts are a property of the original source, so they are derived
	// up front — the rewrite loop copies whole script-block regions verbatim
	// and never visits the newlines inside them. Line 1 starts at offset 0.
	m.lineStart = append(m.lineStart, 0)
	for li := 0; li < len(src); li++ {
		if src[li] == '\n' {
			m.lineStart = append(m.lineStart, li+1)
		}
	}
	rewritten := false
	for i := 0; i < len(src); i++ {
		nameLen, braceAt, ok := operatorShorthandAt(src, st, i)
		if !ok {
			b.WriteByte(src[i])
			continue
		}
		// Find the script block's closing brace by counting code-state
		// braces; a `}` inside a string or comment never counts, and a block
		// that never closes is left untouched.
		depth := 0
		closeAt := -1
		for k := braceAt; k < len(src); k++ {
			if st[k] != stCode {
				continue
			}
			switch src[k] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				closeAt = k
				break
			}
		}
		if closeAt < 0 {
			// Unterminated script block: copy the dot and let the grammar
			// report the truncation as before.
			b.WriteByte(src[i])
			continue
		}
		// `.` + member name, then the synthesized `(` before the `{`.
		b.WriteString(src[i : i+1+nameLen])
		m.inserts = append(m.inserts, srcInsert{at: b.Len()})
		b.WriteByte('(')
		// The script block verbatim, braces included.
		b.WriteString(src[i+1+nameLen : closeAt+1])
		// The synthesized `)` right after the block's closing brace.
		m.inserts = append(m.inserts, srcInsert{at: b.Len()})
		b.WriteByte(')')
		rewritten = true
		i = closeAt
	}
	if !rewritten {
		return src, nil
	}
	return b.String(), &m
}
