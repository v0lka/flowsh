package bash

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ===========================================================================
// The stable parse surface
// ===========================================================================
//
// The surface is a deliberately small, serialisable, quote-provenanced view of
// a shell source: the simple commands it invokes (Segments), the words of each
// command with the quoting that delivered them (Fields), the redirections with
// their operators and here-document bodies (RedirectOps), the peeled command
// view (Args/Env/Wrappers), the AST-derived scope path (Scope), and the code
// handed to a nested shell by sh -c / su -c / eval / env -S / watch
// (ShellPayloads).
//
// It is derived from the mvdan syntax tree — the same tree the normalizer
// lowers — but it is NOT the normalized AST: it does not unwrap wrappers from
// the words, does not resolve aliases or functions, does not expand variables
// and does not model effects. It is the shape an embedding consumer needs when
// it wants to inspect a command line itself, with the quoting provenance a
// plain string split loses.
//
// The surface is versioned by SurfaceVersion. A consumer pins to
// Surface.Version instead of the module version.

// SurfaceVersion tags the parse-surface contract. It is bumped when the shape
// of a Surface field changes — a field added, removed, renamed or given a new
// meaning — so a consumer can pin to a revision independently of the module
// version.
const SurfaceVersion = "parse-surface/v2"

// maxShellPayloadDepth bounds the recursion into nested shell payloads. Shell
// text cannot recurse infinitely, but a shared parser must stay robust against
// adversarially nested input.
const maxShellPayloadDepth = 8

// QuoteState is the lexical quoting context of one byte position in shell
// text, as walked by QuoteStepper.
type QuoteState byte

const (
	// QuoteNone is outside any quote: separators, redirections and expansion
	// markers are live shell syntax.
	QuoteNone QuoteState = 0
	// QuoteSingle is inside a '…' literal: nothing escapes, only the matching
	// apostrophe closes it, and every interior byte is data.
	QuoteSingle QuoteState = '\''
	// QuoteDouble is inside "…": a backslash escapes the next byte, and
	// $-expansions and backticks stay live.
	QuoteDouble QuoteState = '"'
	// QuoteANSIC is inside a $'…' (ANSI-C) word: a backslash escapes the next
	// byte — \' is an escaped apostrophe, not the closer — and the interior is
	// data: no substitutions, no redirects, no separators.
	QuoteANSIC QuoteState = '$'
)

// QuoteStepper is a byte-level quote tracker for shell text: one state machine
// walked by every scanner that classifies command text byte by byte. It is the
// lexical model the surface's QuoteKind mirrors, exported so a consumer can
// step text the AST does not retain verbatim (comments, here-document bodies,
// or a fragment the shell has not parsed yet) exactly the way the surface did.
//
// ANSI-C $'…' words are a first-class state: reading $'x\'y' as a plain
// single-quoted string desynchronises on the \' and swallows the genuinely
// unquoted bytes that follow as if they were quoted data.
//
// The zero value is a fresh tracker positioned outside any quote.
type QuoteStepper struct {
	state QuoteState
}

// State reports the quoting context entering the next unconsumed byte.
func (q *QuoteStepper) State() QuoteState { return q.state }

// Advance consumes the quoting unit starting at s[i] and returns the index of
// the next unconsumed byte together with the quote states entering and leaving
// the unit. A unit is one byte — data or a quote delimiter — the two-byte $'
// ANSI-C opener, or a backslash escape pair (the backslash plus the byte it
// escapes). Advance panics when i is outside s; callers drive the loop and hold
// the invariant.
//
// Reading the result:
//   - two bytes consumed starting with '$': the $' opener of an ANSI-C word
//     (entered QuoteNone, left QuoteANSIC);
//   - two bytes consumed starting with '\\': an escape pair — data;
//   - one byte consumed with left != entered: a quote delimiter opening or
//     closing;
//   - one byte consumed with entered == QuoteNone: live shell syntax;
//   - anything else: quoted data.
func (q *QuoteStepper) Advance(s string, i int) (next int, entered, left QuoteState) {
	entered = q.state
	n := len(s)
	c := s[i]
	switch q.state {
	case QuoteSingle:
		if c == '\'' {
			q.state = QuoteNone
		}
	case QuoteANSIC:
		switch c {
		case '\\':
			if i+1 < n {
				return i + 2, entered, q.state
			}
		case '\'':
			q.state = QuoteNone
		}
	case QuoteDouble:
		switch c {
		case '\\':
			if i+1 < n {
				return i + 2, entered, q.state
			}
		case '"':
			q.state = QuoteNone
		}
	default:
		switch c {
		case '\'':
			q.state = QuoteSingle
		case '"':
			q.state = QuoteDouble
		case '$':
			if i+1 < n && s[i+1] == '\'' {
				q.state = QuoteANSIC
				return i + 2, entered, q.state
			}
		case '\\':
			// Outside quotes a backslash escapes exactly one byte. A
			// backslash-newline pair is the line-continuation pair the
			// caller deletes; it is still consumed as one unit here.
			if i+1 < n {
				return i + 2, entered, q.state
			}
		}
	}
	return i + 1, entered, q.state
}

// QuoteKind names the quoting provenance of a whole word (Field) or of the
// target word of a redirection (RedirectOp.TargetQuote).
type QuoteKind string

const (
	// QuoteKindNone means no byte of the word arrived through quoting: an
	// unquoted literal or an expansion word.
	QuoteKindNone QuoteKind = "none"
	// QuoteKindSingle means every quoted byte came from one or more '…'
	// spans and no unquoted byte sits beside them.
	QuoteKindSingle QuoteKind = "single"
	// QuoteKindDouble means every quoted byte came from "…" spans.
	QuoteKindDouble QuoteKind = "double"
	// QuoteKindANSI means the word is a $'…' ANSI-C word.
	QuoteKindANSI QuoteKind = "ansi"
	// QuoteKindMixed means the word mixes quoting with unquoted bytes, or
	// mixes more than one quote kind.
	QuoteKindMixed QuoteKind = "mixed"
)

// Field is one shell word of a Segment with its quoting provenance. Text is
// the word the shell performs with quoting removed and escape sequences
// applied, but with expansions left in their written form ($v, $(cmd),
// $((x+1)), <(cmd)) — the surface reports syntax, never a value.
type Field struct {
	// Text is the quote-removed, escape-applied word text.
	Text string `json:"text"`
	// Quote is the quoting kind of the word's bytes.
	Quote QuoteKind `json:"quote"`
	// Quoted reports whether any byte arrived through quoting: a '…' or "…"
	// span, a $'…' ANSI-C word, or a backslash escape pair. It is true even
	// when Quote is QuoteKindNone (a word quoted only by escapes).
	Quoted bool `json:"quoted,omitempty"`
	// LiteralDollar reports whether the word carries a '$' that arrived
	// through a non-expanding context — a '…' span, a $'…' part, or an escape
	// pair. The shell does not expand such a dollar; an unquoted or
	// double-quoted '$' does expand.
	LiteralDollar bool `json:"literalDollar,omitempty"`
	// Pos and End are the word's source extent.
	Pos Pos `json:"pos"`
	End Pos `json:"end"`
}

// RedirectOp is one redirection of a Segment's statement as written.
type RedirectOp struct {
	// Op is the redirection operator as written: ">", ">>", ">|", "<", "<>",
	// "&>", "&>>", ">&", "<<", "<<-", "<<<".
	Op string `json:"op"`
	// Fd is the file-descriptor prefix when the shell lexed one ("2" in
	// "2>file", "var" in "{var}>file"); empty otherwise.
	Fd string `json:"fd,omitempty"`
	// Target is the target word with its quoting removed (the here-document
	// delimiter for << and <<-, the delivered data word for <<<). It is empty
	// when the redirect has no target word.
	Target string `json:"target,omitempty"`
	// TargetQuote is the quoting kind of the target word; empty when Target
	// is empty.
	TargetQuote QuoteKind `json:"targetQuote,omitempty"`
	// Body is the here-document body for << and <<-, exactly as written
	// between the command line and the terminator. It is empty for every
	// other operator (a here-string <<< delivers its word as Target).
	Body string `json:"body,omitempty"`
	// Pos is the redirection's source position.
	Pos Pos `json:"pos"`
}

// PayloadKind names the runner form that handed a ShellPayload to a nested
// shell. Only PayloadKindEval runs in the current shell; every other kind runs
// in a child shell or process.
type PayloadKind string

const (
	// PayloadKindShellC is a shell's -c operand (sh, bash, dash, ash, zsh, ksh,
	// ksh93): a child shell.
	PayloadKindShellC PayloadKind = "shell-c"
	// PayloadKindCommandString is a command-string wrapper's
	// -c/--command/--session-command value (su, runuser, script, flock): a
	// child shell.
	PayloadKindCommandString PayloadKind = "command-string"
	// PayloadKindEval is eval's joined argument list: the same shell.
	PayloadKindEval PayloadKind = "eval"
	// PayloadKindEnvS is env's -S/--split-string value plus its trailing
	// operands: a child shell.
	PayloadKindEnvS PayloadKind = "env-s"
	// PayloadKindWatch is watch's operand, handed to sh -c: a child shell.
	PayloadKindWatch PayloadKind = "watch"
)

// WrapperSummary is one wrapper consumed by the frontend peel, outermost first
// in Segment.Wrappers. Name is the wrapper basename, Options mirrors the
// frontend's recorded option list (option tokens with the literal value word
// after a value-taking option, "@" for a dynamic value), and Args are the
// wrapper's fixed positional operands.
type WrapperSummary struct {
	Name    string   `json:"name"`
	Options []string `json:"options,omitempty"`
	Args    []Field  `json:"args,omitempty"`
}

// ShellPayload is one piece of shell code handed to a nested shell: the -c
// operand of a shell or command-string wrapper, an eval argument list, an
// env -S split string or a watch operand. Text is the code the next shell level
// will interpret, with the quoting that delivered it already removed (the
// payload's own quoting is intact). Depth is 0 for a payload of a top-level
// segment and grows with each nested shell level; Via names the binary of the
// runner that carried it. Kind names the runner form; SegmentIndex is the index
// of the emitting segment in Surface.Segments (-1 for a nested payload) and
// ParentIndex is the index of the containing payload in Surface.Payloads (-1
// for a top-level payload).
type ShellPayload struct {
	Text         string      `json:"text"`
	Via          string      `json:"via,omitempty"`
	Depth        int         `json:"depth"`
	Kind         PayloadKind `json:"kind"`
	SegmentIndex int         `json:"segmentIndex"`
	ParentIndex  int         `json:"parentIndex"`
}

// Segment is one simple command of the source, with the words the shell hands
// to it and the redirections attached to its statement.
type Segment struct {
	// Text is the raw source slice of the command, wrappers included.
	Text string `json:"text"`
	// Pos and End are the command's source extent.
	Pos Pos `json:"pos"`
	End Pos `json:"end"`
	// Invoked is the first command word as written with quoting removed
	// (for `sudo rm -rf /x`, "sudo"; empty for a redirection-only command).
	Invoked string `json:"invoked,omitempty"`
	// Name is the command the segment invokes once the frontend's wrapper
	// peel is applied — the same name the analysis binds (`sudo rm …` names
	// "rm") — and only when it is statically known; empty otherwise.
	Name string `json:"name,omitempty"`
	// Binary is path.Base(Name), the spelling the payload and shell tables
	// key on; empty when Name is empty.
	Binary string `json:"binary,omitempty"`
	// Fields are the command's words in source order: leading environment
	// assignments first, then the argv words (name and arguments). Redirect
	// targets are not fields; they are in Redirects.
	Fields []Field `json:"fields"`
	// Redirects are the redirections of the statement that runs the command.
	Redirects []RedirectOp `json:"redirects,omitempty"`
	// Scope is the AST-derived grouping path of the segment: non-empty with
	// Scope[0] == 0, extended by a fresh per-depth group number for each
	// enclosing subshell, command substitution or process substitution.
	Scope []int `json:"scope"`
	// Args are the post-peel argument fields following the effective command
	// word: wrapper options, fixed positional operands, assignments and the
	// command word itself are removed, while the command's own flags and
	// operands remain.
	Args []Field `json:"args"`
	// Env are the environment assignments bound to the effective command in
	// peel order: the segment's leading assignments first, then the assignments
	// supplied by peeled wrappers.
	Env []Field `json:"env"`
	// Wrappers summarises the wrapper chain the peel consumed, outermost first.
	Wrappers []WrapperSummary `json:"wrappers,omitempty"`
	// Payloads are the indices into Surface.Payloads of the direct payloads
	// this segment handed to a nested shell, in emission order.
	Payloads []int `json:"payloads,omitempty"`

	// payload is the segment's direct nested-shell payload, surfaced flat (with
	// depth, kind and association) as Surface.Payloads. At most one is emitted.
	payload *payloadSpec
}

// Surface is the stable, quote-provenanced parse view of one shell source.
//
// When Top is true the source could not be parsed (or the variant was
// unknown): Segments is empty and Reason explains why, mirroring the
// frontend's degrade-to-⊤ rule. ParseSurface never panics and never returns an
// error for bad input.
type Surface struct {
	// Version is SurfaceVersion.
	Version string `json:"version"`
	// Variant is the dialect the source was parsed as.
	Variant Variant `json:"variant"`
	// File is the diagnostic source name the source was parsed under.
	File string `json:"file,omitempty"`
	// Top marks an unparseable source; Segments is then empty.
	Top bool `json:"top"`
	// Reason explains a Top surface.
	Reason string `json:"reason,omitempty"`
	// ErrPos is the position of a parse failure, when the parser reported one.
	ErrPos *Pos `json:"errPos,omitempty"`
	// Segments are the simple commands of the source in source order.
	Segments []Segment `json:"segments"`
	// Payloads are every nested-shell payload string, outermost first, with
	// nested payloads included and each tagged with its Depth.
	Payloads []ShellPayload `json:"payloads,omitempty"`
}

// Encode returns the canonical indented JSON of the surface. It never fails:
// the surface is a plain value, so json.MarshalIndent cannot error on it.
func (s *Surface) Encode() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}

// ParseSurface parses src as a shell program written in dialect v and returns
// its stable parse surface. name is used only for diagnostics; it is recorded
// on the returned Surface.
//
// ParseSurface never panics. An unknown variant or a parse failure is not
// returned as a Go error — it is represented as the top element ⊤: the
// returned Surface has Top=true, an explanatory Reason, and (for parse errors)
// the position at which parsing stopped, with no segments. Callers that must
// tell "parsed" from "unparseable" inspect Surface.Top.
func ParseSurface(v Variant, name, src string) *Surface {
	s := parseSurface(v, name, src)
	if !s.Top {
		attachPayloads(v, s)
	}
	return s
}

// parseSurface is ParseSurface without the nested-payload aggregation, so the
// payload walk can re-parse a payload string without recursing through itself.
func parseSurface(v Variant, name, src string) (s *Surface) {
	if _, ok := v.langVariant(); !ok {
		return topSurface(v, name, Pos{}, fmt.Sprintf("unknown shell variant %q", string(v)))
	}

	// A misbehaving parser must degrade to ⊤, never take the process down.
	defer func() {
		if r := recover(); r != nil {
			s = topSurface(v, name, Pos{}, fmt.Sprintf("internal parser panic: %v", r))
		}
	}()

	// The parser recurses per nesting level; bound it like Parse does.
	if nestingTooDeep(src) {
		return topSurface(v, name, Pos{}, "input nesting too deep")
	}

	lang, _ := v.langVariant()
	parser := syntax.NewParser(syntax.Variant(lang))
	file, err := parser.Parse(strings.NewReader(src), name)
	if err != nil {
		var p Pos
		var perr syntax.ParseError
		if errors.As(err, &perr) {
			p = fromMvdanPos(perr.Pos)
		}
		return topSurface(v, name, p, err.Error())
	}

	b := &surfaceBuilder{src: src, scope: []int{0}}
	b.stmts(file.Stmts)
	segs := b.segs
	if segs == nil {
		segs = []Segment{}
	}
	return &Surface{
		Version:  SurfaceVersion,
		Variant:  v,
		File:     name,
		Segments: segs,
	}
}

// topSurface builds the ⊤ surface: no segments, Top set, and a reason. errPos
// is attached only when it is a real (non-zero) position.
func topSurface(v Variant, name string, errPos Pos, reason string) *Surface {
	s := &Surface{
		Version:  SurfaceVersion,
		Variant:  v,
		File:     name,
		Top:      true,
		Reason:   reason,
		Segments: []Segment{},
	}
	if errPos.Line > 0 || errPos.Offset > 0 {
		ep := errPos
		s.ErrPos = &ep
	}
	return s
}

// attachPayloads flattens each segment's direct payload into Surface.Payloads
// (outermost first in source order, each followed by its nested descendants in
// pre-order, bounded by maxShellPayloadDepth) and records the association
// indices: a top-level payload carries SegmentIndex of its emitting segment and
// ParentIndex -1, a nested payload carries ParentIndex of its containing
// payload and SegmentIndex -1.
func attachPayloads(v Variant, s *Surface) {
	var out []ShellPayload
	var collect func(segs []Segment, depth, parent int, top bool)
	collect = func(segs []Segment, depth, parent int, top bool) {
		if depth > maxShellPayloadDepth {
			return
		}
		for i := range segs {
			spec := segs[i].payload
			if spec == nil {
				continue
			}
			idx := len(out)
			sp := ShellPayload{
				Text:         spec.text,
				Via:          spec.via,
				Depth:        depth,
				Kind:         spec.kind,
				SegmentIndex: -1,
				ParentIndex:  parent,
			}
			if top && parent < 0 {
				sp.SegmentIndex = i
				segs[i].Payloads = append(segs[i].Payloads, idx)
			}
			out = append(out, sp)
			if depth >= maxShellPayloadDepth || spec.text == "" {
				continue
			}
			sub := parseSurface(v, "payload", spec.text)
			if !sub.Top {
				collect(sub.Segments, depth+1, idx, false)
			}
		}
	}
	collect(s.Segments, 0, -1, true)
	s.Payloads = out
}

// ===========================================================================
// AST walk
// ===========================================================================

type surfaceBuilder struct {
	src       string
	segs      []Segment
	scope     []int
	nextGroup []int
}

// pushScope opens a grouping frame (subshell, command substitution or process
// substitution). A fresh group number is minted from a monotonic per-depth
// counter starting at 1 and never reused, so sibling groupings get distinct
// paths.
func (b *surfaceBuilder) pushScope() {
	depth := len(b.scope)
	for len(b.nextGroup) <= depth {
		b.nextGroup = append(b.nextGroup, 0)
	}
	b.nextGroup[depth]++
	b.scope = append(b.scope, b.nextGroup[depth])
}

func (b *surfaceBuilder) popScope() {
	if len(b.scope) > 1 {
		b.scope = b.scope[:len(b.scope)-1]
	}
}

// currentScope returns a copy of the current grouping path.
func (b *surfaceBuilder) currentScope() []int {
	out := make([]int, len(b.scope))
	copy(out, b.scope)
	return out
}

func (b *surfaceBuilder) stmts(ss []*syntax.Stmt) {
	for _, s := range ss {
		b.stmt(s)
	}
}

func (b *surfaceBuilder) stmt(s *syntax.Stmt) {
	if s == nil {
		return
	}
	if s.Cmd == nil {
		// A redirection-only command (`> file`): the shell performs the
		// redirection and runs nothing, so the segment has no words.
		if len(s.Redirs) > 0 {
			b.redirectOnly(s.Redirs)
		}
		return
	}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		b.call(c, s.Redirs)
		return
	case *syntax.DeclClause:
		b.decl(c, s.Redirs)
		return
	case *syntax.BinaryCmd:
		b.stmt(c.X)
		b.stmt(c.Y)
	case *syntax.Block:
		b.stmts(c.Stmts)
	case *syntax.Subshell:
		b.pushScope()
		b.stmts(c.Stmts)
		b.popScope()
	case *syntax.IfClause:
		b.ifClause(c)
	case *syntax.WhileClause:
		b.stmts(c.Cond)
		b.stmts(c.Do)
	case *syntax.ForClause:
		b.forClause(c)
	case *syntax.CaseClause:
		b.caseClause(c)
	case *syntax.FuncDecl:
		b.stmt(c.Body)
	case *syntax.TimeClause:
		b.stmt(c.Stmt)
	case *syntax.CoprocClause:
		b.stmt(c.Stmt)
	case *syntax.TestClause:
		b.scanTestExpr(c.X)
	case *syntax.TestDecl:
		if c.Description != nil {
			b.scanParts(c.Description.Parts)
		}
		b.stmt(c.Body)
	case *syntax.ArithmCmd:
		b.scanArithm(c.X)
	case *syntax.LetClause:
		for _, e := range c.Exprs {
			b.scanArithm(e)
		}
	}
	// A compound statement carries redirections of its own; the shell performs
	// them when the statement runs, so emit them as a redirect-only segment
	// after the statements inside it.
	if len(s.Redirs) > 0 {
		b.redirectOnly(s.Redirs)
	}
}

func (b *surfaceBuilder) ifClause(c *syntax.IfClause) {
	for c != nil {
		b.stmts(c.Cond)
		b.stmts(c.Then)
		c = c.Else
	}
}

// forClause walks a for/select loop: its in-list words (or the C-style header
// arithmetic), then its body.
func (b *surfaceBuilder) forClause(c *syntax.ForClause) {
	switch loop := c.Loop.(type) {
	case *syntax.WordIter:
		for _, w := range loop.Items {
			if w != nil {
				b.scanParts(w.Parts)
			}
		}
	case *syntax.CStyleLoop:
		b.scanArithm(loop.Init)
		b.scanArithm(loop.Cond)
		b.scanArithm(loop.Post)
	}
	b.stmts(c.Do)
}

// caseClause walks a case clause: the subject word, every item's patterns, then
// the item bodies.
func (b *surfaceBuilder) caseClause(c *syntax.CaseClause) {
	if c.Word != nil {
		b.scanParts(c.Word.Parts)
	}
	for _, it := range c.Items {
		if it == nil {
			continue
		}
		for _, w := range it.Patterns {
			if w != nil {
				b.scanParts(w.Parts)
			}
		}
		b.stmts(it.Stmts)
	}
}

func (b *surfaceBuilder) call(c *syntax.CallExpr, redirs []*syntax.Redirect) {
	fields := make([]Field, 0, len(c.Assigns)+len(c.Args))
	for _, a := range c.Assigns {
		fields = append(fields, b.assignField(a))
	}
	for _, w := range c.Args {
		fields = append(fields, fieldOf(b.src, w))
	}

	wrappers, wEnv, effArgs, idx := newNormalizer(b.src).unwrap(c.Args)
	seg := Segment{
		Fields:    fields,
		Redirects: b.redirects(redirs),
		Scope:     b.currentScope(),
	}
	seg.Args, seg.Env, seg.Wrappers = b.peelView(c.Assigns, wEnv, wrappers, effArgs, idx)
	seg.Name, seg.Binary = b.peeledName(effArgs, idx)
	seg.payload = b.payloadSpecFor(effArgs, wrappers, idx)
	if len(c.Args) > 0 {
		seg.Invoked = analyzeWord(b.src, c.Args[0]).text
	}
	var start, end syntax.Pos
	if len(c.Assigns) > 0 {
		start = c.Assigns[0].Pos()
		end = c.Assigns[len(c.Assigns)-1].End()
	}
	if len(c.Args) > 0 {
		if !start.IsValid() {
			start = c.Args[0].Pos()
		}
		end = c.Args[len(c.Args)-1].End()
	}
	seg.Pos, seg.End = b.span(start, end, redirs)
	seg.Text = strings.TrimSpace(b.slice(seg.Pos, seg.End))
	b.segs = append(b.segs, seg)

	// Command substitutions and process substitutions execute too: emit their
	// own segments after the enclosing command.
	for _, a := range c.Assigns {
		b.scanAssign(a)
	}
	for _, w := range c.Args {
		if w != nil {
			b.scanParts(w.Parts)
		}
	}
	b.scanRedirs(redirs)
}

func (b *surfaceBuilder) decl(c *syntax.DeclClause, redirs []*syntax.Redirect) {
	fields := make([]Field, 0, 1+len(c.Args))
	args := make([]Field, 0, len(c.Args))
	name := ""
	if c.Variant != nil {
		name = c.Variant.Value
		fields = append(fields, Field{
			Text:  name,
			Quote: QuoteKindNone,
			Pos:   fromMvdanPos(c.Variant.Pos()),
			End:   fromMvdanPos(c.Variant.End()),
		})
	}
	for _, a := range c.Args {
		f := b.assignField(a)
		fields = append(fields, f)
		args = append(args, f)
	}
	seg := Segment{
		Fields:    fields,
		Redirects: b.redirects(redirs),
		Scope:     b.currentScope(),
		Args:      args,
		Env:       []Field{},
		Invoked:   name,
		Name:      name,
		Binary:    name,
	}
	seg.Pos, seg.End = b.span(c.Pos(), c.End(), redirs)
	seg.Text = strings.TrimSpace(b.slice(seg.Pos, seg.End))
	b.segs = append(b.segs, seg)
	for _, a := range c.Args {
		b.scanAssign(a)
	}
	b.scanRedirs(redirs)
}

// scanParts emits the segments of command and process substitutions nested in
// a word. It does not emit anything for expansions that run no command.
func (b *surfaceBuilder) scanParts(parts []syntax.WordPart) {
	for _, p := range parts {
		switch v := p.(type) {
		case *syntax.CmdSubst:
			b.pushScope()
			b.stmts(v.Stmts)
			b.popScope()
		case *syntax.ProcSubst:
			b.pushScope()
			b.stmts(v.Stmts)
			b.popScope()
		case *syntax.DblQuoted:
			b.scanParts(v.Parts)
		case *syntax.ParamExp:
			// ${x:-$(cmd)}, ${x/pat/$(cmd)}, ${x:$(cmd):1}: the value words and
			// arithmetic operands can hold a command substitution.
			b.scanArithm(v.Index)
			if v.Slice != nil {
				b.scanArithm(v.Slice.Offset)
				b.scanArithm(v.Slice.Length)
			}
			if v.Repl != nil {
				if v.Repl.Orig != nil {
					b.scanParts(v.Repl.Orig.Parts)
				}
				if v.Repl.With != nil {
					b.scanParts(v.Repl.With.Parts)
				}
			}
			if v.Exp != nil && v.Exp.Word != nil {
				b.scanParts(v.Exp.Word.Parts)
			}
		case *syntax.ArithmExp:
			b.scanArithm(v.X)
		}
	}
}

// scanTestExpr walks a `[[ … ]]` test expression for command and process
// substitutions in its operand words.
func (b *surfaceBuilder) scanTestExpr(x syntax.TestExpr) {
	switch v := x.(type) {
	case nil:
		return
	case *syntax.Word:
		b.scanParts(v.Parts)
	case *syntax.BinaryTest:
		b.scanTestExpr(v.X)
		b.scanTestExpr(v.Y)
	case *syntax.UnaryTest:
		b.scanTestExpr(v.X)
	case *syntax.ParenTest:
		b.scanTestExpr(v.X)
	}
}

// scanAssign walks an assignment for substitutions in its subscript, value and
// array elements.
func (b *surfaceBuilder) scanAssign(a *syntax.Assign) {
	if a == nil {
		return
	}
	b.scanArithm(a.Index)
	if a.Value != nil {
		b.scanParts(a.Value.Parts)
	}
	b.scanArray(a.Array)
}

func (b *surfaceBuilder) scanArray(arr *syntax.ArrayExpr) {
	if arr == nil {
		return
	}
	for _, e := range arr.Elems {
		if e == nil {
			continue
		}
		b.scanArithm(e.Index)
		if e.Value != nil {
			b.scanParts(e.Value.Parts)
		}
	}
}

// scanRedirs walks redirection words and here-document bodies for command and
// process substitutions.
func (b *surfaceBuilder) scanRedirs(redirs []*syntax.Redirect) {
	for _, r := range redirs {
		if r == nil {
			continue
		}
		if r.Word != nil {
			b.scanParts(r.Word.Parts)
		}
		if r.Hdoc != nil {
			b.scanParts(r.Hdoc.Parts)
		}
	}
}

// scanArithm walks an arithmetic expression for command substitutions.
func (b *surfaceBuilder) scanArithm(x syntax.ArithmExpr) {
	switch v := x.(type) {
	case nil:
		return
	case *syntax.Word:
		b.scanParts(v.Parts)
	case *syntax.BinaryArithm:
		b.scanArithm(v.X)
		b.scanArithm(v.Y)
	case *syntax.UnaryArithm:
		b.scanArithm(v.X)
	case *syntax.ParenArithm:
		b.scanArithm(v.X)
	}
}

func (b *surfaceBuilder) assignField(a *syntax.Assign) Field {
	if a == nil {
		return Field{Quote: QuoteKindNone}
	}
	f := Field{Quote: QuoteKindNone}
	if a.Name != nil {
		f.Text = a.Name.Value
	}
	// An array-element assignment writes the element its subscript names, so
	// the subscript is part of the assignment text: dropping it reported
	// `a[0]=v` as `a=v`, corrupting the word a consumer reads.
	if a.Index != nil {
		f.Text += "[" + rawNode(b.src, a.Index) + "]"
	}
	switch {
	case a.Append:
		f.Text += "+="
	case a.Naked:
	default:
		f.Text += "="
	}
	if a.Value != nil {
		v := analyzeWord(b.src, a.Value)
		f.Text += v.text
		f.Quote = v.kind
		f.Quoted = v.quoted
		f.LiteralDollar = v.literalDollar
	} else if a.Array != nil {
		f.Text += rawNode(b.src, a.Array)
	}
	f.Pos = fromMvdanPos(a.Pos())
	f.End = fromMvdanPos(a.End())
	if a.Naked {
		f.Text = strings.TrimSuffix(f.Text, "=")
	}
	return f
}

func fieldOf(src string, w *syntax.Word) Field {
	v := analyzeWord(src, w)
	f := Field{
		Text:          v.text,
		Quote:         v.kind,
		Quoted:        v.quoted,
		LiteralDollar: v.literalDollar,
	}
	if w != nil && len(w.Parts) > 0 {
		f.Pos = fromMvdanPos(w.Pos())
		f.End = fromMvdanPos(w.End())
	}
	return f
}

func (b *surfaceBuilder) redirects(rs []*syntax.Redirect) []RedirectOp {
	if len(rs) == 0 {
		return nil
	}
	out := make([]RedirectOp, 0, len(rs))
	for _, r := range rs {
		if r == nil {
			continue
		}
		op := RedirectOp{
			Op:  r.Op.String(),
			Pos: fromMvdanPos(r.Pos()),
		}
		if r.N != nil {
			op.Fd = r.N.Value
		}
		if r.Word != nil {
			v := analyzeWord(b.src, r.Word)
			op.Target = v.text
			if v.text != "" {
				op.TargetQuote = v.kind
			}
		}
		if r.Hdoc != nil {
			op.Body = heredocBody(rawNode(b.src, r.Hdoc), op.Target, r.Op == syntax.DashHdoc)
		}
		out = append(out, op)
	}
	return out
}

// heredocBody returns the here-document body text. mvdan's Hdoc word spans the
// body and the terminator line; the shell feeds the body only, so the final
// line is dropped when it is the delimiter (leading tabs stripped for <<-).
func heredocBody(raw, delim string, stripTabs bool) string {
	if delim == "" || raw == "" {
		return raw
	}
	line := raw
	body := ""
	if i := strings.LastIndexByte(raw, '\n'); i >= 0 {
		line = raw[i+1:]
		body = raw[:i+1]
	}
	if stripTabs {
		line = strings.TrimLeft(line, "\t")
	}
	if line != delim {
		return raw
	}
	return body
}

// redirectOnly emits the segment of a command that consists solely of
// redirections (`> file`): no words and no nested-shell payload, just the
// redirections and their (possibly command-substituting) words.
func (b *surfaceBuilder) redirectOnly(redirs []*syntax.Redirect) {
	seg := Segment{
		Fields:    []Field{},
		Redirects: b.redirects(redirs),
		Scope:     b.currentScope(),
		Args:      []Field{},
		Env:       []Field{},
	}
	seg.Pos, seg.End = b.span(syntax.Pos{}, syntax.Pos{}, redirs)
	seg.Text = strings.TrimSpace(b.slice(seg.Pos, seg.End))
	b.segs = append(b.segs, seg)
	b.scanRedirs(redirs)
}

// span returns the source extent of a command: from the earlier of the
// command and its first redirection to the later of the command and its last
// redirection. Invalid positions are ignored.
func (b *surfaceBuilder) span(start, end syntax.Pos, redirs []*syntax.Redirect) (Pos, Pos) {
	a := start
	z := end
	for _, r := range redirs {
		if r == nil {
			continue
		}
		rp := r.Pos()
		re := r.End()
		if a.IsValid() && rp.IsValid() && rp.Offset() < a.Offset() {
			a = rp
		}
		if !a.IsValid() && rp.IsValid() {
			a = rp
		}
		if re.IsValid() && (!z.IsValid() || re.Offset() > z.Offset()) {
			z = re
		}
	}
	return fromMvdanPos(a), fromMvdanPos(z)
}

// slice returns the source text spanned by [lo, hi), clamped to the source.
func (b *surfaceBuilder) slice(lo, hi Pos) string {
	if lo.Offset < 0 || hi.Offset > len(b.src) || lo.Offset > hi.Offset {
		return ""
	}
	return b.src[lo.Offset:hi.Offset]
}

// peeledName returns the command name after the frontend's wrapper peel and
// its basename, when statically known. idx is the peel's effective-command
// index; an idx at the end of effArgs means the peel consumed the whole line.
func (b *surfaceBuilder) peeledName(effArgs []*syntax.Word, idx int) (string, string) {
	if idx < 0 || idx >= len(effArgs) {
		return "", ""
	}
	name, ok := staticWord(b.src, effArgs[idx])
	if !ok {
		return "", ""
	}
	return name, path.Base(name)
}

// peelView derives the v2 peeled command view from one unwrap result: the
// post-peel argument fields, the bound environment (leading assignments then
// wrapper-supplied assignments in peel order) and the wrapper chain summary.
func (b *surfaceBuilder) peelView(leading []*syntax.Assign, wEnv []*Assign, wrappers []*Wrapper, effArgs []*syntax.Word, idx int) ([]Field, []Field, []WrapperSummary) {
	args := make([]Field, 0)
	if idx >= 0 && idx < len(effArgs) {
		for _, w := range effArgs[idx+1:] {
			args = append(args, fieldOf(b.src, w))
		}
	}

	env := make([]Field, 0, len(leading)+len(wEnv))
	for _, a := range leading {
		env = append(env, b.assignField(a))
	}
	for _, a := range wEnv {
		env = append(env, b.wrapperAssignField(a))
	}

	var summaries []WrapperSummary
	for _, w := range wrappers {
		if w == nil {
			continue
		}
		sm := WrapperSummary{Name: w.Name}
		if len(w.Options) > 0 {
			sm.Options = append([]string(nil), w.Options...)
		}
		if len(w.rawArgs) > 0 {
			for _, rw := range w.rawArgs {
				sm.Args = append(sm.Args, fieldOf(b.src, rw))
			}
		} else {
			for _, nw := range w.Args {
				sm.Args = append(sm.Args, fieldFromNormalizedWord(nw))
			}
		}
		summaries = append(summaries, sm)
	}
	return args, env, summaries
}

// wrapperAssignField returns the Field of a wrapper-introduced environment
// assignment. The peel records the source word, so the word's quote provenance
// (including LiteralDollar) is recovered exactly; the Assign fields are a
// defensive fallback.
func (b *surfaceBuilder) wrapperAssignField(a *Assign) Field {
	if a == nil {
		return Field{Quote: QuoteKindNone}
	}
	if a.rawWord != nil {
		return fieldOf(b.src, a.rawWord)
	}
	f := Field{Text: a.Name + "=", Quote: QuoteKindNone, Pos: a.Pos}
	if a.Value != nil {
		f.Text += a.Value.Value
	}
	return f
}

// fieldFromNormalizedWord is the defensive fallback for a wrapper positional
// operand whose raw syntax word is absent (a synthesized brace-alternative
// word carries no provenance beyond its literal text).
func fieldFromNormalizedWord(w *Word) Field {
	if w == nil {
		return Field{Quote: QuoteKindNone}
	}
	return Field{Text: w.Value, Quote: QuoteKindNone, Pos: w.Pos}
}

// ===========================================================================
// Shell payloads
// ===========================================================================

// shellNames are the shells whose -c operand is code for a nested shell. The
// set mirrors the exec-side shellProgramShells so the surface and the analysis
// agree on which invocations carry sh-compatible code.
var shellNames = map[string]bool{
	"sh":    true,
	"bash":  true,
	"dash":  true,
	"ash":   true,
	"zsh":   true,
	"ksh":   true,
	"ksh93": true,
}

// payloadSpec is the direct nested-shell payload of one segment: the code the
// next shell level runs, the binary of the runner that carried it and the
// runner form. At most one direct payload is emitted per segment.
type payloadSpec struct {
	text string
	via  string
	kind PayloadKind
}

// payloadSpec returns the nested-shell payload a command hands on. Wrapper
// forms win outermost-first: a peeled wrapper's command-string value, a peeled
// watch's operand, or env's -S split string; then the effective command's own
// form: a command-string wrapper's -c/--command value, a shell's -c operand,
// eval's argument list, watch's operand or env's -S split string. A payload
// that is not statically known yields nil: the surface reports syntax it can
// bound, never a guess.
func (b *surfaceBuilder) payloadSpecFor(effArgs []*syntax.Word, wrappers []*Wrapper, idx int) *payloadSpec {
	for _, w := range wrappers {
		if w == nil {
			continue
		}
		if text, literal, present := wrapperOptionsCommandString(w.Name, w.Options); present && literal && text != "" {
			return &payloadSpec{text: text, via: w.Name, kind: PayloadKindCommandString}
		}
		switch w.Name {
		case "env":
			if spec := b.envSplitPayload(effArgs, w.wordIndex); spec != nil {
				return spec
			}
		case "watch":
			if spec := b.watchPayload(effArgs, w.wordIndex); spec != nil {
				return spec
			}
		}
	}
	if spec := b.commandStringPayloadAt(effArgs, 0); spec != nil {
		return spec
	}
	if idx < 0 || idx >= len(effArgs) {
		return nil
	}
	if spec := b.commandStringPayloadAt(effArgs, idx); spec != nil {
		return spec
	}
	name, ok := staticWord(b.src, effArgs[idx])
	if !ok {
		return nil
	}
	base := path.Base(name)
	switch {
	case shellNames[base]:
		if text, ok := b.shellDashCPayload(effArgs[idx+1:]); ok {
			return &payloadSpec{text: text, via: base, kind: PayloadKindShellC}
		}
	case base == "eval":
		if text, ok := b.evalPayload(effArgs[idx+1:]); ok {
			return &payloadSpec{text: text, via: base, kind: PayloadKindEval}
		}
	case base == "env":
		return b.envSplitPayload(effArgs, idx)
	case base == "watch":
		return b.watchPayload(effArgs, idx)
	}
	return nil
}

// commandStringPayloadAt extracts the -c/--command value of a command-string
// wrapper (su, runuser, script, flock) starting at args[start]. Only the
// wrapper's own option prefix is scanned: the first positional operand that is
// not one of the wrapper's fixed positional words (su's user, script's file,
// flock's file) ends the scan, so an inner command's options (`su postgres psql
// -c …`) are never mistaken for the wrapper's.
func (b *surfaceBuilder) commandStringPayloadAt(args []*syntax.Word, start int) *payloadSpec {
	if start < 0 || start >= len(args) {
		return nil
	}
	name, ok := staticWord(b.src, args[start])
	if !ok {
		return nil
	}
	base := path.Base(name)
	opts := wrapperCommandStringOpts[base]
	if opts == nil {
		return nil
	}
	var (
		valueOpts   map[string]bool
		fixedLeft   int
		fixedUnless map[string]bool
	)
	if spec, ok := wrapperPositionalPayload[base]; ok {
		valueOpts, fixedLeft, fixedUnless = spec.valueOpts, spec.fixed, spec.fixedUnless
	} else if spec := wrapperSpecs[base]; spec != nil {
		valueOpts, fixedLeft, fixedUnless = spec.valueOpts, spec.fixedArgs, spec.fixedUnless
	}
	fixedSupplied := false
	for i := start + 1; i < len(args); i++ {
		v, ok := staticWord(b.src, args[i])
		if !ok {
			return nil
		}
		if v == "--" {
			// The wrapper's option prefix ends at `--`; an option after it
			// belongs to the positional command, not the wrapper.
			return nil
		}
		if v == "-" {
			// su's login flag (a bare dash) is not a positional operand.
			continue
		}
		if !strings.HasPrefix(v, "-") {
			if !fixedSupplied && fixedLeft > 0 {
				fixedLeft--
				continue
			}
			return nil
		}
		spec, val, _ := splitOptionWord(v)
		if spec != v {
			// Attached option value (`--command=id`, `-cid`, `--shell=/bin/sh`).
			if opts[spec] {
				if val == "" {
					return nil
				}
				return &payloadSpec{text: val, via: base, kind: PayloadKindCommandString}
			}
			if fixedUnless[spec] {
				fixedSupplied = true
			}
			continue
		}
		if opts[v] {
			if i+1 >= len(args) {
				return nil
			}
			text, ok := staticWord(b.src, args[i+1])
			if !ok {
				return nil
			}
			return &payloadSpec{text: text, via: base, kind: PayloadKindCommandString}
		}
		// A non-payload option: skip its value when it takes one.
		optName, optAttached := v, false
		if strings.HasPrefix(v, "--") {
			if k := strings.IndexByte(v, '='); k > 0 {
				optName, optAttached = v[:k], true
			}
		} else if len(v) > 2 && valueOpts[v[:2]] {
			optName, optAttached = v[:2], true
		}
		if fixedUnless[optName] {
			fixedSupplied = true
		}
		if valueOpts[optName] && !optAttached {
			i++
		}
	}
	return nil
}

// shellDashCPayload extracts a shell's -c operand from its option words,
// mirroring the exec-side shellCommandString grammar: cluster letters are
// processed one by one (letters after `c` are more flags, never an attached
// command string), `-o`/`-O` and `--rcfile`/`--init-file` consume a value,
// `--` ends the options, `+`-prefixed words are options too, and the command
// string is the first operand after all option words when `-c` was seen.
func (b *surfaceBuilder) shellDashCPayload(args []*syntax.Word) (string, bool) {
	cSeen := false
	for i := 0; i < len(args); i++ {
		v, ok := staticWord(b.src, args[i])
		if !ok {
			return "", false
		}
		if v == "--" {
			if cSeen && i+1 < len(args) {
				return staticWord(b.src, args[i+1])
			}
			return "", false
		}
		if v == "-" || len(v) == 0 || (v[0] != '-' && v[0] != '+') {
			// The first operand: the command string when `-c` was given,
			// otherwise a script operand (and there is no -c to find).
			if cSeen {
				return v, true
			}
			return "", false
		}
		if strings.HasPrefix(v, "--") {
			if v == "--rcfile" || v == "--init-file" {
				i++
			}
			continue
		}
		body, consumesNext := v[1:], false
		for j := 0; j < len(body); j++ {
			switch body[j] {
			case 'c':
				cSeen = true
			case 'o', 'O':
				// A value-taking option (`-o errexit`, `-O extglob`,
				// `-opipefail`): the rest of the word is the value, or the
				// next word when none is attached.
				if j+1 >= len(body) {
					consumesNext = true
				}
				j = len(body)
			}
		}
		if consumesNext {
			i++
		}
	}
	return "", false
}

// evalPayload returns eval's statically known argument list joined the way
// eval concatenates its arguments with spaces.
func (b *surfaceBuilder) evalPayload(args []*syntax.Word) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(args))
	for _, w := range args {
		v, ok := staticWord(b.src, w)
		if !ok {
			return "", false
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, " "), true
}

// envSplitPayload extracts env's -S/--split-string payload. It scans env's own
// option prefix starting after the env word at words[envIdx]: value-taking
// options consume their value, short-option clusters decompose left-to-right,
// long options resolve through their unambiguous getopt_long prefix, and the
// scan ends at `--`, a lone `-`, the first operand (including a NAME=VALUE
// assignment), or a long spelling that names no single env option — so a -S
// after that operand belongs to the wrapped command. The payload text is the
// split string's performed text followed by each trailing operand re-quoted
// as one POSIX single-quoted word; any empty or dynamic contributing word
// yields no payload.
func (b *surfaceBuilder) envSplitPayload(words []*syntax.Word, envIdx int) *payloadSpec {
	if envIdx < 0 || envIdx >= len(words) {
		return nil
	}
	i := envIdx + 1
	for i < len(words) {
		v, ok := staticWord(b.src, words[i])
		if !ok {
			return nil
		}
		if v == "--" || v == "-" || v == "" || !strings.HasPrefix(v, "-") {
			return nil
		}
		if strings.HasPrefix(v, "--") {
			// Long options resolve the way getopt_long resolves them: an
			// unambiguous prefix names the option, so `--s=V`, `--split-s V`
			// and `--split-str V` are the split string too. A spelling that
			// binds to no env option, or to several, leaves the words after
			// it unplaced: no payload is surfaced (never a guess).
			name, val, attached, ok := envResolveLongOption(v)
			if !ok {
				return nil
			}
			switch name {
			case envSplitStringLong:
				if attached {
					return b.finishEnvSplit(words, i+1, val)
				}
				if i+1 >= len(words) {
					return nil
				}
				sv, ok := staticWord(b.src, words[i+1])
				if !ok {
					return nil
				}
				return b.finishEnvSplit(words, i+2, sv)
			case "--unset", "--chdir", "--argv0", "--env0-from":
				if attached {
					i++
				} else {
					i += 2
				}
			default:
				i++
			}
			continue
		}
		body := v[1:]
		consumedNext := false
		for k := 0; k < len(body); k++ {
			switch body[k] {
			case 'S':
				rest := body[k+1:]
				if rest != "" {
					return b.finishEnvSplit(words, i+1, rest)
				}
				if i+1 >= len(words) {
					return nil
				}
				sv, ok := staticWord(b.src, words[i+1])
				if !ok {
					return nil
				}
				return b.finishEnvSplit(words, i+2, sv)
			case 'u', 'C', 'P', 'a':
				if body[k+1:] == "" {
					consumedNext = true
				}
				k = len(body)
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	return nil
}

// finishEnvSplit builds the env-s payload text from the split string value and
// the remaining operand words re-quoted as POSIX single-quoted words. The
// split string may itself be empty (no payload); every trailing operand must be
// static.
func (b *surfaceBuilder) finishEnvSplit(words []*syntax.Word, trailingStart int, split string) *payloadSpec {
	if split == "" {
		return nil
	}
	var sb strings.Builder
	sb.WriteString(split)
	for i := trailingStart; i < len(words); i++ {
		v, ok := staticWord(b.src, words[i])
		if !ok {
			return nil
		}
		sb.WriteByte(' ')
		sb.WriteString(shellSingleQuote(v))
	}
	return &payloadSpec{text: sb.String(), via: "env", kind: PayloadKindEnvS}
}

// shellSingleQuote writes s as one POSIX single-quoted word (interior
// apostrophes written as '\”).
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// watchPayload extracts watch's operand payload. It skips watch's own option
// prefix using the frontend's watch wrapper spec (-n/--interval take the next
// word as their value, attached --interval=… stays in the same word, every
// other -prefixed word is a flag, -- ends the option run), then joins the
// remaining operand words with single spaces using their performed text. All
// operand words must be static; a blank operand yields no payload.
func (b *surfaceBuilder) watchPayload(words []*syntax.Word, watchIdx int) *payloadSpec {
	if watchIdx < 0 || watchIdx >= len(words) {
		return nil
	}
	i := watchIdx + 1
	for i < len(words) {
		v, ok := staticWord(b.src, words[i])
		if !ok {
			return nil
		}
		if v == "--" || v == "-" {
			i++
			break
		}
		if !strings.HasPrefix(v, "-") {
			break
		}
		switch {
		case v == "-n" || v == "--interval":
			i += 2
		default:
			// A longer short token such as -n5 and attached --interval=… are
			// single flag words, matching the frontend peel and watch(1).
			i++
		}
	}
	if i > len(words) {
		i = len(words)
	}
	if i >= len(words) {
		return nil
	}
	parts := make([]string, 0, len(words)-i)
	for _, w := range words[i:] {
		v, ok := staticWord(b.src, w)
		if !ok {
			return nil
		}
		parts = append(parts, v)
	}
	text := strings.Join(parts, " ")
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return &payloadSpec{text: text, via: "watch", kind: PayloadKindWatch}
}

// splitOptionWord splits an option word into its spec and an attached value,
// matching the spelling the command-string wrapper tables use.
func splitOptionWord(v string) (spec, val string, attached bool) {
	if k := strings.IndexByte(v, '='); k > 0 && strings.HasPrefix(v, "--") {
		return v[:k], v[k+1:], true
	}
	if strings.HasPrefix(v, "-c") && len(v) > 2 && !strings.HasPrefix(v, "--") {
		return "-c", v[2:], true
	}
	return v, "", false
}

// ===========================================================================
// Word flattening with quote provenance
// ===========================================================================

// wordView is the flattened form of a word.
type wordView struct {
	text          string
	kind          QuoteKind
	quoted        bool
	literalDollar bool
}

type wordScan struct {
	single        bool
	double        bool
	ansi          bool
	escaped       bool
	unquoted      bool
	literalDollar bool
}

func (s *wordScan) kind() QuoteKind {
	n := 0
	kind := QuoteKindNone
	if s.single {
		n++
		kind = QuoteKindSingle
	}
	if s.double {
		n++
		kind = QuoteKindDouble
	}
	if s.ansi {
		n++
		kind = QuoteKindANSI
	}
	if n == 0 {
		return QuoteKindNone
	}
	if n > 1 || s.unquoted {
		return QuoteKindMixed
	}
	return kind
}

func (s *wordScan) anyQuoted() bool {
	return s.single || s.double || s.ansi || s.escaped
}

// analyzeWord flattens w into its performed text without performing
// expansions: quoting is removed, escapes are applied, and expansion parts
// keep their written form.
func analyzeWord(src string, w *syntax.Word) wordView {
	if w == nil || len(w.Parts) == 0 {
		return wordView{kind: QuoteKindNone}
	}
	var st wordScan
	text := flattenParts(src, w.Parts, false, &st)
	return wordView{
		text:          text,
		kind:          st.kind(),
		quoted:        st.anyQuoted(),
		literalDollar: st.literalDollar,
	}
}

func flattenParts(src string, parts []syntax.WordPart, inDouble bool, st *wordScan) string {
	var b strings.Builder
	for _, p := range parts {
		switch v := p.(type) {
		case *syntax.Lit:
			if inDouble {
				b.WriteString(unescapeDoubleQuoted(v.Value, st))
			} else {
				if v.Value != "" {
					st.unquoted = true
				}
				b.WriteString(unescapeBare(v.Value, st))
			}
		case *syntax.SglQuoted:
			if v.Dollar {
				st.ansi = true
				if strings.IndexByte(v.Value, '$') >= 0 {
					st.literalDollar = true
				}
				b.WriteString(decodeANSIC(v.Value))
				continue
			}
			st.single = true
			if strings.IndexByte(v.Value, '$') >= 0 {
				st.literalDollar = true
			}
			b.WriteString(v.Value)
		case *syntax.DblQuoted:
			st.double = true
			b.WriteString(flattenParts(src, v.Parts, true, st))
		default:
			if !inDouble {
				st.unquoted = true
			}
			b.WriteString(rawNode(src, p))
		}
	}
	return b.String()
}

// unescapeBare applies the outside-quote backslash rule: a backslash escapes
// exactly the next byte. A backslash before '$' makes the dollar literal.
func unescapeBare(s string, st *wordScan) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			st.escaped = true
			c := s[i+1]
			if c == '$' {
				st.literalDollar = true
			}
			b.WriteByte(c)
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unescapeDoubleQuoted applies the double-quote backslash rule: a backslash
// is special only before '$', '`', '"', '\\' or a newline; otherwise it stays
// a literal byte.
func unescapeDoubleQuoted(s string, st *wordScan) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			c := s[i+1]
			switch c {
			case '$', '`', '"', '\\':
				st.escaped = true
				if c == '$' {
					st.literalDollar = true
				}
				b.WriteByte(c)
				i++
				continue
			case '\n':
				// Line continuation inside double quotes: the pair is
				// deleted.
				st.escaped = true
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeANSIC decodes the body of a $'…' ANSI-C word. Unknown escapes keep
// their backslash, as bash does.
func decodeANSIC(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			b.WriteByte(0x07)
		case 'b':
			b.WriteByte(0x08)
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte(0x0c)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte(0x0b)
		case '\\', '\'', '"', '?':
			b.WriteByte(e)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			val := int(e - '0')
			for n := 1; n < 3 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7'; n++ {
				i++
				val = val*8 + int(s[i]-'0')
			}
			b.WriteByte(byte(val))
		case 'x':
			val, n := 0, 0
			for n < 2 && i+1 < len(s) && isHexDigit(s[i+1]) {
				i++
				val = val*16 + hexValue(s[i])
				n++
			}
			if n == 0 {
				b.WriteString(`\x`)
			} else {
				b.WriteByte(byte(val))
			}
		case 'u', 'U':
			max := 4
			if e == 'U' {
				max = 8
			}
			val, n := 0, 0
			for n < max && i+1 < len(s) && isHexDigit(s[i+1]) {
				i++
				val = val*16 + hexValue(s[i])
				n++
			}
			if n == 0 {
				b.WriteByte('\\')
				b.WriteByte(e)
			} else {
				b.WriteRune(rune(val))
			}
		case 'c':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i] & 0x1f)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

// staticWord returns the performed text of w when the word is fully static (no
// expansion parts), and false otherwise.
func staticWord(src string, w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 || !staticParts(w.Parts) {
		return "", false
	}
	return analyzeWord(src, w).text, true
}

func staticParts(parts []syntax.WordPart) bool {
	for _, p := range parts {
		switch v := p.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if !staticParts(v.Parts) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// rawNode returns the source text spanned by n, clamped to src.
func rawNode(src string, n syntax.Node) string {
	if n == nil {
		return ""
	}
	a, z := n.Pos(), n.End()
	if !a.IsValid() || !z.IsValid() {
		return ""
	}
	lo, hi := int(a.Offset()), int(z.Offset())
	if lo < 0 {
		lo = 0
	}
	if hi > len(src) {
		hi = len(src)
	}
	if lo > hi {
		return ""
	}
	return src[lo:hi]
}
