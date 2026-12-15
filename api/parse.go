package api

import "github.com/v0lka/flowsh/internal/analysis"

// The parse surface is the second public surface of the embedding API, beside
// the analysis report: a quote-provenanced view of a shell source's segments,
// fields, redirections and nested-shell payloads. Like the report surface it
// adds no behaviour of its own — every type is an alias of the composition
// facade's, every constant a copy, and every function a one-line forwarder —
// so an embedding caller sees exactly the parse surface the flowsh frontend
// produces. See specs/contracts/parse.md.

// Surface is the stable parse-surface view of a shell source: its simple
// commands, their words with quote provenance, their redirections (including
// here-document bodies) and the code handed to nested shells. It is an alias
// of analysis.Surface.
type Surface = analysis.Surface

// Variant names the shell dialect a Surface was parsed as ("bash" or "posix").
// It is an alias of analysis.Variant.
type Variant = analysis.Variant

const (
	// VariantBash is GNU Bash, the default shell dialect.
	VariantBash = analysis.VariantBash
	// VariantPOSIX is the POSIX shell (a.k.a. sh).
	VariantPOSIX = analysis.VariantPOSIX
)

// Segment is one simple command of a parsed shell source. It is an alias of
// analysis.Segment.
type Segment = analysis.Segment

// Field is one shell word of a Segment with its quoting provenance. It is an
// alias of analysis.Field.
type Field = analysis.Field

// RedirectOp is one redirection of a Segment's statement: the operator as
// written, the target word and, for a here-document, its body. It is an alias
// of analysis.RedirectOp.
type RedirectOp = analysis.RedirectOp

// ShellPayload is one piece of shell code handed to a nested shell (a -c
// operand, an eval argument list, an env -S split string or a watch operand).
// It is an alias of analysis.ShellPayload.
type ShellPayload = analysis.ShellPayload

// PayloadKind names the runner form that handed a ShellPayload to a nested
// shell. It is an alias of analysis.PayloadKind.
type PayloadKind = analysis.PayloadKind

// WrapperSummary is one wrapper consumed by the frontend peel. It is an alias
// of analysis.WrapperSummary.
type WrapperSummary = analysis.WrapperSummary

// QuoteKind names the quoting provenance of a word. It is an alias of
// analysis.QuoteKind.
type QuoteKind = analysis.QuoteKind

// QuoteState is the lexical quoting context walked by QuoteStepper. It is an
// alias of analysis.QuoteState.
type QuoteState = analysis.QuoteState

// QuoteStepper is a byte-level shell quote tracker: one state machine that
// classifies command text byte by byte (quote delimiters, ANSI-C $'…' words,
// escape pairs and live syntax). It is an alias of analysis.QuoteStepper.
type QuoteStepper = analysis.QuoteStepper

const (
	// SurfaceVersion tags the parse-surface contract ("parse-surface/v2"). It
	// is bumped when the shape of a Surface field changes, independently of
	// ToolVersion.
	SurfaceVersion = analysis.SurfaceVersion

	// PayloadKindShellC, PayloadKindCommandString, PayloadKindEval,
	// PayloadKindEnvS and PayloadKindWatch are the ShellPayload runner kinds.
	PayloadKindShellC        = analysis.PayloadKindShellC
	PayloadKindCommandString = analysis.PayloadKindCommandString
	PayloadKindEval          = analysis.PayloadKindEval
	PayloadKindEnvS          = analysis.PayloadKindEnvS
	PayloadKindWatch         = analysis.PayloadKindWatch

	// QuoteNone, QuoteSingle, QuoteDouble and QuoteANSIC are the QuoteStepper
	// quoting contexts.
	QuoteNone   = analysis.QuoteNone
	QuoteSingle = analysis.QuoteSingle
	QuoteDouble = analysis.QuoteDouble
	QuoteANSIC  = analysis.QuoteANSIC

	// QuoteKindNone, QuoteKindSingle, QuoteKindDouble, QuoteKindANSI and
	// QuoteKindMixed are the quoting kinds a Field or redirect target reports.
	QuoteKindNone   = analysis.QuoteKindNone
	QuoteKindSingle = analysis.QuoteKindSingle
	QuoteKindDouble = analysis.QuoteKindDouble
	QuoteKindANSI   = analysis.QuoteKindANSI
	QuoteKindMixed  = analysis.QuoteKindMixed
)

// ErrParseUnsupportedLang reports that Parse was asked for a dialect that has
// no shell parse surface (PowerShell or JavaScript).
var ErrParseUnsupportedLang = analysis.ErrParseUnsupportedLang

// Parse parses src in dialect lang and returns its stable parse surface. It
// sits beside Analyze: Analyze reports what a program's effects are, Parse
// reports what the program is made of.
//
// Parse accepts LangBash and LangPOSIX. For those dialects it never returns an
// error for bad input: an unparseable source degrades to the top element ⊤ with
// Surface.Top set and Surface.Reason explaining why. For every other Lang it
// returns nil and an error wrapping ErrParseUnsupportedLang.
func Parse(lang Lang, src string) (*Surface, error) { return analysis.Parse(lang, src) }
