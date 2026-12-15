package analysis

import (
	"errors"
	"fmt"

	"github.com/v0lka/flowsh/front/bash"
)

// The parse surface is the quote-provenanced syntax view of a shell source
// (segments, fields with quote provenance, redirection operators with bodies,
// and nested-shell payloads). It is implemented by front/bash and re-exported
// here so the public api package can forward it without importing a frontend
// directly: api stays a thin alias/forwarding layer over this facade, exactly
// as it is for the report.
//
// The surface is shell-only. Parse accepts the two shell dialects the bash
// frontend models (bash and posix) and reports ErrParseUnsupportedLang for
// every other Lang; those dialects have their own frontends and no shell
// surface.

// Surface is the stable parse-surface view of a shell source. It is an alias
// of bash.Surface.
type Surface = bash.Surface

// Variant names the shell dialect a Surface was parsed as. It is an alias of
// bash.Variant.
type Variant = bash.Variant

const (
	// VariantBash is GNU Bash, the default dialect.
	VariantBash = bash.Bash
	// VariantPOSIX is the POSIX shell (a.k.a. sh).
	VariantPOSIX = bash.POSIX
)

// Segment is one simple command of a parsed shell source. It is an alias of
// bash.Segment.
type Segment = bash.Segment

// Field is one shell word with its quoting provenance. It is an alias of
// bash.Field.
type Field = bash.Field

// RedirectOp is one redirection with its operator, target and here-document
// body. It is an alias of bash.RedirectOp.
type RedirectOp = bash.RedirectOp

// ShellPayload is one piece of shell code handed to a nested shell. It is an
// alias of bash.ShellPayload.
type ShellPayload = bash.ShellPayload

// PayloadKind names the runner form that handed a ShellPayload to a nested
// shell. It is an alias of bash.PayloadKind.
type PayloadKind = bash.PayloadKind

// WrapperSummary is one wrapper consumed by the frontend peel. It is an alias
// of bash.WrapperSummary.
type WrapperSummary = bash.WrapperSummary

// QuoteKind names the quoting provenance of a word. It is an alias of
// bash.QuoteKind.
type QuoteKind = bash.QuoteKind

// QuoteState is the lexical quoting context walked by QuoteStepper. It is an
// alias of bash.QuoteState.
type QuoteState = bash.QuoteState

// QuoteStepper is the byte-level shell quote tracker. It is an alias of
// bash.QuoteStepper.
type QuoteStepper = bash.QuoteStepper

const (
	// SurfaceVersion tags the parse-surface contract ("parse-surface/v2").
	SurfaceVersion = bash.SurfaceVersion

	// PayloadKindShellC, PayloadKindCommandString, PayloadKindEval,
	// PayloadKindEnvS and PayloadKindWatch are the ShellPayload runner kinds.
	PayloadKindShellC        = bash.PayloadKindShellC
	PayloadKindCommandString = bash.PayloadKindCommandString
	PayloadKindEval          = bash.PayloadKindEval
	PayloadKindEnvS          = bash.PayloadKindEnvS
	PayloadKindWatch         = bash.PayloadKindWatch

	// QuoteNone, QuoteSingle, QuoteDouble and QuoteANSIC are the QuoteStepper
	// states.
	QuoteNone   = bash.QuoteNone
	QuoteSingle = bash.QuoteSingle
	QuoteDouble = bash.QuoteDouble
	QuoteANSIC  = bash.QuoteANSIC

	// QuoteKindNone, QuoteKindSingle, QuoteKindDouble, QuoteKindANSI and
	// QuoteKindMixed are the word quoting kinds.
	QuoteKindNone   = bash.QuoteKindNone
	QuoteKindSingle = bash.QuoteKindSingle
	QuoteKindDouble = bash.QuoteKindDouble
	QuoteKindANSI   = bash.QuoteKindANSI
	QuoteKindMixed  = bash.QuoteKindMixed
)

// ErrParseUnsupportedLang reports that Parse was asked for a dialect that has
// no shell parse surface (PowerShell or JavaScript).
var ErrParseUnsupportedLang = errors.New("flowsh: parse surface supports only shell dialects (bash, posix)")

// Parse parses src in dialect lang and returns its stable parse surface.
//
// Parse accepts LangBash and LangPOSIX. For those dialects it never returns an
// error for bad input: an unparseable source degrades to the top element ⊤
// with Surface.Top set and Surface.Reason explaining why, mirroring the
// frontend's degrade-to-⊤ rule. For every other Lang it returns nil and an
// error wrapping ErrParseUnsupportedLang.
func Parse(lang Lang, src string) (*Surface, error) {
	switch lang {
	case LangBash:
		return bash.ParseSurface(bash.Bash, "script", src), nil
	case LangPOSIX:
		return bash.ParseSurface(bash.POSIX, "script", src), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrParseUnsupportedLang, string(lang))
	}
}
