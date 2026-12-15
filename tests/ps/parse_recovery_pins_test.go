package ps_test

// Parse-recovery pins for the two Phase-0 regression classes of the shvet
// work plan (spec §11 P1) plus the forward-slash operand tail:
//
//   - the collection-operator shorthand `.Where{ … }` (the class that broke
//     pyenv-win's official installer) is normalized into the call form before
//     parsing and degrades conservatively;
//   - `[CmdletBinding()]`/`[ValidateScript({ … })]` in an advanced-function
//     context parses and degrades conservatively;
//   - a forward-slash operand tail (`chmod 755 $Destination/pwsh`) is lowered
//     best-effort: the surviving command is reported and the tail degrades to
//     an explicit ⊤ — never silently narrower, never a hard whole-program ⊤;
//   - the trailing newline of a real script file must not change any of the
//     above (the recovery paths must not be dead for real files);
//   - the backslash operand tail stays a hard ⊤ (pinned in
//     ps_effect_pins_a_test.go: TestWholeErrorIsTop, TestNestedErrorIsTop).

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/engine"

	ps "github.com/v0lka/flowsh/front/ps"
)

// conservativeLower asserts the program parses non-⊤ and lowers to a covered,
// conservative report: degradation, not silence, not a hard whole-program ⊤.
func conservativeLower(t *testing.T, src string) *ps.Result {
	t.Helper()
	p := parseTolerant(t, "t", src)
	if p.Top {
		t.Fatalf("%q: expected best-effort recovery, got a ⊤ program: %s", src, p.Reason)
	}
	r := (ps.Lower)(p)
	if !cov(r) || !r.Conservative {
		t.Fatalf("%q: the recovered source must lower covered and conservative; effects=%+v", src, r.Effects)
	}
	return r
}

// TestOperatorShorthandRecovers pins the pyenv-win installer class: the
// `.Where{scriptblock}` method shorthand inside a plain function parses and
// degrades conservatively (a method call on an object of unknown type can do
// anything at all).
func TestOperatorShorthandRecovers(t *testing.T) {
	for _, src := range []string{
		"Function Remove-PyEnvVars() {\n    $p = $xs.Where{ $_ -ne $b }\n    Write-Host $p\n}\nRemove-PyEnvVars\n",
		"$n = $xs.Where{ $_ -ne $a }.Where{ $_ -ne $b }\nWrite-Host $n\n",
	} {
		r := conservativeLower(t, src)
		if !hasKind(r, engine.KindCodeExec) {
			t.Fatalf("%q: the unknown-type method call must degrade to CodeExec(⊤); effects=%+v", src, r.Effects)
		}
	}
}

// TestForEachShorthandDegradesConservatively pins the `.ForEach{ … }`
// shorthand: the member call lowers as an unknown-type invocation — a
// conservative CodeExec(⊤), never a silent pass — whether the grammar models
// it as a static .NET invocation or the parse recovers best-effort.
func TestForEachShorthandDegradesConservatively(t *testing.T) {
	const src = "$n = $xs.ForEach{ $_ * 2 }\nWrite-Host $n\n"
	p := parseTolerant(t, "t", src)
	r := (ps.Lower)(p)
	if !r.Conservative || !cov(r) {
		t.Fatalf("the .ForEach shorthand must degrade conservatively; top=%v reason=%q effects=%+v notes=%v",
			p.Top, p.Reason, r.Effects, r.Notes)
	}
	if !hasKind(r, engine.KindCodeExec) {
		t.Fatalf("the .ForEach shorthand must carry CodeExec(⊤); effects=%+v", r.Effects)
	}
}

// TestOperatorShorthandWithTrailingNewline pins that a real script file —
// which ends in a newline — recovers exactly like the newline-less literal
// the older pins use.
func TestOperatorShorthandWithTrailingNewline(t *testing.T) {
	src := "$n = $xs.Where{ $_ -ne $b }\n"
	p := parseTolerant(t, "t", src)
	if p.Top {
		t.Fatalf("a trailing newline must not turn the shorthand into a ⊤ program: %s", p.Reason)
	}
}

// TestAdvancedFunctionAttributesRecover pins the CmdletBinding/ValidateScript
// class named by the Phase-0 plan (the class that broke Microsoft's
// install-powershell.ps1): the advanced-function context parses, and the
// opaque function body degrades conservatively.
func TestAdvancedFunctionAttributesRecover(t *testing.T) {
	src := "function Test-x {\n    [CmdletBinding()]\n    param(\n        [ValidateScript({Test-PathNotInSettings $_})]\n        [string]$Path\n    )\n    Get-Content $Path\n}\nTest-x C:\\x\n"
	p := parseTolerant(t, "t", src)
	if p.Top {
		t.Fatalf("%q: the advanced-function context must parse: %s", src, p.Reason)
	}
	r := (ps.Lower)(p)
	if !cov(r) || !r.Conservative {
		t.Fatalf("%q: the opaque function body must degrade conservatively; effects=%+v", src, r.Effects)
	}
}

// TestForwardSlashOperandTailRecovers pins the forward-slash operand tail
// (the class that broke install-powershell.ps1's `chmod 755
// $Destination/pwsh`): the surviving command is reported and the tail
// degrades to an explicit ⊤ note — best-effort, never a hard whole-program ⊤.
func TestForwardSlashOperandTailRecovers(t *testing.T) {
	for _, src := range []string{
		"try {\n    if (-not $IsWinEnv) { chmod 755 $Destination/pwsh }\n}\n",
		"Write-Host $Destination/pwsh\n",
	} {
		p := parseTolerant(t, "t", src)
		if p.Top {
			t.Fatalf("%q: the forward-slash tail must recover best-effort: %s", src, p.Reason)
		}
		r := (ps.Lower)(p)
		if !cov(r) || !r.Conservative {
			t.Fatalf("%q: the recovered command must lower covered and conservative; effects=%+v", src, r.Effects)
		}
		if !hasNote(r, "could not be parsed") {
			t.Fatalf("%q: the un-bindable tail must carry an explicit ⊤ note; notes=%v", src, r.Notes)
		}
	}
}

// TestBackslashOperandTailStaysTop pins the doctrine boundary of the salvage:
// a backslash operand tail (a truncated file-system target) stays a hard ⊤.
// The exhaustive pins live in ps_effect_pins_a_test.go; this one guards the
// boundary against the forward-slash relaxation.
func TestBackslashOperandTailStaysTop(t *testing.T) {
	p := parseTolerant(t, "t", "chmod 755 $Destination\\pwsh\n")
	if !p.Top || p.Reason == "" {
		t.Fatalf("a backslash operand tail must stay a ⊤ program; top=%v reason=%q", p.Top, p.Reason)
	}
}

// hasNote reports whether the result carries a note containing substr.
func hasNote(r *ps.Result, substr string) bool {
	for _, n := range r.Notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}
