package ps_test

// Pins for the PowerShell network-visibility shapes (roadmap T0.3, shvet
// spec §11.5/§12.2): a script that downloads must never report a report
// without a NetEgress effect.

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
	ps "github.com/v0lka/flowsh/front/ps"
)

// TestWebClientMemberMethodReportsNetEgress pins the .NET WebClient shape:
// a member download call on a receiver of unknown type states the transfer
// as NetEgress(⊤) on top of the ⊤ the receiver degrades to.
func TestWebClientMemberMethodReportsNetEgress(t *testing.T) {
	for _, src := range []string{
		`(New-Object System.Net.WebClient).DownloadFile("https://x.example/f.bin", "C:\t\f.bin")`,
		"$wc = New-Object System.Net.WebClient\n$wc.DownloadFile(\"https://x.example/f.bin\", \"C:\\t\\f.bin\")\n",
		"$wc.DownloadString(\"https://x.example/s.ps1\") | iex\n",
		"$wc.UploadFile(\"https://x.example/up\", \"C:\\secret.txt\")\n",
	} {
		r := lowerOK(t, src)
		if !hasKind(r, engine.KindNetEgress) {
			t.Errorf("%q: a WebClient transfer must report NetEgress; effects=%+v", src, r.Effects)
		}
		if !r.Conservative {
			t.Errorf("%q: a transfer on an unknown receiver must stay conservative; effects=%+v", src, r.Effects)
		}
	}
}

// TestExeSuffixResolvesToTheStem pins the PowerShell external-executable
// convention: `curl.exe` is curl, and curl is the Invoke-WebRequest alias,
// so deno's installer shape reports the download.
func TestExeSuffixResolvesToTheStem(t *testing.T) {
	r := lowerOK(t, `curl.exe -s "https://dl.example/release-latest.txt"`)
	if !hasKind(r, engine.KindNetEgress) {
		t.Fatalf("`curl.exe` must resolve to the curl model and report NetEgress; effects=%+v", r.Effects)
	}
}

// TestOpaqueFunctionBodyDownloadSurfacesTransitively pins the opaque-function
// shape (chocolatey's Get-Downloader, pyenv-win's Main): the body is not
// descended (ADR-0014), but its text is source the author wrote — a download
// primitive inside a *called* function surfaces as a transitive NetEgress.
func TestOpaqueFunctionBodyDownloadSurfacesTransitively(t *testing.T) {
	src := "function Get-Dl {\n    $d = New-Object System.Net.WebClient\n}\nfunction Main {\n    Get-Dl\n}\nMain\n"
	p := (ps.Parse)("t", src)
	if p.Top {
		t.Fatalf("%q: unexpected ⊤: %s", src, p.Reason)
	}
	r := (ps.Lower)(p)
	if !hasKind(r, engine.KindNetEgress) {
		t.Fatalf("a called function whose body contains WebClient must surface NetEgress transitively; effects=%+v notes=%v", r.Effects, r.Notes)
	}
}

// TestUncalledFunctionBodyIsNotScanned pins the precision boundary of the
// body scan: a download primitive inside a function the script never calls
// must not widen the report — the primitive may never run.
func TestUncalledFunctionBodyIsNotScanned(t *testing.T) {
	src := "function Never-Called {\n    $d = New-Object System.Net.WebClient\n}\nWrite-Host done\n"
	p := (ps.Parse)("t", src)
	if p.Top {
		t.Fatalf("%q: unexpected ⊤: %s", src, p.Reason)
	}
	r := (ps.Lower)(p)
	if hasKind(r, engine.KindNetEgress) {
		t.Fatalf("a never-called function must not surface NetEgress; effects=%+v", r.Effects)
	}
}
