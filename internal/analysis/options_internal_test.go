package analysis

// TestPSWindowsOptionResolution pins how the facade resolves Options.Windows:
// the zero value reproduces the historical host default (runtime.GOOS ==
// "windows", exactly what ps.Lower applies), and explicit overrides survive.
// It lives inside the package because it exercises the unexported
// Options.psOptions accessor.

import (
	"runtime"
	"testing"
)

func TestPSWindowsOptionResolution(t *testing.T) {
	hostIsWindows := runtime.GOOS == "windows"

	if got := (Options{}).psOptions().Windows; got != hostIsWindows {
		t.Fatalf("zero Options resolves Windows=%v, want host default %v", got, hostIsWindows)
	}
	if got := (Options{Windows: Bool(true)}).psOptions().Windows; !got {
		t.Fatalf("Options{Windows: true} lost the override")
	}
	if got := (Options{Windows: Bool(false)}).psOptions().Windows; got {
		t.Fatalf("Options{Windows: false} lost the override")
	}
}
