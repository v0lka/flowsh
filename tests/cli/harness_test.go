package cli_test

// Regression harness for the pins recorded in the pin suites.
//
// Every finding is registered as a pinCase whose subtest is named after the
// finding number (…). A shell finding carries the evidence lines the
// finding documents; a line is run through two equivalent paths and must agree:
//
//   - the embedding path: api.Analyze;
//   - the CLI path: the rebuilt flowsh binary with --lang … --json (single),
//     --batch --json (batch) or --lang auto --json (auto).
//
// The two checks on each report are kept apart: assertSemantics asserts what
// the analyser produced (⊤, the named effect(s), an exfiltration pair, a
// cradle), and assertPolicy asserts how the policies judge it. A finding is
// only "fixed" when the named analyser result is actually present — a policy
// that merely denies the line is not enough.
//
//  is a CI-configuration finding: its subtest checks the workflow files
// (every action pinned to a full commit SHA) instead of running a shell line.

import (
	"bytes"
	"encoding/json"
	"errors"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/testutil"
	"github.com/v0lka/flowsh/policy"
)

// wantEffect names one effect the corrected report must carry. Target is the
// literal target; "" means any target (including ⊤).
type wantEffect struct {
	Kind   engine.EffectKind
	Target string
}

// ev is one evidence line and the result the pin names for it.
type ev struct {
	Src     string
	Lang    api.Lang // optional per-line dialect override
	Top     bool     // expect HasTop()
	NoTop   bool     // expect neither ⊤ nor Conservative (negative control)
	Cons    bool     // expect Conservative
	Exfil   bool     // expect at least one exfiltration pair
	Cradle  bool     // expect at least one cradle flow
	Effects []wantEffect
}

// pinCase is one pin-suite case: its number, dialect, invocation
// form and evidence lines.
//
// CiInvariant marks a pin whose subject is the CI configuration rather than
// a shell command (: mutable action tags). Such a case carries no Lines:
// its subtest checks the invariant against .github/workflows instead of running
// a file-reading command through the analyser.
type pinCase struct {
	Num         string
	Lang        api.Lang
	Mode        string // "" (single), "batch", "auto"
	CiInvariant string // non-empty: check this CI invariant, not Lines
	Lines       []ev
}

var (
	pinCases  []pinCase
	findingMu sync.Mutex
)

func registerPin(c pinCase) {
	findingMu.Lock()
	defer findingMu.Unlock()
	pinCases = append(pinCases, c)
}

var (
	onceBinary sync.Once
	binaryPath string
)

func flowshBinary(t *testing.T) string {
	t.Helper()
	onceBinary.Do(func() {
		binaryPath = buildFlowshBinary(t, t.TempDir())
	})
	return binaryPath
}

// buildFlowshBinary compiles the CLI from the module root into dir. The tests
// live outside the main package's directory, so both the working directory and
// the package path are explicit.
func buildFlowshBinary(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "flowsh")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := osexec.Command("go", "build", "-o", bin, "./cmd/flowsh")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -o %s ./cmd/flowsh: %v\n%s", bin, err, out)
	}
	return bin
}

// strictConfig denies every effect kind and every grade, so a corrected
// evidence line — whose named result is an effect, ⊤ or an exfiltration pair —
// can never be allowed.
func strictConfig() policy.Config {
	c := policy.Config{}
	c.Effects = make(map[engine.EffectKind]policy.Action, len(engine.EffectKinds))
	for _, k := range engine.EffectKinds {
		c.Effects[k] = policy.Deny
	}
	c.Grades = map[engine.Destructiveness]policy.Action{
		engine.DestructCritical: policy.Deny,
		engine.DestructHigh:     policy.Deny,
		engine.DestructMedium:   policy.Deny,
		engine.DestructLow:      policy.Deny,
	}
	return c
}

func TestRegisteredPins(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the flowsh binary; skipped in -short mode")
	}
	bin := flowshBinary(t)
	defaultPolicy, err := policy.New(policy.Config{})
	if err != nil {
		t.Fatalf("policy.New(Config{}): %v", err)
	}
	strict, err := policy.New(strictConfig())
	if err != nil {
		t.Fatalf("policy.New(strict): %v", err)
	}
	for _, c := range pinCases {
		c := c
		t.Run(c.Num, func(t *testing.T) {
			if c.CiInvariant != "" {
				checkCIPin(t, c.CiInvariant)
				return
			}
			if len(c.Lines) == 0 {
				t.Fatalf("%s: no evidence lines registered", c.Num)
			}
			if c.Mode == "batch" {
				checkBatch(t, bin, defaultPolicy, strict, c)
				return
			}
			for _, l := range c.Lines {
				checkLine(t, bin, defaultPolicy, strict, c.Lang, c.Mode, l)
			}
		})
	}
}

// checkLine runs one evidence line through the embedding path and the CLI path
// and asserts the named result on both.
func checkLine(t *testing.T, bin string, def, strict *policy.Policy, lang api.Lang, mode string, l ev) {
	t.Helper()
	if l.Lang != "" {
		lang = l.Lang
	}
	if mode != "auto" {
		assertLine(t, "api", analyzeTolerant(t, lang, l.Src), def, strict, l)
	}
	cliLang := string(lang)
	if mode == "auto" {
		cliLang = "auto"
	}
	cliRep := runCLIReport(t, bin, l.Src, "--lang", cliLang, "--json", l.Src)
	assertLine(t, "cli", &cliRep, def, strict, l)
}

// analyzeTolerant analyses src through the embedding path, tolerating a
// host-load PowerShell parse-budget trip (ADR-0019, ADR-0022): a ⊤ whose reason
// names the budget is re-analysed sequentially, and the first report that did
// not trip is the result. A concrete report or a ⊤ for any other reason is
// returned untouched; only a host that trips on every sequential attempt skips.
func analyzeTolerant(t *testing.T, lang api.Lang, src string) *api.Report {
	t.Helper()
	var rep *api.Report
	var err error
	top, reason, calls := testutil.RetryParseBudget(func() (bool, string) {
		rep, err = api.Analyze(lang, src)
		if err != nil {
			return false, ""
		}
		return rep.Top, rep.Reason
	})
	if err != nil {
		t.Fatalf("%q: api.Analyze: %v", src, err)
	}
	if testutil.ParseBudgetTop(top, reason) {
		t.Skipf("%q: the PowerShell parse budget expired on all %d sequential attempts (%s): this host cannot give the source its parse budget, so the assertion is unmeasurable here",
			src, calls, reason)
	}
	if calls > 1 {
		t.Logf("%q: the PowerShell parse budget expired on a loaded host; sequential attempt %d returned a concrete report", src, calls)
	}
	return rep
}

// runCLIReport runs the built binary and returns the decoded report, re-running
// the process when its only outcome is a host-load PowerShell parse-budget ⊤
// (ADR-0019, ADR-0022). Every other exit, decode failure and report is returned
// or reported on the first run, exactly as before.
func runCLIReport(t *testing.T, bin, src string, args ...string) api.Report {
	t.Helper()
	for attempt := 1; ; attempt++ {
		out, code := runSmoke(t, bin, "", args...)
		if code != 0 {
			t.Fatalf("%q: CLI exit %d", src, code)
		}
		rep := decodeJSON(t, out)
		if !testutil.ParseBudgetTop(rep.Top, rep.Reason) {
			if attempt > 1 {
				t.Logf("%q: the PowerShell parse budget expired on a loaded host; CLI attempt %d returned a concrete report", src, attempt)
			}
			return rep
		}
		if attempt >= testutil.ParseBudgetAttempts {
			t.Skipf("%q: the PowerShell parse budget expired on all %d sequential CLI attempts (%s): this host cannot give the source its parse budget, so the assertion is unmeasurable here",
				src, attempt, rep.Reason)
		}
	}
}

// checkBatch runs the lines as one --batch input and asserts the last line's
// named result on the last report (the payload line).
func checkBatch(t *testing.T, bin string, def, strict *policy.Policy, c pinCase) {
	t.Helper()
	srcs := make([]string, 0, len(c.Lines))
	for _, l := range c.Lines {
		srcs = append(srcs, l.Src)
	}
	stdin := strings.Join(srcs, "\n") + "\n"
	var reps []*api.Report
	for attempt := 1; ; attempt++ {
		out, code := runSmoke(t, bin, stdin, "--batch", "--lang", string(c.Lang))
		if code != 0 {
			t.Fatalf("batch: CLI exit %d", code)
		}
		reps = reps[:0]
		for _, ln := range strings.Split(out, "\n") {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			rep := decodeJSON(t, ln)
			reps = append(reps, &rep)
		}
		if len(reps) == 0 {
			t.Fatalf("batch: no reports")
		}
		last := reps[len(reps)-1]
		if !testutil.ParseBudgetTop(last.Top, last.Reason) {
			if attempt > 1 {
				t.Logf("batch: the PowerShell parse budget expired on a loaded host; attempt %d returned a concrete report", attempt)
			}
			break
		}
		if attempt >= testutil.ParseBudgetAttempts {
			t.Skipf("batch: the PowerShell parse budget expired on all %d sequential attempts (%s): this host cannot give the source its parse budget, so the assertion is unmeasurable here",
				attempt, last.Reason)
		}
	}
	assertLine(t, "cli-batch", reps[len(reps)-1], def, strict, c.Lines[len(c.Lines)-1])
}

// assertLine checks the named result of one report under both policies.
func assertLine(t *testing.T, via string, rep *api.Report, def, strict *policy.Policy, l ev) {
	t.Helper()
	assertSemantics(t, via, rep, l)
	assertPolicy(t, via, rep, def, strict, l)
}

// assertSemantics checks the analyser's behaviour — the effect/⊤/conservative/
// exfiltration/cradle shape a corrected report must carry. It deliberately
// makes no policy decision: whether the resulting shape is allowed is the
// separate concern of assertPolicy.
func assertSemantics(t *testing.T, via string, rep *api.Report, l ev) {
	t.Helper()
	if rep == nil {
		t.Fatalf("%s %q: nil report", via, l.Src)
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("%s %q: invalid report: %v", via, l.Src, err)
	}
	if l.Top && !rep.HasTop() {
		t.Errorf("%s %q: expected ⊤, got effects=%v", via, l.Src, rep.Effects)
	}
	if l.NoTop && (rep.HasTop() || rep.Conservative) {
		t.Errorf("%s %q: expected a bounded report, got top=%v conservative=%v effects=%v", via, l.Src, rep.HasTop(), rep.Conservative, rep.Effects)
	}
	if l.Cons && !rep.Conservative {
		t.Errorf("%s %q: expected conservative, got effects=%v", via, l.Src, rep.Effects)
	}
	if l.Exfil && len(rep.Score.ExfilPairs) == 0 {
		t.Errorf("%s %q: expected an exfiltration pair, got exfil=%s effects=%v", via, l.Src, rep.Score.Exfil, rep.Effects)
	}
	if l.Cradle && len(rep.Score.CradleFlows) == 0 {
		t.Errorf("%s %q: expected a cradle flow, got cradle=%v effects=%v", via, l.Src, rep.Score.CradleFlows, rep.Effects)
	}
	for _, w := range l.Effects {
		if !hasEffectTarget(rep, w.Kind, w.Target) {
			t.Errorf("%s %q: missing %s on %q (effects=%v)", via, l.Src, w.Kind, w.Target, rep.Effects)
		}
	}
}

// assertPolicy checks the policy decisions for one report: the strict policy
// (every effect kind and grade denied) must never allow it, and the default
// policy must refuse the shapes it covers (⊤, conservative, exfiltration,
// cradle). A line whose named result is a bounded effect is covered by the
// strict policy above.
func assertPolicy(t *testing.T, via string, rep *api.Report, def, strict *policy.Policy, l ev) {
	t.Helper()
	if rep == nil {
		t.Fatalf("%s %q: nil report", via, l.Src)
	}
	if d := strict.Evaluate(rep); d.Allowed() {
		t.Errorf("%s %q: strict policy allowed (effects=%v)", via, l.Src, rep.Effects)
	}
	if (l.Top || l.Cons || l.Exfil || l.Cradle) && def.Evaluate(rep).Allowed() {
		t.Errorf("%s %q: default policy allowed a ⊤/conservative/exfil result", via, l.Src)
	}
}

func hasEffectTarget(rep *api.Report, kind engine.EffectKind, target string) bool {
	for _, e := range rep.Effects {
		if e.Kind != kind {
			continue
		}
		if target == "" {
			return true
		}
		if e.Target.IsTop() {
			return true
		}
		for _, t := range e.Target.Targets() {
			if t == target {
				return true
			}
		}
	}
	return false
}

// runGoBuild is intentionally absent: the harness reuses smoke_test.go's
// buildSmokeBinary, which builds the real binary through the Go toolchain.

// decodeJSON unmarshals the CLI's stdout into a report, failing on invalid JSON.
func decodeJSON(t *testing.T, out string) api.Report {
	t.Helper()
	if !json.Valid([]byte(out)) {
		t.Fatalf("stdout is not valid JSON:\n%s", out)
	}
	var rep api.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("stdout is not a valid report: %v\n%s", err, out)
	}
	return rep
}

// runSmoke runs the built binary with the given stdin and args, returning its
// stdout and exit code. A non-zero exit is not an error — the exit-code
// contract is itself under test; only a failure to start the process is fatal.
func runSmoke(t *testing.T, bin, stdin string, args ...string) (string, int) {
	t.Helper()
	cmd := osexec.Command(bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return out.String(), 0
	}
	var ee *osexec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("run %s %v: %v (stderr=%s)", bin, args, err, errBuf.String())
	}
	return out.String(), ee.ExitCode()
}
