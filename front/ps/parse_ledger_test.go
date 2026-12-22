package ps

import (
	"bytes"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/internal/testutil"
)

// ---------------------------------------------------------------------------
// The abandoned-parse ledger (ADR-0024)
// ---------------------------------------------------------------------------

// blockingParser stands in for gotreesitter on the budgeted parse path: every
// Parse counts itself, signals that it started, and blocks until release. It
// is the shape of the worst case the ledger exists for — an abandoned parse
// that does not return — so the tests can show the ledger refusing to start a
// fourth goroutine while three are outstanding, which the real parser's
// goroutines (they stop at their next cancellation poll) never hold still
// long enough to show.
type blockingParser struct {
	calls   atomic.Int64
	entered chan struct{} // one token per Parse that started
	release chan struct{} // closed to let every blocked Parse return
}

func (p *blockingParser) Parse([]byte) (*gotreesitter.Tree, error) {
	p.calls.Add(1)
	p.entered <- struct{}{}
	<-p.release
	return nil, nil
}

func (p *blockingParser) SetTimeoutMicros(uint64)     {}
func (p *blockingParser) SetCancellationFlag(*uint32) {}

// installBlockingParser swaps the production parser for a blocking fake and
// waits for the ledger to be empty. It returns the fake and a release function
// that lets the fake's blocked parses return. Cleanup releases the fake's
// goroutines first, then restores the parser factory.
func installBlockingParser(t *testing.T) (fake *blockingParser, release func()) {
	t.Helper()

	prevFactory := newTreeSitterParser
	t.Cleanup(func() { newTreeSitterParser = prevFactory })
	fake = &blockingParser{entered: make(chan struct{}, 2*maxAbandonedParses), release: make(chan struct{})}
	newTreeSitterParser = func(*gotreesitter.Language) treeSitterParser { return fake }

	// Earlier tests may have left abandoned parses that are still exiting; the
	// ledger must be empty for the counts below to be exact.
	waitForAbandonedParses(t, 0)

	var once sync.Once
	release = func() { once.Do(func() { close(fake.release) }) }
	t.Cleanup(release)
	return fake, release
}

// waitForAbandonedParses yields the scheduler until the ledger holds want
// outstanding abandoned parses, failing the test if it does not converge within
// a generous bound. Abandoned goroutines exit at their next cancellation poll —
// milliseconds — so a ledger that never drains is the leak the bound exists to
// make visible, not a slow host.
func waitForAbandonedParses(t *testing.T, want int64) {
	t.Helper()
	const bound = 5 * time.Second
	deadline := time.Now().Add(bound)
	for abandonedLedger.abandoned.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("abandoned-parse ledger: outstanding = %d, want %d after %s", abandonedLedger.abandoned.Load(), want, bound)
		}
		runtime.Gosched()
	}
}

// TestAbandonedParseLedgerRefusesFourthParse pins the ledger: three parses the
// deadline abandoned keep their slots while their goroutines are outstanding,
// and the fourth call degrades to ⊤ without starting a goroutine; once the
// abandoned goroutines exit, a budgeted parse starts again.
func TestAbandonedParseLedgerRefusesFourthParse(t *testing.T) {
	fake, release := installBlockingParser(t)
	const src = `Get-Content x`

	// Three budgeted parses trip the deadline and are abandoned; with the fake
	// blocked, each keeps its slot and reports the ordinary timeout ⊤.
	for i := int64(1); i <= maxAbandonedParses; i++ {
		p := ParseTimeout("t", src, 1)
		if !p.Top || !strings.Contains(p.Reason, "µs budget") || strings.Contains(p.Reason, "refused") {
			t.Fatalf("abandoned parse %d: want the timeout ⊤ naming the budget, got top=%v reason %q", i, p.Top, p.Reason)
		}
		if got := abandonedLedger.abandoned.Load(); got != i {
			t.Fatalf("after abandoned parse %d: ledger = %d", i, got)
		}
	}
	// Join: all three abandoned goroutines have entered the parser.
	for i := int64(0); i < maxAbandonedParses; i++ {
		<-fake.entered
	}

	// The fourth and fifth calls are refused: a valid ⊤ naming the ledger that
	// lowers to the conservative CodeExec — and, the point, no goroutine.
	for i := int64(maxAbandonedParses) + 1; i <= maxAbandonedParses+2; i++ {
		p := ParseTimeout("t", src, 1)
		if !p.Top || !strings.Contains(p.Reason, "abandoned") || !strings.Contains(p.Reason, "µs budget") {
			t.Fatalf("call %d: want the ledger's refusal ⊤, got top=%v reason %q", i, p.Top, p.Reason)
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("call %d: the refusal ⊤ must validate: %v", i, err)
		}
		r := Lower(p)
		onlyKinds(t, r, engine.KindCodeExec)
		if !r.Conservative {
			t.Fatalf("call %d: a refused parse must lower conservatively", i)
		}
	}
	select {
	case <-fake.entered:
		t.Fatal("a refused parse started a goroutine")
	default:
	}
	if got := fake.calls.Load(); got != maxAbandonedParses {
		t.Fatalf("parser calls = %d, want %d: a refused parse must not start a goroutine", got, maxAbandonedParses)
	}

	// The ledger is not a cumulative trip counter: once the abandoned
	// goroutines exit and give their slots back, a budgeted parse starts again.
	release()
	waitForAbandonedParses(t, 0)
	ParseTimeout("t", src, 1)
	<-fake.entered
	if got := fake.calls.Load(); got != maxAbandonedParses+1 {
		t.Fatalf("parser calls = %d, want %d once the ledger drained", got, maxAbandonedParses+1)
	}
}

// TestAbandonedParseLedgerIsSilent pins the SECURITY.md rule that the analyser
// itself MUST NOT log: neither an abandonment nor a refusal writes to
// slog.Default at any level. The ledger's only observable output is the ⊤
// reason of a refused parse, which names the ledger and the outstanding count.
func TestAbandonedParseLedgerIsSilent(t *testing.T) {
	fake, release := installBlockingParser(t)

	var logs bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	// Prove the capture works before asserting silence, so a broken handler
	// cannot make the test pass vacuously.
	slog.Default().Debug("sentinel")
	if !strings.Contains(logs.String(), "sentinel") {
		t.Fatalf("the capture handler is not receiving records:\n%s", logs.String())
	}
	logs.Reset()

	const src = `Remove-Item -Recurse -Force $env:USERPROFILE`
	for i := int64(0); i < maxAbandonedParses; i++ {
		ParseTimeout("t", src, 1)
	}
	for i := int64(0); i < maxAbandonedParses; i++ {
		<-fake.entered
	}
	p := ParseTimeout("t", src, 1) // refused while three abandoned parses are outstanding
	if !strings.Contains(p.Reason, "abandoned") {
		t.Fatalf("want the ledger's refusal ⊤, got %q", p.Reason)
	}
	release()

	if got := logs.String(); got != "" {
		t.Fatalf("the analyser must not log; slog.Default received:\n%s", got)
	}
}

// TestParseAttemptDoesNotLeavePhantomSlot pins the race between the deadline
// and the goroutine's exit: when the parse finishes first, the deadline's
// abandonment takes no slot, so the ledger never counts a goroutine that is
// not outstanding.
func TestParseAttemptDoesNotLeavePhantomSlot(t *testing.T) {
	waitForAbandonedParses(t, 0)

	var a parseAttempt
	a.exit() // the parse goroutine left the parser first
	if a.abandon() {
		t.Fatal("a parse that already exited must not take a ledger slot")
	}
	if got := abandonedLedger.abandoned.Load(); got != 0 {
		t.Fatalf("ledger = %d, want 0: the exited parse left a phantom slot", got)
	}
}

// TestParseAttemptAbandonThenExitReleasesTheSlot pins the other order: a parse
// the deadline abandons takes a slot and gives it back exactly once, when its
// goroutine exits.
func TestParseAttemptAbandonThenExitReleasesTheSlot(t *testing.T) {
	waitForAbandonedParses(t, 0)

	var a parseAttempt
	if !a.abandon() {
		t.Fatal("the deadline must take a slot for a running parse")
	}
	if got := abandonedLedger.abandoned.Load(); got != 1 {
		t.Fatalf("ledger = %d, want 1 after the abandonment", got)
	}
	a.exit()
	if got := abandonedLedger.abandoned.Load(); got != 0 {
		t.Fatalf("ledger = %d, want 0 after the abandoned goroutine exited", got)
	}
}

// TestRefusedParseReasonIsABudgetTop pins the contract the tolerant suites rely
// on: the ledger's refusal names the budget, so the shared classifier
// (internal/testutil.ParseBudgetTop, ADR-0019/ADR-0022) treats it as the
// host-load artifact it is — a ⊤ to retry, never a result about the source.
func TestRefusedParseReasonIsABudgetTop(t *testing.T) {
	reason := refusedParseReason(maxAbandonedParses)
	if !strings.Contains(reason, "µs budget") || !strings.Contains(reason, "abandoned") {
		t.Fatalf("refusal reason must name the budget and the abandoned parses: %q", reason)
	}
	if !testutil.ParseBudgetTop(true, reason) {
		t.Fatalf("the shared classifier must treat a ledger refusal as a budget ⊤: %q", reason)
	}
}
