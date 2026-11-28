package engine_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/v0lka/flowsh/engine"
)

// TestEffectNetFlowSerialisation pins the additive shape: a tagged effect
// carries netFlow, an untagged one serialises exactly as it did before the
// field existed (so effect-ir/v2 is byte-compatible with v1 for flowless
// programs).
func TestEffectNetFlowSerialisation(t *testing.T) {
	tagged := engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeTop(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowCradle}
	b, err := json.Marshal(tagged)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"netFlow":"cradle"`) {
		t.Errorf("tagged effect did not serialise netFlow: %s", b)
	}
	var back engine.Effect
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.NetFlow != engine.FlowCradle {
		t.Errorf("netFlow round-trip = %q, want %q", string(back.NetFlow), string(engine.FlowCradle))
	}
	if err := back.Validate(); err != nil {
		t.Errorf("validate round-tripped effect: %v", err)
	}

	plain := engine.Effect{Kind: engine.KindFSRead, Target: engine.ScopeOf("/x"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}
	plainJSON, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(plainJSON), "netFlow") {
		t.Errorf("untagged effect serialised netFlow: %s", plainJSON)
	}
}

func TestEffectJoinKeepsNetFlow(t *testing.T) {
	tagged := engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("f"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowIngest}
	untagged := engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("g"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}
	for _, pair := range [][2]engine.Effect{{tagged, untagged}, {untagged, tagged}} {
		j, ok := pair[0].Join(pair[1])
		if !ok {
			t.Fatalf("join of same-kind/mode effects failed")
		}
		if j.NetFlow != engine.FlowIngest {
			t.Errorf("join dropped netFlow: %q", string(j.NetFlow))
		}
	}
}

func TestEffectValidateNetFlowKind(t *testing.T) {
	cases := []struct {
		name string
		e    engine.Effect
	}{
		{"cradle on FSWrite", engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("f"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowCradle}},
		{"ingest on CodeExec", engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeTop(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowIngest}},
		{"unknown role", engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("f"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowRole("bogus")}},
	}
	for _, tc := range cases {
		if err := tc.e.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want an error", tc.name)
		}
	}
}

func netEffect(target string) engine.Effect {
	return engine.Effect{Kind: engine.KindNetEgress, Target: engine.ScopeOf(target), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, Reversible: true}
}

func cradleSink() engine.Effect {
	return engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeTop(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowCradle}
}

func ingestSink(target string) engine.Effect {
	return engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf(target), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, NetFlow: engine.FlowIngest}
}

// TestDetectFlows pins the flow-vs-co-occurrence contract: a flow is reported
// only where the analysis established that network content reached the sink
// (the effect carries the matching FlowRole), never merely because a NetEgress
// and a sink appear in the same program.
func TestDetectFlows(t *testing.T) {
	ne := netEffect("https://evil.example/x")
	untaggedCode := engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeTop(), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}
	untaggedWrite := engine.Effect{Kind: engine.KindFSWrite, Target: engine.ScopeOf("d"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}

	cases := []struct {
		name       string
		effects    []engine.Effect
		wantCradle int
		wantIngest int
	}{
		{"cradle", []engine.Effect{ne, cradleSink()}, 1, 0},
		{"ingest", []engine.Effect{ne, ingestSink("f")}, 0, 1},
		{"both", []engine.Effect{ne, cradleSink(), ingestSink("f")}, 1, 1},
		{"egress alone", []engine.Effect{ne}, 0, 0},
		{"cradle sink alone", []engine.Effect{cradleSink()}, 0, 0},
		{"ingest sink alone", []engine.Effect{ingestSink("f")}, 0, 0},
		{"untagged code exec", []engine.Effect{ne, untaggedCode}, 0, 0},
		{"untagged fs write", []engine.Effect{ne, untaggedWrite}, 0, 0},
		{"unrelated code exec and write", []engine.Effect{ne, untaggedCode, untaggedWrite}, 0, 0},
	}
	for _, tc := range cases {
		if got := len(engine.DetectCradleFlows(tc.effects)); got != tc.wantCradle {
			t.Errorf("%s: DetectCradleFlows = %d, want %d", tc.name, got, tc.wantCradle)
		}
		if got := len(engine.DetectIngestFlows(tc.effects)); got != tc.wantIngest {
			t.Errorf("%s: DetectIngestFlows = %d, want %d", tc.name, got, tc.wantIngest)
		}
	}
}

// TestDetectFlowsDeterministic pins the canonical order of the pairings.
func TestDetectFlowsDeterministic(t *testing.T) {
	effects := []engine.Effect{
		netEffect("https://b.example/x"),
		netEffect("https://a.example/x"),
		cradleSink(),
	}
	flows := engine.DetectCradleFlows(effects)
	if len(flows) != 2 {
		t.Fatalf("got %d cradle flows, want 2", len(flows))
	}
	keys := []string{flows[0].Source.Key(), flows[1].Source.Key()}
	if keys[0] > keys[1] {
		t.Errorf("cradle flows not in canonical source order: %v", keys)
	}
	if !engine.IsCradleSink(flows[0].Sink) {
		t.Errorf("cradle flow sink is not a cradle sink: %+v", flows[0].Sink)
	}
}

// TestDetectFlowsMultiEgress pins the deliberate over-approximation documented
// on DetectCradleFlows/DetectIngestFlows (an earlier pin): the IR flags the sink
// that network content reached but does not record which egress fed it, so a
// flagged sink is paired with every NetEgress of the program. The pair for the
// egress that actually fed the sink is always among them (no established flow is
// lost), and the extra pairs are candidate sources rather than confirmed paths.
func TestDetectFlowsMultiEgress(t *testing.T) {
	a := netEffect("https://a.example/x")
	b := netEffect("https://b.example/x")

	// Two unrelated egresses, one cradle sink: both egresses are reported as
	// candidate sources, so a consumer cannot mistake the list for a single
	// confirmed path.
	cradle := engine.DetectCradleFlows([]engine.Effect{a, b, cradleSink()})
	if len(cradle) != 2 {
		t.Fatalf("cradle flows for two egresses and one sink = %d, want 2", len(cradle))
	}
	got := map[string]bool{}
	for _, f := range cradle {
		if !engine.IsCradleSink(f.Sink) {
			t.Errorf("cradle flow sink is not a cradle sink: %+v", f.Sink)
		}
		got[f.Source.Key()] = true
	}
	if !got[a.Key()] || !got[b.Key()] {
		t.Errorf("cradle flows did not cover both egresses: %v", got)
	}

	// Every flagged sink is paired, and no unflagged one is.
	ingest := engine.DetectIngestFlows([]engine.Effect{a, b, ingestSink("f"), cradleSink()})
	if len(ingest) != 2 {
		t.Fatalf("ingest flows for two egresses and one ingest sink = %d, want 2", len(ingest))
	}
	for _, f := range ingest {
		if f.Sink.Kind != engine.KindFSWrite {
			t.Errorf("ingest flow sink kind = %q, want %q", string(f.Sink.Kind), string(engine.KindFSWrite))
		}
	}
}

// TestDetectFlowsMultiEgressUniqueSource pins the complement: with a single
// egress the pairing is exact — one pair per flagged sink, and none for an
// untagged effect of the same kind.
func TestDetectFlowsMultiEgressUniqueSource(t *testing.T) {
	ne := netEffect("https://a.example/x")
	untagged := engine.Effect{Kind: engine.KindCodeExec, Target: engine.ScopeOf("x"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain}
	if got := len(engine.DetectCradleFlows([]engine.Effect{ne, cradleSink(), untagged})); got != 1 {
		t.Errorf("cradle flows = %d, want 1 (only the flagged sink)", got)
	}
	if got := len(engine.DetectCradleFlows([]engine.Effect{ne, untagged})); got != 0 {
		t.Errorf("cradle flows for an untagged sink = %d, want 0", got)
	}
}

// TestScoreCarriesFlows pins that the composite score surfaces the flows (the
// report's score.cradleFlows / score.ingestFlows).
func TestScoreCarriesFlows(t *testing.T) {
	sc := engine.ScoreEffects([]engine.Effect{netEffect("https://evil.example/x"), cradleSink(), ingestSink("f")})
	if len(sc.CradleFlows) != 1 {
		t.Errorf("Score.CradleFlows = %d, want 1", len(sc.CradleFlows))
	}
	if len(sc.IngestFlows) != 1 {
		t.Errorf("Score.IngestFlows = %d, want 1", len(sc.IngestFlows))
	}
	enc, err := sc.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, key := range []string{`"cradleFlows"`, `"ingestFlows"`, `"sink"`, `"source"`} {
		if !strings.Contains(string(enc), key) {
			t.Errorf("score JSON missing %s:\n%s", key, enc)
		}
	}
	// A flowless score omits both fields.
	empty, err := engine.ScoreEffects([]engine.Effect{netEffect("https://evil.example/x")}).Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, key := range []string{"cradleFlows", "ingestFlows"} {
		if strings.Contains(string(empty), key) {
			t.Errorf("flowless score serialised %s:\n%s", key, empty)
		}
	}
}
