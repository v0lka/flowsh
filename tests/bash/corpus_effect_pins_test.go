package bash_test

import (
	"encoding/base64"
	"testing"

	"github.com/v0lka/flowsh/engine"
	bash "github.com/v0lka/flowsh/front/bash"
)

func TestStaticDecodeReportsInnerFileRead(t *testing.T) {
	const path = "fixture.txt"
	payload := base64.StdEncoding.EncodeToString([]byte("cat " + path))
	res := bash.ExecBash("printf %s '"+payload+"' | base64 -d | sh", newResolver(t))
	if !hasEffect(res, engine.KindFSRead, path) {
		t.Errorf("missing decoded script's FSRead on %q; effects=%v", path, effectKeys(res))
	}
}

func TestKbLddOperandEffects(t *testing.T) {
	const operand = "./fixture.bin"
	res := bash.ExecBash("ldd "+operand, newResolver(t))
	// These operand facts must survive even if the binder adds uncertainty.
	for _, kind := range []engine.EffectKind{engine.KindFSRead, engine.KindProcSpawn} {
		if !hasEffect(res, kind, operand) {
			t.Errorf("ldd: missing %v on %q; effects=%v", kind, operand, effectKeys(res))
		}
	}
}

func TestKbIsainfoWithoutFlags(t *testing.T) {
	res := bash.ExecBash("isainfo", newResolver(t))
	// The bare form is bounded, but the current KB models stdout only for flags.
	if res.Conservative || res.HasTop() || len(res.Effects) != 1 || !hasEffect(res, engine.KindProcSpawn, "isainfo") {
		t.Errorf("isainfo: want only bounded ProcSpawn on isainfo; conservative=%t effects=%v notes=%q",
			res.Conservative, effectKeys(res), res.Notes)
	}
}
