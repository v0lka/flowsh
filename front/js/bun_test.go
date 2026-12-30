package js

import (
	"testing"

	"github.com/v0lka/flowsh/engine"
)

func TestBunGlobalShadowing(t *testing.T) {
	for _, tc := range []struct {
		src     string
		modules int
		top     bool
	}{
		{`const b=Bun; {const Bun=1; Bun;} Bun;`, 2, false},
		{`Bun; let Bun;`, 0, true},
		{`var Bun; Bun;`, 0, false},
	} {
		count := 0
		r := AnalyzeWith("", tc.src, func(c Call) Resolution {
			if c.Kind != "module" || c.Module != "bun" {
				t.Fatalf("unexpected lookup: %+v", c)
			}
			count++
			return Resolution{Handled: true, Value: BuiltinValue(c.Module, "")}
		})
		if count != tc.modules || r.Conservative != tc.top {
			t.Errorf("%s: %d lookups, result %+v", tc.src, count, r)
		}
	}
}

func TestBunFileReceiver(t *testing.T) {
	files := 0
	var methods []Call
	r := AnalyzeWith("", `(Bun.file('p')['text'])(); const f=Bun.file('q'); const read=f.text; read();`, func(c Call) Resolution {
		switch {
		case c.Kind == "module" && c.Module == "bun":
			return Resolution{Handled: true, Value: BuiltinValue("bun", "")}
		case c.Kind == "property" && c.Module == "bun" && c.Export == "file":
			return Resolution{Handled: true, Value: BuiltinValue("bun", "file")}
		case c.Kind == "" && c.Export == "file" && len(c.Args) == 1:
			files++
			return Resolution{Handled: true, Value: FileRefValue(c.Args[0], false)}
		case c.Kind == "property" && c.Receiver.Kind() == "fileref" && c.Export == "text":
			return Resolution{Handled: true, Value: BuiltinValue("BunFile", "text")}
		case c.Kind == "" && c.Module == "BunFile" && c.Export == "text":
			methods = append(methods, c)
			return Resolution{Handled: true}
		}
		return Resolution{}
	})
	if r.Conservative || files != 2 || len(methods) != 2 {
		t.Fatalf("files=%d methods=%d result=%+v", files, len(methods), r)
	}
	path, stdio := methods[0].Receiver.FileRef()
	if text, ok := path.String(); !ok || text != "p" || stdio || methods[1].Receiver.Kind() != "" {
		t.Fatalf("wrong receivers: %+v", methods)
	}
	stream := FileRefValue(Value{}, true)
	if _, ok := stream.FileRef(); !ok || joinValue(stream, methods[0].Receiver).Kind() != "" {
		t.Fatal("lost stdio or merged distinct references")
	}
}

func TestBunTagAndConstruct(t *testing.T) {
	for _, tc := range []struct {
		src, kind, export, arg string
		unknown                bool
	}{
		{"$`echo hi`", "", "$", "echo hi", false},
		{"$`echo ${1+2}`", "", "$", "echo 3", false},
		{"$`echo ${missing}`", "", "$", "", true},
		{`const p='db'; new Database(p);`, "construct", "Database", "db", false},
	} {
		var calls []Call
		r := AnalyzeWith("", `import {$} from 'bun'; import {Database} from 'bun:sqlite';`+tc.src, func(c Call) Resolution {
			if c.Kind == "module" || c.Kind == "property" {
				return Resolution{Handled: true, Value: BuiltinValue(c.Module, c.Export)}
			}
			calls = append(calls, c)
			return Resolution{Handled: true}
		})
		if len(calls) != 1 || (!tc.unknown && r.Conservative) {
			t.Fatalf("%s: calls=%d result=%+v", tc.src, len(calls), r)
		}
		c := calls[0]
		if c.Kind != tc.kind || c.Export != tc.export || len(c.Args) != 1 || len(c.ArgLocs) != 1 || c.Charge == nil {
			t.Fatalf("%s: %+v", tc.src, c)
		}
		if text, known := c.Args[0].String(); text != tc.arg || known == tc.unknown || (tc.unknown && c.Args[0].Kind() != "") {
			t.Errorf("%s: %+v", tc.src, c.Args)
		}
	}
}

func TestBunEnvProperty(t *testing.T) {
	effect := engine.Effect{Kind: engine.KindFSRead, Target: engine.ScopeOf("/test-input"), Mode: engine.ModeDirect, Certainty: engine.CertaintyCertain, Reversible: true}
	resolver := func(c Call) Resolution {
		switch {
		case c.Kind == "module":
			return Resolution{Handled: true, Value: BuiltinValue(c.Module, "")}
		case c.Kind == "property" && c.Export == "env":
			return Resolution{Handled: true, Value: EnvValue()}
		case c.Kind == "property" && c.Receiver.Kind() == "env" && c.Export == "NAME" && c.Charge != nil:
			return Resolution{Handled: true, Effects: []engine.Effect{effect}}
		}
		return Resolution{}
	}
	if r := AnalyzeWith("", `Bun.env['NAME'];`, resolver); r.Conservative || len(r.Effects) != 1 || r.Effects[0].Kind != effect.Kind {
		t.Fatalf("read: %+v", r)
	}
	if r := AnalyzeWith("", `Bun.env.NAME='test';`, resolver); !r.Conservative || len(r.Effects) != 1 || r.Effects[0].Kind != engine.KindCodeExec || !r.Effects[0].Target.IsTop() {
		t.Fatalf("write: %+v", r)
	}
}
