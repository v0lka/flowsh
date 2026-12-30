package bind

import (
	"slices"
	"testing"

	"github.com/v0lka/flowsh/engine"
	"github.com/v0lka/flowsh/front/js"
)

func analyzeBun(b *Binder, src string) *js.Result {
	return js.AnalyzeWith("test", src, func(c js.Call) js.Resolution { return b.BindJS(c, JSContext{}).Resolution })
}

func TestBunBinding(t *testing.T) {
	b, err := NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src          string
		want         []string
		conservative bool
	}{
		{"Bun.$`echo ${1+2}`", []string{"CodeExec:echo 3"}, false},
		{`Bun.spawn(['tool','arg'],{cwd:'/tmp'})`, []string{"ProcSpawn:tool"}, false},
		{`Bun.spawnSync({cmd:['tool','arg']})`, []string{"ProcSpawn:tool"}, false},
		{`require('bun:ffi').dlopen('/lib/example',{})`, []string{"CodeExec:/lib/example", "FSRead:/lib/example"}, false},
		{`require('bun:ffi').dlsym(1,'sym')`, []string{"CodeExec:sym"}, true},
		{`Bun.serve({hostname:'localhost',port:8000})`, []string{"NetIngress:localhost"}, false},
		{`Bun.listen({hostname:'::1',port:8000})`, []string{"NetIngress:::1"}, false},
		{`Bun.connect({hostname:'db.example',port:443})`, []string{"NetEgress:db.example"}, false},
		{`Bun.connect({hostname:'/local/path',port:443})`, nil, true},
		{`Bun.dns.prefetch('example.org',443)`, []string{"NetEgress:example.org"}, false},
		{`Bun.env.write`, []string{"EnvRead:write"}, false},
		{`Bun.env.NAME='x'`, []string{"EnvWrite:NAME"}, true},
		{`Bun.file('/in')`, nil, false},
		{`Bun.file('/in').text()`, []string{"FSRead:/in"}, false},
		{`Bun.file('/in').exists()`, []string{"FSMeta:/in"}, false},
		{`Bun.file('/out').writer({highWaterMark:1})`, []string{"FSWrite:/out"}, false},
		{`Bun.write(Bun.file('/out'),Bun.file('/in'))`, []string{"FSRead:/in", "FSWrite:/out"}, false},
		{`Bun.write(Bun.stdout,'x')`, []string{"Stdio:stdout", "Stdio:stdout"}, false},
		{`Bun.stdin.text()`, []string{"Stdio:stdin", "Stdio:stdin"}, false},
		{`const {Database}=require('bun:sqlite'); new Database('/db')`, []string{"FSRead:/db", "FSWrite:/db"}, false},
		{`const {Database}=require('bun:sqlite'); new Database('/db',{readonly:true})`, []string{"FSRead:/db"}, false},
		{`const {Database}=require('bun:sqlite'); new Database(':memory:')`, nil, false},
		{`Bun.connect({hostname:'db.example',port:-1})`, []string{"NetEgress:db.example"}, true},
		{`Bun.spawn(['tool'],{cmd:['other']})`, []string{"ProcSpawn:tool"}, true},
		{`Bun.file('in',{bad:true})`, nil, true},
		{`Bun.$('not tagged')`, nil, true},
		{"Bun.$`echo ${missing}`", nil, true},
		{`Bun.spawn([])`, []string{"ProcSpawn:top"}, true},
		{`Bun.dns.lookup(missing)`, []string{"NetEgress:top"}, true},
		{`Bun.connect({port:42})`, []string{"NetEgress:top"}, true},
		{`Bun.listen({port:42})`, []string{"NetIngress:top"}, true},
		{`const f=Bun.file('/in').text; f()`, []string{"FSRead:top"}, true},
	} {
		t.Run(tc.src, func(t *testing.T) {
			r := analyzeBun(b, tc.src)
			var got []string
			top := false
			for _, e := range r.Effects {
				if e.Kind == engine.KindCodeExec && e.Target.IsTop() {
					top = true
					continue
				}
				target := "top"
				if !e.Target.IsTop() {
					targets := e.Target.Targets()
					if len(targets) != 1 {
						t.Fatalf("unexpected scope: %v", e.Target)
					}
					target = targets[0]
				}
				got = append(got, string(e.Kind)+":"+target)
			}
			if !slices.Equal(got, tc.want) || r.Conservative != tc.conservative || top != tc.conservative || tc.conservative && r.Reason == "" {
				t.Fatalf("got %v conservative=%v top exec=%v reason=%q", got, r.Conservative, top, r.Reason)
			}
		})
	}
	r := analyzeBun(b, `Bun.write('/dst', Bun.file('/home/user/.ssh/id_rsa'))`)
	if len(r.Effects) != 2 || len(r.Derivations) != 2 || !r.Effects[1].Taint.Contains(engine.TaintSecret) || !r.Derivations[1].Effect.Taint.Contains(engine.TaintFileSystem) {
		t.Fatalf("lost write provenance: %+v", r)
	}
}

func TestJSEgressTierInventory(t *testing.T) {
	b, err := NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]string{"bun.connect": `Bun.connect({hostname:'intranet',port:80})`, "Bun.dns.lookup": `Bun.dns.lookup('intranet')`, "Bun.dns.prefetch": `Bun.dns.prefetch('intranet')`}
	for i := range b.k.JSCalls {
		m := &b.k.JSCalls[i]
		for _, e := range m.Effects {
			if e.Kind != engine.KindNetEgress {
				continue
			}
			name := m.Module + "." + m.Export
			src, ok := probes[name]
			if !ok {
				t.Fatalf("unreviewed JS egress: %s", name)
			}
			delete(probes, name)
			r := analyzeBun(b, src)
			if r.Conservative || len(r.Effects) != 1 || r.Effects[0].Kind != e.Kind || !slices.Equal(r.Effects[0].Target.Targets(), []string{"intranet"}) {
				t.Fatalf("%s not lenient: %+v", name, r)
			}
			for _, scope := range []engine.Scope{engine.ScopeBottom(), engine.ScopeTop(), engine.ScopeOf("/not/a/host")} {
				var out JSResult
				out.emitJS(js.Call{}, m, e.Kind, 0, js.Value{}, scope, engine.TaintBottom())
				effects := out.Binding.Effects
				if scope.IsTop() || scope.IsBottom() {
					if len(effects) != 1 || effects[0].Target.IsTop() != scope.IsTop() || effects[0].Target.IsBottom() != scope.IsBottom() {
						t.Fatalf("lost %v", scope)
					}
				} else if len(effects) != 0 || len(out.Binding.Derivations) != 0 {
					t.Fatalf("non-host accepted: %s", name)
				}
			}
		}
	}
	if len(probes) != 0 {
		t.Fatalf("stale JS egress probes: %v", probes)
	}
}

func TestJavaScriptPOSIXPaths(t *testing.T) {
	for _, tc := range []struct {
		operation string
		args      []string
		want      string
	}{
		{"join", []string{}, "."},
		{"join", []string{"", ""}, "."},
		{"join", []string{"a", "/b", ""}, "a/b"},
		{"join", []string{"a", "../"}, "./"},
		{"resolve", []string{"/a", "/b", "../c"}, "/c"},
		{"resolve", []string{"relative", "/absolute"}, "/absolute"},
		{"dirname", []string{"//file"}, "//"},
		{"dirname", []string{"/a//b///"}, "/a/"},
		{"dirname", []string{"file/"}, "."},
		{"basename", []string{"/"}, ""},
		{"basename", []string{"/a/b.js", ".js"}, "b"},
		{"basename", []string{"/a/b", "b"}, "b"},
		{"basename", []string{"a/b", "a/b"}, ""},
		{"basename", []string{"b/", "b"}, "b"},
		{"basename", []string{"/b/", "ab"}, "b/"},
	} {
		t.Run(tc.operation+"/"+tc.want, func(t *testing.T) {
			args := make([]js.Value, len(tc.args))
			for i, arg := range tc.args {
				args[i] = js.StringValue(arg)
				args[i].Taint = engine.TaintOf(engine.TaintFileSystem)
			}
			value := jsPathValue(tc.operation, args, JSContext{})
			text, known := value.String()
			if !known || text != tc.want {
				t.Fatalf("%s(%q) = %q/%v, want %q", tc.operation, tc.args, text, known, tc.want)
			}
			if len(args) > 0 && !slices.Contains(value.Taint.Labels(), engine.TaintFileSystem) {
				t.Fatal("path taint lost")
			}
		})
	}
	value := jsPathValue("join", []js.Value{js.StringValue("/a"), {}}, JSContext{})
	if _, known := value.String(); known {
		t.Fatal("unknown segment guessed")
	}
	value = jsPathValue("resolve", []js.Value{{}, js.StringValue("/absolute")}, JSContext{})
	if text, known := value.String(); !known || text != "/absolute" {
		t.Fatalf("irrelevant segment changed resolve: %+v", value)
	}
	if got := jsPathScope(js.StringValue("~"), JSContext{Home: "/"}).Targets(); !slices.Contains(got, "/") {
		t.Fatalf("root home lost: %v", got)
	}
}

func TestJavaScriptFilesystemWriteDataTaint(t *testing.T) {
	b, err := NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, export string
		secret       bool
	}{
		{"write data", "writeFileSync", true},
		{"append data", "appendFileSync", true},
		{"stream encoding option", "createWriteStream", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := js.StringValue("utf8")
			value.Taint = engine.TaintOf(engine.TaintSecret)
			result := b.BindJS(js.Call{Module: "fs", Export: tc.export, Args: []js.Value{js.StringValue("/tmp/output"), value}}, JSContext{})
			if !result.Resolution.Handled || result.Resolution.Reason != "" || len(result.Binding.Effects) == 0 {
				t.Fatalf("unexpected binding: %+v", result)
			}
			for _, effect := range result.Binding.Effects {
				if effect.Kind != engine.KindFSWrite || effect.Taint.Contains(engine.TaintSecret) != tc.secret {
					t.Errorf("write payload taint came from the wrong argument: %+v", effect)
				}
			}
		})
	}
}
