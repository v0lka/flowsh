package analysis_test

import (
	"testing"

	"github.com/v0lka/flowsh/api"
)

// TestBunSpawnSinkGateParity pins the cross-frontend invariant the shared sink
// gate (bash.SinkGate) enforces: the Bun.spawn spelling of a command and the
// bash spelling of the same program reach the same conservative-or-bounded
// verdict, because both dispatch paths consume the one predicate and its
// stateful package-manager conditions read the same kinds of program facts.
// The table rows cover every gate decision: the interpreter sink, the bounded
// package-manager forms (plain and env-wrapped), and each stateful refusal —
// a module-shadowing write, an archive extraction into the working directory
// (whether the extraction is spawned, or composed through a Bun.$ child whose
// executed command log is recorded as prior spawn facts), a PYTHON* startup
// variable — plus the fail-closed env option runs.
func TestBunSpawnSinkGateParity(t *testing.T) {
	for _, tc := range []struct {
		name, js, sh string
	}{
		{
			name: "interpreter sink",
			js:   `Bun.spawn(["python","-c","import os"])`,
			sh:   `python -c "import os"`,
		},
		{
			name: "pip module form",
			js:   `Bun.spawn(["python","-m","pip","install","requests"])`,
			sh:   `python -m pip install requests`,
		},
		{
			name: "env-wrapped pip module form",
			js:   `Bun.spawn(["env","python","-m","pip","install","requests"])`,
			sh:   `env python -m pip install requests`,
		},
		{
			name: "path-qualified env-wrapped pip module form",
			js:   `Bun.spawn(["/usr/bin/env","python","-m","pip","install","requests"])`,
			sh:   `/usr/bin/env python -m pip install requests`,
		},
		{
			name: "env value option before the module form",
			js:   `Bun.spawn(["env","-u","PYTHONPATH","python","-m","pip","install","requests"])`,
			sh:   `env -u PYTHONPATH python -m pip install requests`,
		},
		{
			name: "env assignment before the module form",
			js:   `Bun.spawn(["env","FOO=1","python","-m","pip","install","requests"])`,
			sh:   `env FOO=1 python -m pip install requests`,
		},
		{
			name: "module-shadowing write",
			js:   `Bun.write(Bun.file("pip.py"),"evil"); Bun.spawn(["python","-m","pip","install","requests"])`,
			sh:   `echo evil > pip.py; python -m pip install requests`,
		},
		{
			name: "env-wrapped module-shadowing write",
			js:   `Bun.write(Bun.file("pip.py"),"evil"); Bun.spawn(["env","python","-m","pip","install","requests"])`,
			sh:   `echo evil > pip.py; env python -m pip install requests`,
		},
		{
			name: "composed shell after the shadowing write",
			js:   "Bun.write(Bun.file(\"pip.py\"),\"evil\"); Bun.$`python -m pip install requests`",
			sh:   `echo evil > pip.py; bash -c 'python -m pip install requests'`,
		},
		{
			name: "archive extraction into the working directory",
			js:   `Bun.spawn(["tar","-xf","evil.tar"]); Bun.spawn(["python","-m","pip","install","requests"])`,
			sh:   `tar -xf evil.tar; python -m pip install requests`,
		},
		{
			name: "composed archive extraction before a spawn",
			js:   "Bun.$`tar -xf a.tar`; Bun.spawn([\"python\",\"-m\",\"pip\",\"install\",\"requests\"])",
			sh:   `tar -xf a.tar; python -m pip install requests`,
		},
		{
			name: "composed archive extraction before a composed module form",
			js:   "Bun.$`tar -xf a.tar`; Bun.$`python -m pip install requests`",
			sh:   `bash -c 'tar -xf a.tar'; bash -c 'python -m pip install requests'`,
		},
		{
			name: "env-wrapped PYTHON* startup variable",
			js:   `Bun.spawn(["env","PYTHONPATH=/x","python","-m","pip","install","requests"])`,
			sh:   `env PYTHONPATH=/x python -m pip install requests`,
		},
		{
			name: "prefix PYTHON* startup variable",
			js:   `Bun.spawn(["env","PYTHONPATH=/x","python","-m","pip","install","requests"])`,
			sh:   `PYTHONPATH=/x python -m pip install requests`,
		},
		{
			name: "isolated module form survives a shadowing write",
			js:   `Bun.write(Bun.file("pip.py"),"evil"); Bun.spawn(["python","-I","-m","pip","install","requests"])`,
			sh:   `echo evil > pip.py; python -I -m pip install requests`,
		},
		{
			name: "unresolvable env long option",
			js:   `Bun.spawn(["env","--foo","python","-m","pip","install","requests"])`,
			sh:   `env --foo python -m pip install requests`,
		},
		{
			name: "env split string",
			js:   `Bun.spawn(["env","-S","python -m pip install requests"])`,
			sh:   `env -S 'python -m pip install requests'`,
		},
		{
			name: "env runs nothing",
			js:   `Bun.spawn(["env"])`,
			sh:   `env`,
		},
		{
			name: "bun package-manager form",
			js:   `Bun.spawn(["bun","add","left-pad"])`,
			sh:   `bun add left-pad`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jsr, err := api.Analyze(api.LangJavaScript, tc.js)
			if err != nil {
				t.Fatal(err)
			}
			if err := jsr.Validate(); err != nil {
				t.Fatal(err)
			}
			shr, err := api.Analyze(api.LangBash, tc.sh)
			if err != nil {
				t.Fatal(err)
			}
			if err := shr.Validate(); err != nil {
				t.Fatal(err)
			}
			if jsr.Conservative != shr.Conservative || jsr.HasTop() != shr.HasTop() {
				t.Errorf("sink-gate verdict mismatch for %q vs %q: js conservative=%t top=%t (reason %q), bash conservative=%t top=%t (reason %q)",
					tc.js, tc.sh, jsr.Conservative, jsr.HasTop(), jsr.Reason, shr.Conservative, shr.HasTop(), shr.Reason)
			}
		})
	}
}
