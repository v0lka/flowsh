package analysis_test

import (
	"strings"
	"testing"

	"github.com/v0lka/flowsh/api"
	"github.com/v0lka/flowsh/engine"
)

func TestBunSpawnBinding(t *testing.T) {
	for _, tc := range []struct {
		src, spawn, effect string
		conservative       bool
	}{
		{`Bun.spawn(["rm","-rf","/"])`, "[rm]", "FSWrite|Direct|[/]", false},
		{`import {spawnSync as run} from 'bun'; run(['rm','-rf','/'], {cwd:'/tmp'})`, "[rm]", "FSWrite|Direct|[/]", true},
		{`Bun.spawn({cmd:['rm','-rf','/']})`, "[rm]", "FSWrite|Direct|[/]", true},
		{`Bun.spawn(['cat','a b'])`, "[cat]", "FSRead|Direct|[a b]", false},
		{`Bun.spawn(['not-a-kb-command'])`, "*", "", true},
		{`Bun.spawn([cmd,'file'])`, "*", "", true},
		{`Bun.spawn(argv)`, "*", "", true},
		{`Bun.spawn(['cat',file])`, "[cat]", "FSRead|Direct|*", true},
		{`Bun.spawn(['cat',42])`, "[cat]", "FSRead|Direct|*", true},
	} {
		t.Run(tc.src, func(t *testing.T) {
			r, err := api.Analyze(api.LangJavaScript, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			if r.Commands != 1 || r.Canonical == nil || !strings.Contains(r.Canonical.Key, "ProcSpawn|Direct|"+tc.spawn) || !strings.Contains(r.Canonical.Key, tc.effect) {
				t.Fatalf("unexpected spawn site: %d %+v", r.Commands, r.Canonical)
			}
			if r.Conservative != tc.conservative || r.HasTop() != tc.conservative || (r.Reason != "") != tc.conservative {
				t.Fatalf("unexpected degradation: %s (%s)", r.Canonical.Key, r.Reason)
			}
			if tc.spawn == "[rm]" {
				critical := false
				for _, finding := range r.Destructive {
					critical = critical || finding.Class == "E"
				}
				if !critical || r.Score.Grade != engine.DestructCritical {
					t.Fatalf("missing class E: %+v, grade %v", r.Destructive, r.Score.Grade)
				}
			}
		})
	}
}
