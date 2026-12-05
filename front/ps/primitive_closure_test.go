package ps

import (
	"fmt"
	"slices"
	"testing"
)

func primitiveChain(n int) (*Program, []string) {
	bodies := make(map[string]string, n)
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("f%d", i)
	}
	for i, name := range names {
		if i+1 == n {
			bodies[name] = "Write-Output wget"
		} else {
			bodies[name] = names[i+1]
		}
	}
	return &Program{FuncBodies: bodies}, names
}

func TestPrimitiveClosureCachesChain(t *testing.T) {
	p, names := primitiveChain(512)
	p.FuncBodies["unrelated"] = "Write-Output curl"
	l := lowerer{prog: p}
	if got := l.downloadPrimitivesFor(names[0]); !slices.Equal(got, []string{"wget"}) {
		t.Fatalf("chain root: got %v, want [wget]", got)
	}
	if got := len(l.primsCache); got != len(names) {
		t.Fatalf("cached %d closures, want one per reachable vertex (%d)", got, len(names))
	}
	for _, name := range names {
		if _, ok := l.primsCache[name]; !ok {
			t.Fatalf("closure for %s not cached by root traversal", name)
		}
		if got := l.downloadPrimitivesFor(name); !slices.Equal(got, []string{"wget"}) {
			t.Fatalf("%s: got %v, want [wget]", name, got)
		}
	}
	if _, ok := l.primsCache["unrelated"]; ok {
		t.Fatal("unreachable body was scanned")
	}
}

func TestPrimitiveClosureComponentAndSuccessor(t *testing.T) {
	p := &Program{FuncBodies: map[string]string{
		"a":          "b helper.exe Invoke-WebRequest",
		"b":          "a c",
		"c":          "b",
		"helper.exe": "leaf curl",
		"leaf":       "Write-Output wget",
		"quiet":      "quiet $curl_handle",
	}}
	for _, first := range []string{"a", "c", "leaf"} {
		l := lowerer{prog: p}
		l.downloadPrimitivesFor(first)
		for _, tc := range []struct {
			name string
			want []string
		}{
			{"c", []string{"invoke-webrequest", "curl", "wget"}},
			{"b", []string{"invoke-webrequest", "curl", "wget"}},
			{"a", []string{"invoke-webrequest", "curl", "wget"}},
			{"helper.exe", []string{"curl", "wget"}},
			{"leaf", []string{"wget"}},
			{"quiet", nil},
		} {
			if got := l.downloadPrimitivesFor(tc.name); !slices.Equal(got, tc.want) {
				t.Fatalf("first=%s, %s: got %v, want %v", first, tc.name, got, tc.want)
			}
		}
		if set, ok := l.primsCache["quiet"]; !ok || set != 0 {
			t.Fatal("empty closure must also be cached")
		}
	}
}

func BenchmarkPrimitiveClosureChain(b *testing.B) {
	for _, n := range []int{128, 512} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			p, names := primitiveChain(n)
			for b.Loop() {
				l := lowerer{prog: p}
				for _, name := range names {
					l.downloadPrimitivesFor(name)
				}
			}
		})
	}
}
