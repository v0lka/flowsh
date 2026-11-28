package main

// CI-configuration invariants recorded by security-review.md.
//
// F156 is a supply-chain finding about the workflow files themselves: every
// third-party action a workflow uses must be pinned to a full commit SHA, so a
// moved upstream tag cannot run under a job that holds `contents: write`,
// `id-token: write` or `attestations: write`. That invariant is a property of
// .github/workflows, so it is checked here against the workflow configuration —
// not by feeding the finding's `grep` command to the analyser and asserting the
// resulting FSRead (which would only prove the analyser can read a file).

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// workflowUses matches a `uses:` line in a GitHub Actions workflow, capturing
// the action reference (everything up to an optional trailing " # comment").
var workflowUses = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([^\s#]+)`)

// commitSHA matches the format of a full git object name.
var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// repoRoot resolves the repository root from this test file.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller: cannot locate the test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// checkCIFinding dispatches a findingCase.CiInvariant name.
func checkCIFinding(t *testing.T, invariant string) {
	t.Helper()
	switch invariant {
	case "workflow-actions-pinned":
		checkWorkflowActionsPinned(t)
	default:
		t.Fatalf("unknown CI invariant %q", invariant)
	}
}

// TestWorkflowActionsPinned is the standalone entry point for F156's invariant.
func TestWorkflowActionsPinned(t *testing.T) {
	checkWorkflowActionsPinned(t)
}

// checkWorkflowActionsPinned asserts that every external action referenced by a
// workflow is pinned to a full 40-hex commit SHA. Local actions ("./…") and
// container images pinned by digest ("docker://…@sha256:…") are exempt, as
// neither can be moved by an upstream tag.
func checkWorkflowActionsPinned(t *testing.T) {
	t.Helper()
	root := repoRoot(t)
	patterns := []string{
		filepath.Join(root, ".github", "workflows", "*.yml"),
		filepath.Join(root, ".github", "workflows", "*.yaml"),
	}
	var files []string
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		files = append(files, matches...)
	}
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatalf("no workflow files under %s", filepath.Join(root, ".github", "workflows"))
	}

	checked := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		rel, err := filepath.Rel(root, f)
		if err != nil {
			rel = f
		}
		for i, line := range strings.Split(string(data), "\n") {
			m := workflowUses.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ref := m[1]
			switch {
			case strings.HasPrefix(ref, "./"):
				continue // local composite action, in-repo and immutable
			case strings.HasPrefix(ref, "docker://"):
				if !strings.Contains(ref, "@sha256:") {
					t.Errorf("%s:%d: container action not pinned by digest: %s", rel, i+1, ref)
				}
				continue
			}
			checked++
			at := strings.LastIndex(ref, "@")
			if at < 0 {
				t.Errorf("%s:%d: action has no version, let alone a commit SHA: %s", rel, i+1, ref)
				continue
			}
			if ref := ref[at+1:]; !commitSHA.MatchString(ref) {
				t.Errorf("%s:%d: action not pinned to a full commit SHA (mutable tag/branch): %s",
					rel, i+1, ref)
			}
		}
	}
	if checked == 0 {
		t.Fatalf("no external `uses:` references found across %d workflows", len(files))
	}
	t.Logf("checked %d external action refs across %d workflows, all SHA-pinned", checked, len(files))
}
