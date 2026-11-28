package engine

// TestFlowRoleValid pins the kind each flow role marks. It lives inside the
// package because it exercises the unexported FlowRole.kind accessor.

import "testing"

func TestFlowRoleValid(t *testing.T) {
	for _, r := range FlowRoles {
		if !r.Valid() {
			t.Errorf("%q: Valid() = false, want true", string(r))
		}
	}
	if FlowRole("bogus").Valid() {
		t.Errorf("an unknown flow role reported valid")
	}
	if got, want := FlowCradle.kind(), KindCodeExec; got != want {
		t.Errorf("FlowCradle.kind() = %q, want %q", string(got), string(want))
	}
	if got, want := FlowIngest.kind(), KindFSWrite; got != want {
		t.Errorf("FlowIngest.kind() = %q, want %q", string(got), string(want))
	}
	if got := FlowNone.kind(); got != "" {
		t.Errorf("FlowNone.kind() = %q, want empty", string(got))
	}
}
