//go:build race

package ps_test

// raceDetectorEnabled reports whether this test binary was built with the
// race detector (-race); the fuzz contract check relaxes its time budget
// under instrumentation. The production counterpart lives in the ps package
// (budget_race.go / budget_norace.go).
const raceDetectorEnabled = true
