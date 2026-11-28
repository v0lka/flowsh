//go:build !race

package ps_test

// raceDetectorEnabled is false in an ordinary (non-race) build; see
// raceprobe_race_test.go for the -race counterpart.
const raceDetectorEnabled = false
