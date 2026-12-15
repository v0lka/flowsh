package api_test

import (
	"fmt"

	"github.com/v0lka/flowsh/api"
)

// ExampleParse is the embedding example for the parse surface: it reads the
// quote provenance and redirection the report-level analysis never exposes.
func ExampleParse() {
	s, err := api.Parse(api.LangBash, `echo "$HOME" > notes.txt`)
	if err != nil {
		fmt.Println(err)
		return
	}
	seg := s.Segments[0]
	fmt.Println(s.Version, seg.Binary, seg.Fields[1].Quote)
	for _, r := range seg.Redirects {
		fmt.Println(r.Op, r.Target)
	}
	// Output:
	// parse-surface/v2 echo double
	// > notes.txt
}
