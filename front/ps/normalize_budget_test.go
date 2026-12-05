package ps

import (
	"strings"
	"testing"
)

func TestNormalizeSourceBudgetsUnterminatedScans(t *testing.T) {
	const complete = "$items.Where{ $_ }\n"
	if got, mapper := normalizeSource(complete); got == complete || mapper == nil {
		t.Fatal("control: a complete block must be rewritten")
	}

	src := complete + strings.Repeat("$items.Where{ ", 6) + strings.Repeat(" ", 256)
	if got, mapper := normalizeSource(src); got != src || mapper != nil {
		t.Fatal("expired scan budget must discard partial rewrites and the mapper")
	}
}
