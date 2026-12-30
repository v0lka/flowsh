package ps

import (
	"slices"
	"strings"
	"unicode"

	"github.com/odvcencio/gotreesitter"

	"github.com/v0lka/flowsh/engine"
)

// BunHandler models an external command without executing it. Name is bun or
// bunx; args excludes the executable and redirects. Nil declines the call.
type BunHandler func(name string, args []string, pos Pos) *Result

func bunName(name string) bool {
	switch strings.ToLower(name) {
	case "bun", "bun.exe", "bunx", "bunx.exe":
		return true
	}
	return false
}

// literalBunArgs reads the original elements, not the cmdlet view where a
// parameter can consume the next word. Reject the entire vector on ambiguity.
func (w *walker) literalBunArgs(cmd *gotreesitter.Node) []string {
	args := []string{}
	for i := 0; i < cmd.ChildCount(); i++ {
		n := cmd.Child(i)
		if n.Type(w.lang) != "command_elements" {
			continue
		}
		for j := 0; j < n.ChildCount(); j++ {
			ch := n.Child(j)
			text := ch.Text(w.src)
			switch ch.Type(w.lang) {
			case "command_argument_sep":
				if strings.TrimSpace(text) != "" {
					return nil
				}
				continue
			case "redirection":
				continue
			}
			if _, ok := inlineRedirect(w.pos(ch), text); ok {
				continue
			}
			arg, ok := bunLiteral(text)
			if !ok {
				return nil
			}
			args = append(args, arg)
		}
	}
	return args
}

func bunLiteral(s string) (string, bool) {
	if len(s) >= 2 && s[0] == s[len(s)-1] {
		inner := s[1 : len(s)-1]
		switch s[0] {
		case '\'':
			return inner, !strings.Contains(inner, "'")
		case '"':
			return inner, !strings.ContainsAny(inner, "\"$`")
		}
	}
	return s, s != "" && s != "--%" && !strings.HasPrefix(s, "@") &&
		!strings.ContainsAny(s, "'\"$`(){}<>,;|&#“”‘’") && strings.IndexFunc(s, unicode.IsSpace) < 0
}

func (l *lowerer) externalBun(c *Command) bool {
	if l.bun == nil || c.bunArgs == nil || !bunName(c.Name) {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(c.Name), ".exe")
	r := l.bun(name, slices.Clone(c.bunArgs), c.Pos)
	if r == nil || len(r.Effects) == 0 {
		return false
	}
	for _, e := range r.Effects {
		l.emitEff(e, atom(engine.AtomCommand, c.Name, c.Pos))
	}
	l.ders = append(l.ders, r.Derivations...)
	l.notes = append(l.notes, r.Notes...)
	l.conservative = l.conservative || r.Conservative
	l.bump = l.bump.Join(r.Destructiveness)
	return true
}
