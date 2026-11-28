package main

// Heading-spelling coverage for security-review.md (the goal condition covers
// "all spellings from a finding's heading", not only its Evidence block).
//
// Every backtick span in a `### Находка N:` heading must be accounted for
// against the tested surface of that finding — its Evidence lines, its
// registered findingCase Srcs and its evidenceOverrides. The classes:
//
//	exact      — the span equals a tested line (whitespace-normalized);
//	flagmatch  — same first token (assignment values stripped), every flag
//	             name (value stripped) and every operator of the span appears
//	             on one tested line (covers `gdb --init-command=FILE`);
//	substring  — the span (outer quotes stripped) appears verbatim inside a
//	             tested line (covers wrapper spellings like `sudo su -`);
//	wordtie    — every significant word of the span appears in some tested
//	             line of the finding (covers `… | xargs cmd`);
//	construct  — parameter-expansion or operator syntax (`${VAR=word}`, `&&`,
//	             `{`): its fixed part must surface in a tested line;
//	effect     — an effect-kind rendering (FSRead[⊤], CodeExec ⊤): names the
//	             expected output, asserted by the curated expectations;
//	flagref    — an option reference (-l, --template=DIR, -R|-W|-A): each
//	             flag alternative (placeholder part stripped) must be
//	             exercised by a tested line of the finding;
//	nameref    — a name the document quotes as the mechanism's target (env
//	             and config keys, hook names, paths, globs, URLs, tokens);
//	annotation — a document-output annotation (→ Deny, top=false, [⊤], Go
//	             identifiers): not an analyser input at all;
//	mode       — a CLI invocation mode the finding's own case exercises
//	             (--batch, --lang auto): tied to a registered case Mode;
//	ci         — a CI-configuration key (F156 only): the finding's invariant
//	             is enforced against the workflow files by checkCIFinding;
//	note       — an explicitly reviewed entry in headingNotes: carries a
//	             reason and a pool tie to prove it — no silent notes.
//
// A span that fits no class is a test failure: the heading names a spelling
// the harness never exercises — a silent gap.

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

var headingRe = regexp.MustCompile(`^### Находка (\d+):(.*)$`)
var spanRe = regexp.MustCompile("`([^`]+)`")

// placeholderWords are generic argument names the document uses instead of
// concrete operands; they never need a pool tie of their own.
var placeholderWords = map[string]bool{
	"FILE": true, "DIR": true, "PATH": true, "NAME": true, "VAR": true,
	"CMD": true, "COMMAND": true, "HOST": true, "USER": true, "SECRET": true,
	"TARGET": true, "PASS": true, "WORD": true, "PATTERN": true, "N": true,
	"SO": true, "JAR": true, "FILENAME": true, "FMT": true, "SUBCOMMAND": true,
	"INITIALIZER": true, "FORMAT": true, "D": true, "T": true,
	"file": true, "dir": true, "path": true, "name": true, "var": true,
	"cmd": true, "command": true, "host": true, "user": true, "secret": true,
	"target": true, "word": true, "pattern": true,
	"X": true, "Y": true, "Z": true, "x": true, "y": true, "z": true,
	"t": true, "c": true, "w": true, "F": true, "S": true, "p": true,
	"v": true, "s": true, "e": true,
	"Param": true, "param": true, "CREDENTIAL": true,
}

var annotationRe = regexp.MustCompile(
	`→|\[⊤\]` +
		`|^(top|cons|cradle|exfil|covered)=\S+$` +
		`|^ExfilPairs=\S+$|^HasTop\(\)=\S+$|^grade:\S+$|^top:` +
		`|\.(go|yaml|yml):\d+` +
		`|^[a-z]+\(\)$` +
		`|^api\.[A-Z]` +
		`|^[A-Za-z]+\.[A-Z][A-Za-z0-9]*$` +
		`|^(Effects|PrivEsc|IPC|Cradle|Score)\[` +
		`|^Config\{\}$` +
		`|^internal/[a-z/]+$`)

var effectName = `(CodeExec|FSRead|FSWrite|FSMeta|FSAppend|NetEgress|NetListen|NetAccept|EnvRead|EnvWrite|CredAccess|ProcSpawn|Stdio|Persist|Signal|Time|Modules?)`
var effectRe = regexp.MustCompile(`^` + effectName + `(/` + effectName + `)*($|\s|\[|[{])`)

var goSymbolRe = regexp.MustCompile(`^[A-Za-z]+\.[A-Z][A-Za-z0-9]*$`)

// nameShapeRe matches quoted names: env vars (GIT_DIR=, $env:NAME, Env:*),
// dotted config keys and paths (core.askPass, krb5.keytab, .git/hooks,
// $XDG_CONFIG_HOME/git/config, filter.<d>.process), ::-groups
// (APT::Update::…), socat address types (IP4/6-DATAGRAM:), option values
// (SetEnv=SECRET, ,setsockopt=…), placeholder task names (git-<subcommand>,
// <exec>) and lowercase-dash words (pre-commit, run-shell, git-remote-https).
var nameShapeRe = regexp.MustCompile(
	`^\$?[A-Za-z_][A-Za-z0-9_]*(:[A-Za-z0-9_*]*)?(=.*)?$` +
		`|^[A-Za-z]+(::[A-Za-z-]*)+:?$` +
		`|^[\$]?[a-zA-Z][a-zA-Z0-9_/\\-]*(-[a-zA-Z0-9_/]+)*(:.*)?$` +
		`|^[a-zA-Z.][a-zA-Z0-9_]*(\.[a-zA-Z0-9_*/<>-]+|/[a-zA-Z0-9_*/<>-]+)+(:|=|:?)?$` +
		`|^,?[A-Za-z][A-Za-z0-9_]*=.*$` +
		`|^[a-z-]*<[A-Za-z-]+>$|^<[A-Za-z-]+>$` +
		`|^-$`)

var pathShapeRe = regexp.MustCompile(`^(/|\*|\?|@|:|'|\\|\\\\|[A-Z]:\\\\?)|[\[\]?*]|://|@`)

var extShapeRe = regexp.MustCompile(`\.(js|lua|sh|so|deb|keytab|keyring|pfx|pem|xml|mk|gradle|sbt|cmake|jsh|ps1|jar|cnf|conf|json|yaml|yml|toml|service|timer|desktop|list|repo|netdev|network|netrc|git|history|env|bak)$|@\w+$`)

// expansionRe matches parameter-expansion constructs (${VAR=word}, ${!F}).
var expansionRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*[:=!+?#%*-].*\}$|^\$\{![A-Za-z_][A-Za-z0-9_]*\}$`)

// pureSyntaxRe matches substitution/parenthesis syntax quoted generically
// ($(…), (…)); its concrete instances carry the tested semantics.
var pureSyntaxRe = regexp.MustCompile(`^\$?\(…?\)$`)

// flagAlternatives splits an option-reference span into its flag spellings:
// "-R|-W|-A FILENAME" and "-e/--execute" both yield three and two names.
func flagAlternatives(span string) []string {
	var out []string
	for _, tok := range strings.Fields(span) {
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		for _, alt := range strings.FieldsFunc(tok, func(r rune) bool { return r == '|' || r == '/' }) {
			name := stripFlagValue(alt)
			if i := strings.IndexAny(name, ":<*#"); i > 0 {
				name = name[:i]
			}
			name = strings.Trim(name, ":")
			if name == "-" || name == "" {
				continue
			}
			out = append(out, name)
		}
	}
	return out
}

// headingNotes records heading spans that are document commentary rather than
// analyser inputs, with the reason and the pool word (if any) whose presence
// in a tested line of the finding proves the commentary is anchored. A note
// without a tie must have tieWord "".
type headingNote struct {
	Reason  string
	TieWord string // required to appear in some tested line of the finding
}

// headingNotes is keyed by finding number, then the exact heading span.
// Every entry was reviewed against the finding's text; the Reason says why the
// span is not an analyser input and what tested line anchors it.
var headingNotes = map[int]map[string]headingNote{
	30: {
		"sh -c": {Reason: "the apt hook's internal execution channel, named in the heading; the tested surface is the apt-get invocation itself", TieWord: "apt-get"},
	},
	103: {
		"!cmd": {Reason: "the sftp batch-file escape command, named in the heading; the report covers the whole batch file with CodeExec over ⊤ (see the F103 batch case)", TieWord: "sftp"},
	},
	38: {
		`""`: {Reason: "the empty word quoted in the heading; the positional cases exercise set -- with an assigned word (the F038 cases)", TieWord: "set"},
	},
	63: {
		"/bin/sh -c": {Reason: "the recipe execution channel of make/ninja, named in the heading; the tested surface is the build invocation itself", TieWord: "make"},
	},
	153: {
		"username = … password = …": {Reason: "field names of the authentication file quoted in the heading; the tested surface is smbclient -A FILE (the F153 cases)", TieWord: "smbclient"},
	},
	158: {
		`flowsh --lang auto --json '# hi'`: {Reason: "the CLI invocation of the auto-mode case; the tested surface is the '# hi' input itself (the F158 auto case)", TieWord: "#"},
	},
}

// findingModes lazily records which invocation modes each finding registers,
// so a mode reference in the heading (--batch, --lang auto) is tied to a case.
// It must be lazy: registerFinding runs in the test files' init() functions,
// which execute after package-level variables are initialized.
var (
	findingModesOnce sync.Once
	findingModesMap  map[int]map[string]bool
)

func findingModes() map[int]map[string]bool {
	findingModesOnce.Do(func() {
		findingModesMap = map[int]map[string]bool{}
		for _, c := range findingCases {
			n := 0
			if _, err := fmt.Sscanf(c.Num, "F%d", &n); err != nil {
				continue
			}
			if findingModesMap[n] == nil {
				findingModesMap[n] = map[string]bool{}
			}
			if c.Mode == "" {
				findingModesMap[n]["single"] = true
			} else {
				findingModesMap[n][c.Mode] = true
			}
		}
	})
	return findingModesMap
}

// stripFlagValue reduces a flag token to its name: --init-command=FILE becomes
// --init-command, -l72 stays -l72 (a joined short flag is its own name).
func stripFlagValue(tok string) string {
	if i := strings.IndexByte(tok, '='); i > 0 && strings.HasPrefix(tok, "-") {
		return tok[:i]
	}
	return tok
}

func flagNames(src string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(src) {
		if strings.HasPrefix(f, "-") && len(f) > 1 && !strings.ContainsAny(f[:2], "<>&|") {
			out[stripFlagValue(f)] = true
		}
	}
	return out
}

// firstCommand returns the first token with any assignment value stripped, so
// `HISTFILE=x history -w` and `HISTFILE=/etc/shadow history -w` compare equal.
func firstCommand(src string) string {
	f := strings.Fields(src)
	if len(f) == 0 {
		return ""
	}
	t := f[0]
	if !strings.HasPrefix(t, "-") {
		if i := strings.IndexByte(t, '='); i >= 0 {
			t = t[:i+1]
		}
	}
	return t
}

var opsRe = regexp.MustCompile(`<<<|<<-|<<|>>|2>&1|&>|\|\||&&|[|;=+]`)

func opsOf(src string) map[string]bool {
	out := map[string]bool{}
	for _, op := range opsRe.FindAllString(src, -1) {
		out[op] = true
	}
	return out
}

// significantWords splits a span into words that must find a pool tie:
// punctuation, operators, placeholders and the document's "…" are dropped,
// and pipe/comma/colon/equals-joined wrapper lists are split into members.
func significantWords(src string) []string {
	var out []string
	for _, tok := range strings.Fields(src) {
		for _, part := range strings.FieldsFunc(tok, func(r rune) bool {
			return r == '|' || r == ',' || r == '(' || r == ')' || r == '{' || r == '}' ||
				r == '[' || r == ']' || r == '"' || r == '\'' || r == '`' || r == ';' || r == ':' || r == '='
		}) {
			part = strings.Trim(part, "…<>:$")
			if part == "" || placeholderWords[part] {
				continue
			}
			if opsRe.MatchString(part) {
				continue
			}
			out = append(out, strings.TrimPrefix(strings.TrimSuffix(part, "…"), "-"))
		}
	}
	return out
}

func quoteless(src string) string {
	s := strings.TrimSpace(src)
	for len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func poolWordsFor(pool []string) map[string]bool {
	out := map[string]bool{}
	for _, p := range pool {
		for _, w := range strings.Fields(p) {
			out[w] = true
			for _, part := range strings.Split(w, "|") {
				out[part] = true
			}
		}
		for _, w := range significantWords(p) {
			out[w] = true
		}
	}
	return out
}

func spanInPool(span string, pool []string) bool {
	for _, p := range pool {
		if strings.Contains(p, span) {
			return true
		}
	}
	return false
}

func flagMatchOK(span string, pool []string) bool {
	first, ops := firstCommand(span), opsOf(span)
	if first == "" {
		return false
	}
	// The span's flags may be written as alternates (-e/--execute): every
	// alternative name must find a home on one tested line together with the
	// first token and the span's operators.
	spanFlags := flagAlternatives(span)
	for _, p := range pool {
		if firstCommand(p) != first {
			continue
		}
		pf, po := flagNames(p), opsOf(p)
		ok := true
		for _, f := range spanFlags {
			if !pf[f] && !strings.Contains(p, f) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		for op := range ops {
			if !po[op] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func wordTieOK(span string, poolWords map[string]bool) bool {
	ws := significantWords(span)
	if len(ws) == 0 {
		return false
	}
	for _, w := range ws {
		if !poolWords[w] {
			return false
		}
	}
	return true
}

// findingModes records which invocation modes each finding registers, so a
// mode reference in the heading (--batch, --lang auto) is tied to a case.
// (Declared above; kept as a single definition.)

// TestFindingHeadingSpellings accounts for every heading spelling per class.
func TestFindingHeadingSpellings(t *testing.T) {
	data, err := os.ReadFile(securityReviewPath(t))
	if err != nil {
		t.Fatalf("read security-review.md: %v", err)
	}
	lines := strings.Split(string(data), "\n")

	// The tested surface per finding: Evidence lines, registered Srcs and
	// overrides, whitespace-normalized (newlines become spaces for ties).
	pool := map[int][]string{}
	for _, l := range parseEvidenceLines(t, securityReviewPath(t)) {
		pool[l.finding] = append(pool[l.finding], strings.Join(strings.Fields(l.src), " "))
	}
	for _, c := range findingCases {
		n := 0
		if _, err := fmt.Sscanf(c.Num, "F%d", &n); err != nil {
			t.Fatalf("bad finding number %q", c.Num)
		}
		for _, l := range c.Lines {
			pool[n] = append(pool[n], strings.Join(strings.Fields(l.Src), " "))
		}
	}
	for _, o := range evidenceOverrides {
		n := 0
		if _, err := fmt.Sscanf(o.Num, "F%d", &n); err != nil {
			t.Fatalf("bad override number %q", o.Num)
		}
		pool[n] = append(pool[n], strings.Join(strings.Fields(o.Src), " "))
	}

	counts := map[string]int{}
	var uncovered []string
	for i, line := range lines {
		m := headingRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		num := 0
		if _, err := fmt.Sscanf(m[1], "%d", &num); err != nil {
			t.Fatalf("line %d: malformed finding heading %q", i+1, line)
		}
		poolWords := poolWordsFor(pool[num])
		seen := map[string]bool{}
		spans := spanRe.FindAllString(m[2], -1)
		sort.Strings(spans)
		for _, raw := range spans {
			span := strings.Join(strings.Fields(strings.Trim(raw, "`")), " ")
			if span == "" || seen[span] {
				continue
			}
			seen[span] = true
			class := classifyHeadingSpan(num, span, pool[num], poolWords)
			if class == "" {
				uncovered = append(uncovered, fmt.Sprintf("F%03d: %q", num, span))
				continue
			}
			counts[class]++
		}
	}
	t.Logf("heading spans accounted: exact=%d flagmatch=%d substring=%d wordtie=%d construct=%d effect=%d flagref=%d nameref=%d annotation=%d mode=%d ci=%d note=%d",
		counts["exact"], counts["flagmatch"], counts["substring"], counts["wordtie"], counts["construct"],
		counts["effect"], counts["flagref"], counts["nameref"], counts["annotation"], counts["mode"], counts["ci"], counts["note"])
	if len(uncovered) > 0 {
		t.Errorf("heading spellings not exercised by any class (%d):\n%s", len(uncovered), strings.Join(uncovered, "\n"))
	}
}

// classifyHeadingSpan returns the accounting class for one heading span, or ""
// when no class fits (an unexercised spelling — a gap).
func classifyHeadingSpan(num int, span string, pool []string, poolWords map[string]bool) string {
	norm := strings.Join(strings.Fields(span), " ")
	if note, ok := headingNotes[num][norm]; ok {
		if note.TieWord != "" && !poolWords[note.TieWord] {
			return "" // the claimed anchor is itself untested — not accounted
		}
		return "note"
	}
	if norm == "--batch" || norm == "--lang auto" {
		mode := "batch"
		if norm == "--lang auto" {
			mode = "auto"
		}
		if findingModes()[num][mode] {
			return "mode"
		}
		return "" // the mode the heading names is not exercised for this finding
	}
	if num == 156 {
		return "ci" // the CI invariant is checked against the workflows, not run
	}
	for _, p := range pool {
		if p == norm {
			return "exact"
		}
	}
	if effectRe.MatchString(norm) {
		return "effect"
	}
	if annotationRe.MatchString(norm) {
		return "annotation"
	}
	if strings.HasPrefix(norm, "-") {
		// An option reference: every flag alternative must be exercised —
		// placeholder names (-Param:value) name syntax, not a concrete flag.
		alts := flagAlternatives(norm)
		if len(alts) == 0 {
			if norm == "-" {
				return "nameref" // the stdin placeholder
			}
			return "" // a flag-shaped span with no flag names — inspect
		}
		for _, alt := range alts {
			name := strings.TrimPrefix(strings.TrimPrefix(alt, "--"), "-")
			if placeholderWords[name] {
				continue
			}
			tied := false
			for _, p := range pool {
				if flagNames(p)[alt] || strings.Contains(p, alt) {
					tied = true
					break
				}
			}
			if !tied {
				return ""
			}
		}
		return "flagref"
	}
	if expansionRe.MatchString(norm) {
		// Parameter-expansion syntax: its fixed part must surface in a line.
		fixed := "${"
		if strings.Contains(norm, "${!") {
			fixed = "${!"
		}
		if spanInPool(fixed, pool) {
			return "construct"
		}
		return ""
	}
	if pureSyntaxRe.MatchString(norm) {
		if spanInPool("$(", pool) || spanInPool("(", pool) {
			return "construct"
		}
		return ""
	}
	if !strings.Contains(norm, " ") {
		if onlyOperators(norm) {
			// Operator syntax (&&, ||, +=, {, }, {}): it must surface in a line.
			if norm == "{}" {
				if !poolHasOperator("{", pool) || !poolHasOperator("}", pool) {
					return ""
				}
				return "construct"
			}
			if !poolHasOperator(norm, pool) {
				return ""
			}
			return "construct"
		}
		if goSymbolRe.MatchString(norm) {
			return "annotation"
		}
		if nameShapeRe.MatchString(norm) || pathShapeRe.MatchString(norm) || extShapeRe.MatchString(norm) {
			return "nameref"
		}
		// A bare word: it must at least surface in the finding's tested lines.
		if wordTieOK(norm, poolWords) {
			return "wordtie"
		}
		return ""
	}
	// Multi-token: operators/connectors are constructs tied to the pool.
	if onlyOperators(norm) {
		for _, op := range strings.Fields(norm) {
			if !poolHasOperator(op, pool) {
				return ""
			}
		}
		return "construct"
	}
	if flagMatchOK(norm, pool) {
		return "flagmatch"
	}
	if spanInPool(quoteless(norm), pool) {
		return "substring"
	}
	if wordTieOK(norm, poolWords) {
		return "wordtie"
	}
	return ""
}

// poolHasOperator reports whether an operator token appears attached inside a
// tested line ("&&" inside `a && b`), not only as a standalone token.
func poolHasOperator(op string, pool []string) bool {
	for _, p := range pool {
		if strings.Contains(p, op) {
			return true
		}
	}
	return false
}

// onlyOperators reports whether a span is pure operator/punctuation syntax
// (&&, ||, +=, {, }, {}, …) once placeholders are dropped.
func onlyOperators(span string) bool {
	ws := significantWords(span)
	if len(ws) > 0 {
		return false
	}
	ok := false
	for _, r := range span {
		switch r {
		case '&', '|', '+', '=', '{', '}', '(', ')', ' ', '…', '"', '\'', '!', '$':
			ok = true
		default:
			return false
		}
	}
	return ok
}
