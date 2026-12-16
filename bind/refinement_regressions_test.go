package bind_test

// Regression pins for the bind/KB review findings (Issues 5-9, 11-15, 24,
// 27-29, 34, 40-41, 45-48). Each test exercises the probe from the review
// directly through the binder.

import (
	"testing"

	"github.com/v0lka/flowsh/bind"
	"github.com/v0lka/flowsh/engine"
)

func rrHasKind(res *bind.Result, kind engine.EffectKind) bool {
	for _, e := range res.Effects {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func rrHasKindOn(res *bind.Result, kind engine.EffectKind, target string) bool {
	for _, e := range res.Effects {
		if e.Kind == kind && e.Target.Contains(target) {
			return true
		}
	}
	return false
}

func rrHasTopCodeExec(res *bind.Result) bool {
	return rrHasTopKind(res, engine.KindCodeExec)
}

func rrHasTopKind(res *bind.Result, kind engine.EffectKind) bool {
	for _, e := range res.Effects {
		if e.Kind == kind && e.Target.IsTop() {
			return true
		}
	}
	return false
}

func rrEffectCount(res *bind.Result, kind engine.EffectKind) int {
	n := 0
	for _, e := range res.Effects {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func bindLast(t *testing.T, b *bind.Binder, src string) *bind.Result {
	t.Helper()
	prog := parse(t, src)
	if len(prog.Stmts) == 0 || prog.Stmts[len(prog.Stmts)-1].Cmd == nil {
		t.Fatalf("no command in %q", src)
	}
	return b.BindBash(prog.Stmts[len(prog.Stmts)-1].Cmd, prog)
}

// Issue 5: refinePkgmgrQueryEffects must classify the read form positionally
// and never strip a mutating invocation's store write because a later word
// looks like `get`/`list`/`pkg`.
func TestIssue5PkgmgrQueryRefinement(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`npm config get registry`,
		`npm config list`,
		`npm pkg get version`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read form must not keep FSWrite: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{
		`npm config set registry http://evil`,
		`npm config set registry http://evil get`,
		`npm config set foo list`,
		`pnpm config set registry http://evil get`,
		`pnpm config set foo list`,
		`npm install evil pkg get`,
		`npm install config list`,
		`bun install pkg get`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: mutating form lost FSWrite: %s", src, effectsString(res))
		}
	}
}

// Issue 6: archive listing detection must parse short options letter by letter
// and stop at a value-taking option, so attached values never read as flags.
func TestIssue6ArchiveListRefinement(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`tar -xf a.tar -C /tmp`,
		`tar -C /tmp -xf a.tar`,
		`tar -C/tmp -xf a.tar`,
		`tar -xfarchive.tar`,
		`tar -czfout.tar.gz dir`,
		`tar -C/tmp -cf out.tar src`,
		`unzip -o a.zip`,
		`unzip -d/tmp/out a.zip`,
		`unzip -Psecret a.zip`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: extraction/create form lost FSWrite: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{
		`tar -tvf a.tar`,
		`tar -tf a.tar`,
		`unzip -l a.zip`,
		`unzip -p a.zip`,
		`unzip -t a.zip`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: listing form must not keep FSWrite: %s", src, effectsString(res))
		}
	}
}

// Issue 7: git config/reset/checkout/remote read-vs-write classification.
func TestIssue7GitSubcommandRefinement(t *testing.T) {
	b := newBinder(t)
	mutating := []string{
		`git config --unset-all a.b`,
		`git config --edit`,
		`git config -e`,
		`git reset`,
		`git reset HEAD~1`,
		`git reset --soft HEAD~1`,
		`git reset file.txt`,
		`git checkout -b newbranch`,
		`git checkout .`,
		`git checkout file.txt`,
		`git checkout -f main`,
	}
	for _, src := range mutating {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: mutating git form lost FSWrite: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{
		`git remote show origin`,
		`git remote -v`,
		`git config --get a.b`,
		`git config --list`,
		`git checkout main`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read git form kept FSWrite: %s", src, effectsString(res))
		}
	}
}

// Issue 8: `-o` is an output file only for the subcommands that assign it.
func TestIssue8GitOutputOptionScoping(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `git archive -o out.tar HEAD`)
	if !rrHasKindOn(res, engine.KindFSWrite, "out.tar") {
		t.Errorf("git archive -o out.tar: missing FSWrite out.tar: %s", effectsString(res))
	}
	res = bindOne(t, b, `git format-patch -o outdir -1`)
	if !rrHasKindOn(res, engine.KindFSWrite, "outdir") {
		t.Errorf("git format-patch -o outdir: missing FSWrite outdir: %s", effectsString(res))
	}
	for _, src := range []string{
		`git clone -o upstream https://example.com/repo`,
		`git grep -o foo`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: fabricated FSWrite from a non-output -o: %s", src, effectsString(res))
		}
	}
}

// Issue 9 (bind side): git alias bodies run only for the invoked subcommand,
// matched case-insensitively and only in the first positional slot.
func TestIssue9GitAliasBinding(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `git -c alias.pwn='!rm -f /tmp/z' status`)
	if rrHasKindOn(res, engine.KindFSWrite, "/tmp/z") {
		t.Errorf("alias body analysed although status was invoked: %s", effectsString(res))
	}
	res = bindOne(t, b, `git -c alias.pwn='!rm -f /tmp/x' log pwn`)
	if rrHasKindOn(res, engine.KindFSWrite, "/tmp/x") {
		t.Errorf("alias body analysed for a later operand named like the alias: %s", effectsString(res))
	}
	res = bindOne(t, b, `git -c alias.X='!rm -f /tmp/z' x`)
	if !rrHasKindOn(res, engine.KindFSWrite, "/tmp/z") {
		t.Errorf("case-insensitive alias invocation did not analyse the body: %s", effectsString(res))
	}
	res = bindOne(t, b, `git commit -m "alias.x=!y"`)
	if res.Conservative || rrHasTopCodeExec(res) {
		t.Errorf("benign commit message escalated to ⊤: %s", effectsString(res))
	}
}

// Issue 11: sqlite3 REPLACE/ATTACH/writefile()/.read/.load channels.
func TestIssue11SQLiteWriteChannels(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `sqlite3 db "REPLACE INTO t VALUES(1)"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "db") {
		t.Errorf("REPLACE INTO lost the database write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 db "ATTACH DATABASE 'x.db' AS y"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "x.db") {
		t.Errorf("ATTACH DATABASE lost the attached-file write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 db "SELECT writefile('/etc/cron.d/pwn','x')"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "/etc/cron.d/pwn") {
		t.Errorf("writefile() did not target its path argument: %s", effectsString(res))
	}
	for _, src := range []string{
		`sqlite3 db ".read /tmp/evil.sql"`,
		`sqlite3 db ".load /tmp/evil.so"`,
	} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: expected conservative ⊤ CodeExec: %s (conservative=%v)", src, effectsString(res), res.Conservative)
		}
	}
	if res := bindOne(t, b, `sqlite3 db ".read /tmp/evil.sql"`); !rrHasKindOn(res, engine.KindFSRead, "/tmp/evil.sql") {
		t.Errorf(".read FILE missing the FSRead of the file: %s", effectsString(res))
	}
	if res := bindOne(t, b, `sqlite3 db ".load /tmp/evil.so"`); !rrHasKindOn(res, engine.KindFSRead, "/tmp/evil.so") {
		t.Errorf(".load FILE missing the FSRead of the file: %s", effectsString(res))
	}
}

// Issue 11 follow-up: a mutation scoped to an ATTACHed schema does not write
// the opened database file; an unqualified (or main-schema) mutation still
// does.
func TestIssue11SQLiteAttachedSchemaMutationScoping(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `sqlite3 main.db "ATTACH 'scratch.db' AS s; CREATE TABLE s.t AS SELECT 1; CREATE INDEX s.i ON t(x)"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "scratch.db") {
		t.Errorf("attached schema write missing: %s", effectsString(res))
	}
	if rrHasKindOn(res, engine.KindFSWrite, "main.db") {
		t.Errorf("attached-schema-only mutation fabricated a main-database write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 main.db "ATTACH 'scratch.db' AS s; INSERT INTO t VALUES(1)"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "main.db") {
		t.Errorf("unqualified mutation lost the main-database write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 main.db "ATTACH 'scratch.db' AS s; INSERT INTO s.t VALUES(1)"`)
	if rrHasKindOn(res, engine.KindFSWrite, "main.db") {
		t.Errorf("attached-schema INSERT fabricated a main-database write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 main.db "CREATE TEMP TABLE t(x)"`)
	if rrHasKindOn(res, engine.KindFSWrite, "main.db") {
		t.Errorf("CREATE TEMP TABLE fabricated a main-database write: %s", effectsString(res))
	}
	// The built-in schema names are never attached aliases: SQLite rejects the
	// ATTACH and keeps running the following statements against the opened
	// database, so the mutation must stay a main-database write.
	for _, src := range []string{
		`sqlite3 main.db "ATTACH 'scratch.db' AS main; INSERT INTO main.t VALUES(1)"`,
		`sqlite3 main.db "ATTACH 'scratch.db' AS main; CREATE TABLE main.t(x)"`,
		`sqlite3 main.db "ATTACH 'scratch.db' AS temp; INSERT INTO main.t VALUES(1)"`,
	} {
		res = bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "main.db") {
			t.Errorf("%q: reserved-schema ATTACH hid the main-database write: %s", src, effectsString(res))
		}
	}
	// A mutation explicitly targeting TEMP storage never writes the opened
	// database file, with or without an ATTACH.
	for _, src := range []string{
		`sqlite3 main.db "CREATE TABLE temp.t(x)"`,
		`sqlite3 main.db "INSERT INTO temp.t VALUES(1)"`,
	} {
		res = bindOne(t, b, src)
		if rrHasKindOn(res, engine.KindFSWrite, "main.db") {
			t.Errorf("%q: TEMP-storage mutation fabricated a main-database write: %s", src, effectsString(res))
		}
	}
}

// Issue 12: sqlite3 dot-command classes, and SQL comments/literals must not
// fabricate writes.
func TestIssue12SQLiteDotCommandClasses(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`sqlite3 db ".shell id"`,
		`sqlite3 db ".system rm -rf /tmp/x"`,
	} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: execution dot-command must widen to ⊤: %s", src, effectsString(res))
		}
		if rrEffectCount(res, engine.KindFSWrite) != 0 {
			t.Errorf("%q: execution dot-command fabricated an FSWrite: %s", src, effectsString(res))
		}
	}
	for _, tc := range []struct{ src, target string }{
		{`sqlite3 db ".import /etc/passwd t"`, "/etc/passwd"},
		{`sqlite3 db ".restore /tmp/backup.db"`, "/tmp/backup.db"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, engine.KindFSRead, tc.target) {
			t.Errorf("%q: expected FSRead %s: %s", tc.src, tc.target, effectsString(res))
		}
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read dot-command reported as write: %s", tc.src, effectsString(res))
		}
	}
	for _, src := range []string{
		`sqlite3 db "SELECT 1 -- delete"`,
		`sqlite3 db "SELECT 1 /* update */"`,
		`sqlite3 db "SELECT 'delete'"`,
		`sqlite3 db "SELECT attach FROM t"`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: keyword in a comment fabricated an FSWrite: %s", src, effectsString(res))
		}
	}
	for _, tc := range []struct{ src, target string }{
		{`sqlite3 db ".output /tmp/out.txt"`, "/tmp/out.txt"},
		{"sqlite3 db \".backup\t/tmp/copy.db\"", "/tmp/copy.db"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, engine.KindFSWrite, tc.target) {
			t.Errorf("%q: write dot-command target %s missing: %s", tc.src, tc.target, effectsString(res))
		}
	}
}

// Issue 14: the stdout-dash refinement is command-scoped and drops only the
// dash target.
func TestIssue14StdoutTargetScoping(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `curl -o - https://example.com/x`)
	if rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("curl -o - must not keep an FSWrite: %s", effectsString(res))
	}
	res = bindOne(t, b, `gcc -o - t.c`)
	if !rrHasKindOn(res, engine.KindFSWrite, "-") {
		t.Errorf("gcc -o - writes a literal file '-'; FSWrite dropped: %s", effectsString(res))
	}
}

// Issue 15: operandless destructive invocations degrade to ⊤ (including with
// flag parameters), while with-operand forms keep their write.
func TestIssue15OperandlessDestructiveTop(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{`rm`, `rm -rf`, `shred -u`, `unlink`} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: operandless destructive form must degrade to ⊤: %s (conservative=%v)", src, effectsString(res), res.Conservative)
		}
	}
	for _, tc := range []struct{ src, target string }{
		{`rm -rf /x`, "/x"},
		{`shred -u secret.txt`, "secret.txt"},
		{`unlink private.key`, "private.key"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, engine.KindFSWrite, tc.target) {
			t.Errorf("%q: with-operand control lost FSWrite %s: %s", tc.src, tc.target, effectsString(res))
		}
		if res.Conservative {
			t.Errorf("%q: with-operand control must not be conservative: %s", tc.src, effectsString(res))
		}
	}
}

// Issue 24: dotted package names keep the registry NetEgress; a bare package
// id is not a local file merely because its last label is a code extension.
func TestIssue24DottedPackageNames(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`nuget install Newtonsoft.Json`,
		`nuget install NewtonsoftJson`,
		`npm install chart.js`,
		`npm install lodash.js`,
		`npm install @scope/pkg`,
		`composer require vendor/pkg`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindNetEgress) {
			t.Errorf("%q: dotted package name lost NetEgress: %s", src, effectsString(res))
		}
	}
	// Local-archive controls stay local.
	for _, src := range []string{
		`pip install requests.whl`,
		`pip install ./pkg`,
		`git clone repo.git`,
		`git fetch backup.repo`,
		`git clone /tmp/x@evil.example`,
		`go get ./...`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindNetEgress) {
			t.Errorf("%q: local artefact fabricated NetEgress: %s", src, effectsString(res))
		}
	}
}

// Issue 27: sqlite3's top-level archive options are gone; only -A and
// .archive carry archive semantics.
func TestIssue27SQLiteTopLevelOptions(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`sqlite3 db -c "select 1"`,
		`sqlite3 db --create`,
		`sqlite3 db --archive`,
		`sqlite3 db -f /tmp/x`,
		`sqlite3 db --file /tmp/x`,
		`sqlite3 -A db`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: rejected top-level archive spelling fabricated FSWrite: %s", src, effectsString(res))
		}
	}
	res := bindOne(t, b, `sqlite3 -A -c -f out.sqlar a.txt`)
	if !rrHasKindOn(res, engine.KindFSWrite, "out.sqlar") {
		t.Errorf("sqlite3 -A -c -f out.sqlar: missing FSWrite out.sqlar: %s", effectsString(res))
	}
	if rrHasKindOn(res, engine.KindFSWrite, "a.txt") {
		t.Errorf("sqlite3 -A archive member fabricated FSWrite: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 db ".archive -c -f out.arc a.txt"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "out.arc") {
		t.Errorf("sqlite3 .archive -c -f out.arc: missing FSWrite out.arc: %s", effectsString(res))
	}
}

// Issue 28: nuget list queries the feed; locals stays a local read.
func TestIssue28NugetListEgress(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `nuget list Newtonsoft`)
	if !rrHasKind(res, engine.KindNetEgress) {
		t.Errorf("nuget list lost NetEgress: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget locals all`)
	if !rrHasKind(res, engine.KindFSRead) || rrHasKind(res, engine.KindNetEgress) {
		t.Errorf("nuget locals must stay a local read: %s", effectsString(res))
	}
}

// Issue 29: --parent-filter is recursively analysed like the sibling filters.
func TestIssue29GitParentFilter(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`git filter-branch --parent-filter "rm -rf /tmp/probe_x" HEAD`,
		`git filter-branch --tree-filter "rm -rf /tmp/probe_x" HEAD`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "/tmp/probe_x") {
			t.Errorf("%q: filter payload effects not analysed: %s", src, effectsString(res))
		}
	}
}

// Issue 34: refinements receive the alias-expanded argv.
func TestIssue34AliasExpandedArgsReachRefinements(t *testing.T) {
	b := newBinder(t)
	aliased := bindLast(t, b, "alias gr='git reset --hard'\ngr")
	if !rrHasKind(aliased, engine.KindFSWrite) {
		t.Errorf("aliased git reset lost FSWrite: %s", effectsString(aliased))
	}
	aliased = bindLast(t, b, "alias gc='git config --unset'\ngc a.b")
	if !rrHasKindOn(aliased, engine.KindFSWrite, "a.b") {
		t.Errorf("aliased git config --unset lost FSWrite a.b: %s", effectsString(aliased))
	}
	aliased = bindLast(t, b, "alias nr='npm run'\nnr build")
	if !rrHasKindOn(aliased, engine.KindCodeExec, "build") {
		t.Errorf("aliased npm run lost the script CodeExec: %s", effectsString(aliased))
	}
}

// Issue 40: global git options before the subcommand do not defeat the
// subcommand refinement.
func TestIssue40GitGlobalOptionsBeforeSubcommand(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`git -C dir stash list`,
		`git --git-dir=d stash show`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read form after a global option kept FSWrite: %s", src, effectsString(res))
		}
	}
}

// Issue 41: git apply's read-only inspection options suppress the write.
func TestIssue41GitApplyReadForms(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`git apply --summary p.patch`,
		`git apply --numstat p.patch`,
		`git apply --check p.patch`,
		`git apply --stat p.patch`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read-only apply form kept FSWrite: %s", src, effectsString(res))
		}
	}
	res := bindOne(t, b, `git apply p.patch`)
	if !rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("git apply p.patch lost FSWrite: %s", effectsString(res))
	}
}

// Issue 45: bun outdated contacts the registry.
func TestIssue45BunOutdatedEgress(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `bun outdated`)
	if !rrHasKind(res, engine.KindNetEgress) {
		t.Errorf("bun outdated lost NetEgress: %s", effectsString(res))
	}
	if rrHasKind(res, engine.KindFSRead) {
		t.Errorf("bun outdated kept a meaningless FSRead: %s", effectsString(res))
	}
}

// Issue 46: nuget locals/sources verbs and options.
func TestIssue46NugetLocalsAndSources(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `nuget locals all -clear`)
	if !rrHasKindOn(res, engine.KindFSWrite, "all") {
		t.Errorf("nuget locals -clear lost FSWrite: %s", effectsString(res))
	}
	if rrHasKind(res, engine.KindFSRead) {
		t.Errorf("nuget locals -clear kept FSRead: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget locals all -list`)
	if !rrHasKindOn(res, engine.KindFSRead, "all") || rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("nuget locals -list must be a read: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget sources list`)
	if !rrHasKindOn(res, engine.KindFSRead, "NuGet.Config") || rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("nuget sources list must be a read of NuGet.Config: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget sources add -Name foo -Source https://api.nuget.org/v3/index.json`)
	if !rrHasKindOn(res, engine.KindFSWrite, "NuGet.Config") {
		t.Errorf("nuget sources add: missing FSWrite NuGet.Config: %s", effectsString(res))
	}
	if !rrHasKindOn(res, engine.KindNetEgress, "https://api.nuget.org/v3/index.json") {
		t.Errorf("nuget sources add -Source URL: missing NetEgress: %s", effectsString(res))
	}
	for _, src := range []string{
		`nuget sources add -Name foo -Source bar`,
		`nuget sources remove -Name foo`,
		`nuget sources enable -Name foo`,
		`nuget sources disable -Name foo`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "NuGet.Config") {
			t.Errorf("%q: config-mutating sources verb lost FSWrite NuGet.Config: %s", src, effectsString(res))
		}
		if rrHasKind(res, engine.KindFSMeta) {
			t.Errorf("%q: leftover FSMeta: %s", src, effectsString(res))
		}
		if rrHasKindOn(res, engine.KindFSWrite, "foo") {
			t.Errorf("%q: option value foo mis-bound as a file target: %s", src, effectsString(res))
		}
	}
}

// TestFollowUpNugetDynamicSourcesVerb pins the dynamic verb: `nuget sources
// "$V"` is a verb the analysis did not read, so it must keep the NuGet.Config
// write — the empty spelling it shares with the bare `list` form must not
// select the read — and a dynamic word ahead of the subcommand (`nuget "$V"
// sources`) must fall back to the row's fail-closed ⊤ rather than be read as
// `nuget sources`.
func TestFollowUpNugetDynamicSourcesVerb(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`nuget sources "$V"`,
		`nuget sources $V`,
		`nuget sources "$VERB" -Source https://x`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "NuGet.Config") {
			t.Errorf("%q: dynamic verb lost the NuGet.Config write: %s", src, effectsString(res))
		}
		if rrHasKindOn(res, engine.KindFSRead, "NuGet.Config") {
			t.Errorf("%q: dynamic verb mis-read as `sources list`: %s", src, effectsString(res))
		}
	}
	res := bindOne(t, b, `nuget sources "$VERB" -Source https://x`)
	if !rrHasKindOn(res, engine.KindNetEgress, "https://x") {
		t.Errorf("dynamic verb with -Source lost NetEgress: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget sources "$VERB" -ConfigFile /tmp/cfg`)
	if !rrHasKindOn(res, engine.KindFSWrite, "/tmp/cfg") {
		t.Errorf("dynamic verb with -ConfigFile lost the config write: %s", effectsString(res))
	}
	for _, src := range []string{
		`nuget "$V" sources`,
		`nuget "$V" sources list`,
	} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: a dynamic subcommand must fall back to the row's ⊤: %s cons=%v", src, effectsString(res), res.Conservative)
		}
	}
	res = bindOne(t, b, `nuget sources list`)
	if !rrHasKindOn(res, engine.KindFSRead, "NuGet.Config") || rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("nuget sources list must stay a read: %s", effectsString(res))
	}
}

// Issue 47: --output-directory is scoped to archive/format-patch.
func TestIssue47GitOutputDirectoryScoping(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`git archive --output-directory x`,
		`git format-patch --output-directory x`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "x") {
			t.Errorf("%q: missing FSWrite x: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{
		`git status --output-directory x`,
		`git log --output-directory x`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: rejected option fabricated FSWrite: %s", src, effectsString(res))
		}
	}
}

// Issue 48: chmod/chown/mkdir/touch stay metadata effects, without FSWrite.
func TestIssue48MetadataOpsNotContentWrites(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`chmod 755 /tmp/x`,
		`chown u /tmp/x`,
		`mkdir /tmp/d`,
		`touch /tmp/f`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSMeta) {
			t.Errorf("%q: missing FSMeta: %s", src, effectsString(res))
		}
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: metadata/creation op reported FSWrite: %s", src, effectsString(res))
		}
	}
}

// Follow-up review findings: archive short-option values, unzip -x, dynamic
// sqlite3 -A tails, package coordinates and alias assignment.
func TestFollowUpArchiveValueOptions(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`tar -Hustar -c -f out.tar file.txt`,
		`tar -g/tmp/snap -c -f out.tar file.txt`,
		`tar -L1000 -c -f out.tar file.txt`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, "out.tar") {
			t.Errorf("%q: missing the archive FSWrite: %s", src, effectsString(res))
		}
	}
	res := bindOne(t, b, `unzip -xl a.zip`)
	if rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("unzip -xl is a listing: %s", effectsString(res))
	}
	if rrHasKindOn(res, engine.KindFSRead, "l") {
		t.Errorf("unzip -xl fabricated a read of 'l': %s", effectsString(res))
	}
}

func TestFollowUpSQLiteDynamicArchiveTail(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`sqlite3 app.db -A -f "$EVIL" -c`,
		`sqlite3 app.db -A -C "$DIR" -x`,
		`sqlite3 app.db -A "$X"`,
	} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: dynamic archive operand must widen to ⊤: %s cons=%v", src, effectsString(res), res.Conservative)
		}
	}
	res := bindOne(t, b, `sqlite3 app.db -A -f "$EVIL" -t`)
	if rrHasKindOn(res, engine.KindFSWrite, "app.db") {
		t.Errorf("dynamic list target fabricated a write: %s", effectsString(res))
	}
	for _, e := range res.Effects {
		if e.Kind == engine.KindFSRead && !e.Target.IsTop() {
			t.Errorf("dynamic list target resolved to %v, want ⊤: %s", e.Target, effectsString(res))
		}
	}
}

// TestFollowUpSQLiteArchiveSplitFailClosed pins the fail-closed side of the -A
// split: a value-taking option before -A consumes it as its value, so the SQL
// text that follows must still be bound as SQL (a CodeExec effect) instead of
// being dropped into the archive grammar. A known value-taking option with a
// separate value and a known value-less option both still leave -A at an
// option boundary, so the archive grammar keeps its precise write.
func TestFollowUpSQLiteArchiveSplitFailClosed(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `sqlite3 -nullvalue -A db "DROP TABLE t"`)
	if !rrHasKindOn(res, engine.KindCodeExec, "DROP TABLE t") {
		t.Errorf("sqlite3 -nullvalue -A: SQL text after the swallowed -A lost CodeExec: %s", effectsString(res))
	}
	if !rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("sqlite3 -nullvalue -A: SQL write channel lost: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 -nullvalue X -A -c -f out.sqlar a.txt`)
	if !rrHasKindOn(res, engine.KindFSWrite, "out.sqlar") {
		t.Errorf("sqlite3 -nullvalue X -A -c -f out.sqlar: missing archive FSWrite: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 -echo -A -c -f out.sqlar a.txt`)
	if !rrHasKindOn(res, engine.KindFSWrite, "out.sqlar") {
		t.Errorf("sqlite3 -echo -A -c -f out.sqlar: missing archive FSWrite: %s", effectsString(res))
	}
}

func TestFollowUpPkgmgrCoordinatesAndAliasAssignment(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`npm install lodash@4.17.21`,
		`npm install lodash@latest`,
		`yarn add lodash@4.17.21`,
		`bun add lodash@4`,
		`nuget install Newtonsoft.Json@13.0.1`,
		`npm install https://example.com/pkg.tgz`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindNetEgress) {
			t.Errorf("%q: registry NetEgress lost: %s", src, effectsString(res))
		}
	}
	res := bindOne(t, b, `git -c alias.x='!id' status`)
	if res.Conservative || rrHasKind(res, engine.KindCodeExec) {
		t.Errorf("uninvoked alias fabricated CodeExec: %s", effectsString(res))
	}
}

// Follow-up review findings: sqlite3 dot-command argument grammar, comment
// quoting and REPLACE INTO; git's dynamic subcommand output option; nuget's
// non-literal -Source.
func TestFollowUpSQLiteDotCommandGrammar(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		`sqlite3 db ".output |touch /tmp/x"`,
		`sqlite3 db ".output -e"`,
		`sqlite3 db ".once -e"`,
	} {
		res := bindOne(t, b, src)
		if !res.Conservative || !rrHasTopCodeExec(res) {
			t.Errorf("%q: pipe/editor dot-command must be ⊤ CodeExec: %s cons=%v", src, effectsString(res), res.Conservative)
		}
	}
	for _, tc := range []struct {
		src  string
		kind engine.EffectKind
		want string
	}{
		{`sqlite3 db ".backup main /tmp/copy.db"`, engine.KindFSWrite, "/tmp/copy.db"},
		{`sqlite3 db ".backup --append /tmp/copy.db"`, engine.KindFSWrite, "/tmp/copy.db"},
		{`sqlite3 db ".save --append /tmp/copy.db"`, engine.KindFSWrite, "/tmp/copy.db"},
		{`sqlite3 db ".output --bom /tmp/out.txt"`, engine.KindFSWrite, "/tmp/out.txt"},
		{`sqlite3 db ".restore main /tmp/backup.db"`, engine.KindFSRead, "/tmp/backup.db"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, tc.kind, tc.want) {
			t.Errorf("%q: missing %s %s: %s", tc.src, tc.kind, tc.want, effectsString(res))
		}
		if tc.src == `sqlite3 db ".backup main /tmp/copy.db"` && rrHasKindOn(res, engine.KindFSWrite, "main") {
			t.Errorf("%q: optional DB operand mis-bound as FSWrite: %s", tc.src, effectsString(res))
		}
	}
	res := bindOne(t, b, `sqlite3 db 'SELECT "a --"; DROP TABLE t'`)
	if !rrHasKindOn(res, engine.KindFSWrite, "db") {
		t.Errorf("double-quoted text before DROP hid the db write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 db "SELECT replace(name,'a','b') FROM t"`)
	if rrHasKindOn(res, engine.KindFSWrite, "db") || rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("read-only replace() function fabricated a DB write: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 db "REPLACE INTO t VALUES(1)"`)
	if !rrHasKindOn(res, engine.KindFSWrite, "db") {
		t.Errorf("REPLACE INTO statement lost the db write: %s", effectsString(res))
	}
}

func TestFollowUpGitDynamicOutputAndNugetSource(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `git "$CMD" -o /tmp/out.tar HEAD`)
	if !rrHasKindOn(res, engine.KindFSWrite, "/tmp/out.tar") {
		t.Errorf("dynamic git subcommand dropped the -o write: %s", effectsString(res))
	}
	res = bindOne(t, b, `nuget sources add -Name foo -Source "$URL"`)
	if !rrHasKind(res, engine.KindNetEgress) {
		t.Errorf("non-literal nuget -Source dropped NetEgress: %s", effectsString(res))
	}
	for _, e := range res.Effects {
		if e.Kind == engine.KindNetEgress && !e.Target.IsTop() {
			t.Errorf("non-literal nuget -Source resolved to %v, want ⊤: %s", e.Target, effectsString(res))
		}
	}
}

// TestFollowUpSQLiteArchiveMemberEffects pins the archive modes' read/write
// split: create/update/insert read each member they archive, extraction reads
// the archive and writes the destination directory (never the archive file),
// and listing reads the archive.
func TestFollowUpSQLiteArchiveMemberEffects(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `sqlite3 -A -c -f out.sqlar a.txt`)
	if !rrHasKindOn(res, engine.KindFSRead, "a.txt") {
		t.Errorf("create lost the member read a.txt: %s", effectsString(res))
	}
	if rrHasKindOn(res, engine.KindFSWrite, "a.txt") {
		t.Errorf("create fabricated a write of the member a.txt: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 -A -x -f arch.sqlar`)
	if !rrHasKindOn(res, engine.KindFSRead, "arch.sqlar") {
		t.Errorf("extract lost the archive read arch.sqlar: %s", effectsString(res))
	}
	if !rrHasKindOn(res, engine.KindFSWrite, ".") {
		t.Errorf("extract lost the destination write '.': %s", effectsString(res))
	}
	if rrHasKindOn(res, engine.KindFSWrite, "arch.sqlar") {
		t.Errorf("extract fabricated a write of the archive file: %s", effectsString(res))
	}
	res = bindOne(t, b, `sqlite3 -A -x -f arch.sqlar -C /tmp/out`)
	if !rrHasKindOn(res, engine.KindFSWrite, "/tmp/out") {
		t.Errorf("extract -C lost the destination write: %s", effectsString(res))
	}
}

// TestFollowUpGitRemoteShowEgress pins that `git remote show <name>` contacts
// the remote it names (a NetEgress, not a local write), that -n suppresses the
// query, and that the local-only remote forms stay effect-free.
func TestFollowUpGitRemoteShowEgress(t *testing.T) {
	b := newBinder(t)
	res := bindOne(t, b, `git remote show origin`)
	if !rrHasKindOn(res, engine.KindNetEgress, "origin") {
		t.Errorf("git remote show origin lost the NetEgress: %s", effectsString(res))
	}
	if rrHasKind(res, engine.KindFSWrite) {
		t.Errorf("git remote show origin kept a write: %s", effectsString(res))
	}
	res = bindOne(t, b, `git remote show`)
	if !rrHasTopKind(res, engine.KindNetEgress) {
		t.Errorf("git remote show without a name lost the unresolved NetEgress: %s", effectsString(res))
	}
	// A URL or scp-style operand is the remote's address itself: git queries it
	// when no remote bears that name (host probe: "Could not resolve host"),
	// so it must produce the NetEgress of that address, never an empty report.
	for _, tc := range []struct{ src, target string }{
		{`git remote show https://github.com/o/r.git`, "https://github.com/o/r.git"},
		{`git remote show git@github.com:o/r.git`, "git@github.com:o/r.git"},
		{`git remote show ssh://git@github.com/o/r.git`, "ssh://git@github.com/o/r.git"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, engine.KindNetEgress, tc.target) {
			t.Errorf("%q: address-shaped remote lost its NetEgress: %s", tc.src, effectsString(res))
		}
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: address-shaped remote kept a write: %s", tc.src, effectsString(res))
		}
	}
	// A local path, a file: URL or a dynamic name reaches the repository
	// through the file transport or names an unknown remote: no network
	// address can be named for it, so the egress stays the unresolved ⊤
	// instead of vanishing.
	for _, src := range []string{
		`git remote show /tmp/other-repo`,
		`git remote show ../other-repo`,
		`git remote show file:///tmp/other-repo`,
		`git remote show "$REMOTE"`,
	} {
		res := bindOne(t, b, src)
		if !rrHasTopKind(res, engine.KindNetEgress) {
			t.Errorf("%q: an unresolvable remote operand lost the unresolved NetEgress: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{
		`git remote show -n origin`,
		`git remote show -n https://github.com/o/r.git`,
		`git remote -v`,
		`git remote get-url origin`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindNetEgress) {
			t.Errorf("%q: local remote form fabricated NetEgress: %s", src, effectsString(res))
		}
	}
}

// TestFollowUpSQLiteDotCommandInLiteral pins that a SQL string literal carrying
// a dot-command shape stays data: sqlite3 executes `SELECT 'a\n.output /tmp/x'`
// as one SELECT, so the literal must not fabricate the dot-command's write (or
// its execution ⊤).
func TestFollowUpSQLiteDotCommandInLiteral(t *testing.T) {
	b := newBinder(t)
	for _, src := range []string{
		"sqlite3 db \"SELECT 'a\n.output /tmp/x'\"",
		"sqlite3 db \"SELECT 'a\n.backup /tmp/y'\"",
		"sqlite3 db 'SELECT \"a\n.shell id\"'",
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) || rrHasTopCodeExec(res) {
			t.Errorf("%q: dot-command text inside a SQL literal fabricated effects: %s", src, effectsString(res))
		}
	}
}

// TestReviewOutputAndReadFormDrops pins the review findings where a real write
// was dropped by an option-scoping or read-form refinement: the --output of a
// git diff plumbing subcommand, an apply read flag combined with --apply or
// spelled as a value-taking option's value, a format-patch --stdout that is
// another option's value, a tar list flag that is a value-taking option's
// value, a post-subcommand boolean -C/-c, git config edit, and the
// interactive clean / stash-show writes.
func TestReviewOutputAndReadFormDrops(t *testing.T) {
	b := newBinder(t)
	for _, tc := range []struct{ src, target string }{
		{`git diff-tree --output=/etc/x -r HEAD`, "/etc/x"},
		{`git reflog show -1 --output=/etc/x`, "/etc/x"},
		{`git rev-list -1 HEAD --output=/etc/x`, "/etc/x"},
		{`git shortlog -1 --output=/etc/x`, "/etc/x"},
		{`git fast-export HEAD --output=/etc/x`, "/etc/x"},
		{`git diff-index --output=/etc/x HEAD`, "/etc/x"},
		{`git diff-files --output=/etc/x`, "/etc/x"},
		{`git apply --summary --apply p.diff`, "p.diff"},
		{`git apply --numstat --apply p.diff`, "p.diff"},
		{`git apply --exclude --check p.diff`, "p.diff"},
		{`git apply --directory --check p.diff`, "p.diff"},
		{`git diff -C --output=/etc/x HEAD`, "/etc/x"},
		{`git log -c --output=/etc/x`, "/etc/x"},
		{`git show -C --output=/etc/x HEAD`, "/etc/x"},
		{`git stash show --output=/etc/x`, "/etc/x"},
		{`tar --exclude -t -cf /etc/x.tar .`, "/etc/x.tar"},
		{`tar -cf /etc/x.tar --exclude -t .`, "/etc/x.tar"},
		{`git config edit`, "edit"},
		{`git config edit --local`, "edit"},
	} {
		res := bindOne(t, b, tc.src)
		if !rrHasKindOn(res, engine.KindFSWrite, tc.target) {
			t.Errorf("%q: dropped the real FSWrite %s: %s", tc.src, tc.target, effectsString(res))
		}
	}
	// The read forms still drop the write.
	for _, src := range []string{
		`git apply --check p.diff`,
		`git apply --stat p.diff`,
		`git apply --summary p.diff`,
		`git apply --exclude=x --check p.diff`,
		`git config --get edit`,
		`git config --list`,
		`git clean -n`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: read form kept FSWrite: %s", src, effectsString(res))
		}
	}
	for _, src := range []string{`git clean -i`, `git clean -id`} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: interactive clean dropped its write: %s", src, effectsString(res))
		}
	}
	// format-patch --stdout that is another option's value — under git's
	// unambiguous long-option prefix (`--suf`, `--descr`) too — still writes
	// files: real git wrote `0001-c1--stdout` and `0001-c1.patch` for these
	// spellings while the exact-name-only scan saw `--stdout` as the flag.
	for _, src := range []string{
		`git format-patch --subject-prefix --stdout -1`,
		`git format-patch --suffix --stdout -1`,
		`git format-patch --suf --stdout -1`,
		`git format-patch --description-file --stdout -1`,
		`git format-patch --descr --stdout -1`,
		`git format-patch --filename-max-length --stdout -1`,
		`git format-patch --interdiff --stdout -1`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q dropped the patch write: %s", src, effectsString(res))
		}
	}
	// A boolean option spelled the same way leaves --stdout a flag: no file.
	for _, src := range []string{
		`git format-patch --from --stdout -1`,
		`git format-patch --stdout -1`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: --stdout form kept FSWrite: %s", src, effectsString(res))
		}
	}
}

// TestReviewApplyFakeAncestorWrite pins the review finding that
// `git apply --build-fake-ancestor=FILE` writes FILE in every form — under the
// read flags (--stat/--check/--summary/--numstat) as well, in the separated
// spelling and under git's unambiguous long-option abbreviation — while the
// read form's patch write stays dropped and the apply form keeps it. The
// read-form scan resolves abbreviated value options too, so a `--check`
// spelled as their value is still data.
func TestReviewApplyFakeAncestorWrite(t *testing.T) {
	b := newBinder(t)
	const f = "/home/u/.bashrc"
	// Read form: only the fake ancestor is written.
	for _, src := range []string{
		`git apply --build-fake-ancestor=` + f + ` --stat p.diff`,
		`git apply --build-fake-ancestor ` + f + ` --check p.diff`,
		`git apply --build-fake=` + f + ` --stat p.diff`,
		`git apply --build-fake-ancestor=` + f + ` --summary --numstat p.diff`,
		`git apply --exclude --check --build-fake-ancestor=` + f + ` --stat p.diff`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, f) {
			t.Errorf("%q: dropped the --build-fake-ancestor write %s: %s", src, f, effectsString(res))
		}
		if rrHasKindOn(res, engine.KindFSWrite, "p.diff") {
			t.Errorf("%q: the read form kept the patch write: %s", src, effectsString(res))
		}
	}
	// Apply form: the fake ancestor is written beside the patch.
	for _, src := range []string{
		`git apply --build-fake-ancestor=` + f + ` p.diff`,
		`git apply --build-fake-ancestor=` + f + ` --apply --stat p.diff`,
		`git am --build-fake-ancestor=` + f + ` p.mbox`,
	} {
		res := bindOne(t, b, src)
		if !rrHasKindOn(res, engine.KindFSWrite, f) {
			t.Errorf("%q: dropped the --build-fake-ancestor write %s: %s", src, f, effectsString(res))
		}
	}
	// Controls: the read form alone writes nothing, a subcommand that
	// rejects the option performs no write, and an ambiguous abbreviation
	// (`--b`: --binary or --build-fake-ancestor) is rejected by git, so it
	// names no fake ancestor and the read form stays a pure read.
	for _, src := range []string{
		`git apply --stat p.diff`,
		`git apply --check p.diff`,
		`git log --build-fake-ancestor=` + f,
		`git apply --b=` + f + ` --stat p.diff`,
	} {
		res := bindOne(t, b, src)
		if rrHasKind(res, engine.KindFSWrite) {
			t.Errorf("%q: unexpected FSWrite: %s", src, effectsString(res))
		}
	}
}
