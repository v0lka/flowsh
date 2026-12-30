# Knowledge Base

## Purpose

The knowledge base (`kb`) is the effect dataset of the analysis: a hand-verified mapping from a command's command-line parameters to the effects those parameters contribute, plus a separate destructive-flags table. It is authored as YAML under `kb/data/*.yaml`, compiled into the binary with `go:embed`, and parsed at start-up without ever touching the filesystem. The document schema is frozen and versioned (`effect-kb/v4`), so a data file authored against an unknown schema is rejected rather than silently mis-read.

## Key Files

- `kb/data/toolchain.yaml` — the `bun` row supplies [contextual CLI effects](bun-cli.md), including build outputs, coverage and lint writes. Option scope is selected by `bind/bun.go`, not by global matching of the flat parameter list.

- `kb/schema.go` — the frozen document schema and its types: `SchemaVersion`, `KnownVersions`, `Dialect`, `ParamKind`, `ValueSource`, `Effect`, `Param`, `Command`, `DestructiveClass`, `Destructive`, `KB`, and the validation methods.
- `kb/js.go`, `kb/js_decode.go`, `kb/js_test.go` — JS schema, validated decoding/indexing, and rejection tests.
- `kb/data/js-filesystem.yaml`, `kb/data/js-path.yaml` — [filesystem API shapes and offline path/home operations](javascript-filesystem.md).
- `kb/data/js-bun.yaml` — [Bun acceptance matrix](javascript-bun.md), including internal file, DNS and environment identities.
- `kb/loader.go` — the loader: `go:embed data` (the whole directory — a `data/*.yaml` glob would silently drop a `.yml` document that discovery nonetheless reports), `Load`/`loadFS`/`documentNames`, `EmbeddedFiles` (the sorted names of the embedded documents), the decode/merge/build/validate pipeline, `Default`, and a dependency-free minimal YAML reader.

The `kb/data/` directory holds one YAML document per command tradition (discovery is automatic, so the set grows by adding files):

- `kb/data/builtins.yaml` — shell builtins (POSIX sh and common bash extensions), dialect `builtin`.
- `kb/data/coreutils.yaml` — POSIX utilities and GNU coreutils extensions, dialects `posix`/`gnu`.
- `kb/data/gnu.yaml` — the extended GNU coreutils set (informational, checksum/encoding, text filters, filesystem utilities) plus the glibc dependency inspector `ldd`, dialect `gnu`.
- `kb/data/findutils.yaml` — GNU findutils (`find`, `xargs`) and `tar`, dialects `findutils`/`tar`.
- `kb/data/util-linux.yaml` — util-linux commands (`mount`, `umount`, `wipefs`, `fdisk`, `losetup`, `chroot`, `su`, `mkfs`, …), dialect `util-linux`.
- `kb/data/bsd.yaml` — BSD/macOS variants (`chflags`, `sysctl -w`, …) plus the Solaris ISA query `isainfo`, dialect `bsd`.
- `kb/data/net.yaml` — network, remote-access and security tooling (net-tools, curl, wget, netcat, openssh, rsync), dialects `net-tools`/`curl`/`wget`/`netcat`/`openssh`/`rsync`.
- `kb/data/remote.yaml` — `rsync` and `git`, dialects `rsync`/`git`.
- `kb/data/vcs.yaml` — version-control clients other than git (`svn`, `hg`, `bzr`, `fossil`, `darcs`), dialect `vcs`.
- `kb/data/archive.yaml` — archivers and compressors (`gzip`, `bzip2`, `xz`, `zstd`, `zip`, `7z`, `cpio`, `pax`, `ar`, …, `isoinfo`), dialect `archive`.
- `kb/data/pkgmgr.yaml` — package managers (`apt`, `dpkg`, `rpm`, `pacman`, `pip`, `npm`, `nuget`, `cargo`, `go`, …), dialect `pkgmgr`. The language package managers declare every documented spelling of their install/remove subcommands (`npm i`, `npm add`, `npm rm`, …) as its own positional, because the binder matches a subcommand by value: a spelling with no row falls through to the index-order fallback and reports an unrelated effect instead of the operand's.
- `kb/data/build.yaml` — build drivers, compilers/linkers, binary inspectors and debuggers (`make`, `cmake`, `gcc`, `ld`, `nm`, `objdump`, `readelf`, `strip`, `gdb`, `strace`, `patch`, `diff`, …), dialect `build`.
- `kb/data/procps.yaml` — procps-ng / process and system inspection (`ps`, `top`, `free`, `vmstat`, `uptime`, `pgrep`, `pkill`, `killall`, `watch`, `lsof`, …), dialect `procps`.
- `kb/data/security.yaml` — users, permissions, security policy and auditing (`passwd`, `useradd`, `setfacl`, `chcon`, `auditctl`, `sudo`, `gpg`, …), dialect `security`. (The `sudo` record declares the PrivEsc parameters that drive the binder's wrapper elevation — see [Binding](binding.md).)
- `kb/data/systemd.yaml` — processes, services and system control (`systemctl`, `journalctl`, `service`, `crontab`, `at`, `screen`, `tmux`, …), dialect `systemd`.
- `kb/data/codehost.yaml` — code-host and modern version-control clients (`gh`, `glab`, `jj`), dialect `vcs`.
- `kb/data/plumbing.yaml` — command discovery and file inspection (`which`, `file`) and the document converter `markitdown`, dialects `builtin`/`build`/`gnu`. (`markitdown`'s optional remote Document-Intelligence endpoint is deliberately left UNMODELLED — accepted recall gap: modelling it would put the `gnu` dialect on the network-egress inventory, so only the local-path read is modelled; see `plumbing.yaml` and `kb/loader_test.go TestNetEgressDialectInventory`.)
- `kb/data/toolchain.yaml` — language runtimes and ecosystem tooling, covering the base runtimes (`node`, `bun`, `python`, `uv`, `poetry`, `ruby`, `bundle`, `java`, `mvn`, `gradle`, `dotnet`, `php`, `composer`, `elixir`, `mix`) plus the Go developer toolchain (`gopls`, `dlv`, `goreleaser`, `air`, `mockgen`, `swag`, `wire`, `stringer`), the Node.js ecosystem (`corepack`, `deno`, `tsx`, `ts-node`, `nodemon`, bundlers `vite`/`webpack`/`rollup`/`esbuild`/`swc`/`parcel`, meta-frameworks `next`/`nuxt`/`react-scripts`, task runners `turbo`/`nx`/`lerna`/`gulp`/`grunt`, `pm2`, `node-gyp`), Python packaging and tooling (`uvx`, `pipenv`, `pdm`, `hatch`, `tox`, `nox`, `conda`, `mamba`, `virtualenv`, `pipx`, `ipython`, `jupyter`, `twine`, `pyinstaller`), the JVM build/JDK toolchain (`javac`, `javadoc`, `jar`, `jshell`, `keytool`, `mvnd`, `scala`/`scalac`/`sbt`/`scala-cli`/`mill`, `kotlin`/`kotlinc`/`kotlinc-jvm`/`kscript`, `ant`, `jbang`, `coursier`, `groovy`, `clojure`, `lein`) and Rust/Zig (`rustup`, `rustdoc`, `rust-analyzer`, `nextest`, the `cargo-*` family, `wasm-pack`, `trunk`, `cross`, `bacon`, `zig`, `zls`), dialect `pkgmgr`. The `pkgmgr` row of the command→dialect map below is the complete inventory.
- `kb/data/linting.yaml` — build/test/lint drivers across the JS/TS, Go, Python, Rust and shell toolchains (e.g. `tsc`, `eslint`, `prettier`, `vitest`, `jest`, `mocha`, `ava`, `biome`, `oxlint`, `gofmt`, `goimports`, `gofumpt`, `staticcheck`, `govulncheck`, `gosec`, `revive`, `ruff`, `black`, `mypy`, `pytest`, `flake8`, `pylint`, `pyright`, `coverage`, `sphinx`, `clippy-driver`, `cargo-clippy`, `rustfmt`, `shellcheck`), dialect `build`; the `build` row of the command→dialect map below is the complete inventory. (`golangci-lint` is deliberately left UNMODELLED — the verification marker tolerates it as an unresolved driver, and bounding it would silently clear the marker on the audited TRUE_DENY shape that rewrites the module graph; see `linting.yaml`.)
- `kb/data/datatools.yaml` — data and query tools (`jq`, `yq`, `sqlite3`, `psql`, `redis-cli`, `rg`, `fd`, `ag`), dialects `gnu`/`findutils`/`net-tools`.
- `kb/data/containers.yaml` — container and infrastructure tooling (`docker`, `docker-compose`, `kubectl`, `helm`, `terraform`, `ansible` and its per-binary entry points), dialect `systemd`.
- `kb/data/cloud.yaml` — cloud provider clients (`aws`, `gcloud`, `az`), dialect `net-tools`.
- `kb/data/destructive.yaml` — the destructive-flags table: `(command, spec)` pairs known to be destructive, with a severity class and a reason.
- `kb/loader_test.go` — loader tests, including version-rejection and referential-integrity cases, and the load-budget gate `TestLoadUnderBudget`: the acceptance criterion "loads from go:embed within a fixed budget and with no external files" — both the fastest and the average of 50 `Load()` runs must stay under 150 ms, a smoke budget generous enough for the slowest shared CI runner while still failing an order-of-magnitude regression or any accidental disk I/O ([ADR-0011](../decisions/0011-ci-tolerant-load-budget.md), [ADR-0016](../decisions/0016-kb-load-budget-release-headroom.md)); it skips under the race detector, where wall-clock timing is not meaningful.
- `kb/race_test.go` — the build-tagged `raceDetectorEnabled` constant: the race detector instruments every memory access and inflates wall-clock time several-fold, so the package's timing gate skips under `-race`; the gate still runs — and still enforces the budget — in the ordinary (non-race) test step on every OS.
- `tests/kb/coverage_test.go` — the common-binary inventory gate: every maintained routine CLI binary resolves (no ⊤), and a representative command per family binds to a bounded, non-conservative report.
- `kb/also_test.go` — the `also` secondary-effect parameter: `TestParamAlsoParses`, `TestParamAlsoValidation` (distinct kinds, no secondary `fileRef`), and `TestPackageInstallDeclaresBothEffects` (a package manager declares both `NetEgress` and `FSWrite`).
- `tests/kb/egress_model_test.go` — the egress-model gates, including `TestCodeHostEgressIsUnresolved` (a code-host URL never resolves to a concrete egress target).
- `kb/norace_test.go` — the `!race` build-tagged half of the `raceDetectorEnabled` constant (false in an ordinary build) that the load-budget gate reads.

## Core Types

### Dialect

Names the implementation family (command tradition) a command's parameter set is documented against. A command belongs to exactly one family.

```go
type Dialect string

const (
	DialectPOSIX     Dialect = "posix"      // POSIX.1-2017 utilities
	DialectGNU       Dialect = "gnu"        // GNU coreutils/extensions
	DialectBSD       Dialect = "bsd"        // BSD/macOS variants
	DialectUtilLinux Dialect = "util-linux" // util-linux
	DialectFindutils Dialect = "findutils"  // GNU findutils
	DialectTar       Dialect = "tar"        // GNU tar / bsdtar
	DialectNetTools  Dialect = "net-tools"  // net-tools (ifconfig, route, …)
	DialectCurl      Dialect = "curl"
	DialectWget      Dialect = "wget"
	DialectNetcat    Dialect = "netcat" // nc
	DialectOpenSSH   Dialect = "openssh"
	DialectRsync     Dialect = "rsync"
	DialectGit       Dialect = "git"
	DialectPkgmgr    Dialect = "pkgmgr"   // distribution package managers
	DialectBuild     Dialect = "build"    // compilers, linkers, build systems
	DialectProcps    Dialect = "procps"   // procps-ng process/system utilities
	DialectSystemd   Dialect = "systemd"  // systemd services and journal
	DialectArchive   Dialect = "archive"  // archive and compression tools
	DialectSecurity  Dialect = "security" // users, permissions, audit, crypto
	DialectVCS       Dialect = "vcs"      // version-control clients
	DialectBuiltin   Dialect = "builtin"  // shell builtins
)
```

The `Dialects` slice in `kb/schema.go` lists every valid dialect in canonical order (the order above), and `Dialect.Valid()` derives from its membership set. Each new dialect names a real tradition: the process/system utilities are `procps`, the service/journal/scheduling/power-control tier is `systemd`, the archivers and compressors are `archive`, the users/permissions/audit/crypto tier is `security`, the version-control and code-host clients (`svn`, `hg`, `bzr`, `fossil`, `darcs`, `gh`, `glab`, `jj`) are `vcs`, and package managers, language toolchains and build tooling are `pkgmgr` and `build`. macOS variants of the process/system utilities stay under `bsd`.

### Command to dialect map (roadmap B2-B9)

The expanded command sets are laid out one document per tradition, and every command in a document carries that tradition's dialect (a command belongs to exactly one dialect). The map below is the complete inventory of every command in the knowledge base (name → dialect); the data files remain the single source of truth, so the two must stay in lockstep. macOS variants of the process/system utilities stay under `bsd`, and `find`, `tar`, `git` and `rsync` keep their dedicated dialects.

- `posix` (`coreutils.yaml`): cat, chmod, chown, cp, dd, grep, ln, ls, mkdir, mv, rm, rmdir, sed, sort, touch.
- `gnu` (`coreutils.yaml`, `gnu.yaml`, `plumbing.yaml`, `datatools.yaml`): arch, b2sum, base32, base64, basename, cksum, comm, csplit, cut, date, df, dir, dircolors, dirname, du, env, expand, expr, factor, fmt, fold, groups, head, hostid, hostname, id, install, jq, join, link, logname, markitdown, md5sum, mkfifo, mknod, mktemp, nice, nl, nohup, nproc, numfmt, od, paste, pathchk, pinky, pr, printenv, ptx, readlink, realpath, runcon, seq, sha1sum, sha224sum, sha256sum, sha384sum, sha512sum, shred, shuf, sleep, split, sqlite3, stat, stdbuf, stty, sum, sync, tac, tail, tee, timeout, tr, truncate, tsort, tty, ldd, uname, unexpand, uniq, unlink, users, vdir, wc, who, whoami, yes, yq.
- `findutils` (`findutils.yaml`, `datatools.yaml`): ag, fd, find, rg, xargs.
- `tar` (`findutils.yaml`): tar.
- `util-linux` (`util-linux.yaml`): blkdiscard, blkid, blockdev, cal, cfdisk, chattr, chroot, chrt, dmesg, eject, fallocate, fdisk, findmnt, flock, fsck, getopt, hexdump, hwclock, ionice, ipcmk, ipcrm, ipcs, isosize, last, ldattach, logger, login, look, losetup, lsattr, lsblk, lscpu, lslocks, lsmem, lsns, mdadm, mkfs, mkfs.ext4, mkswap, more, mount, mountpoint, namei, newgrp, nsenter, parted, partx, pivot_root, prlimit, raw, rename, renice, rev, rtcwake, runuser, script, setsid, setterm, sfdisk, sgdisk, su, swapoff, swapon, switch_root, tailf, taskset, ul, umount, unshare, uuidgen, wall, whereis, wipefs, write, zramctl.
- `procps` (`procps.yaml`): free, fuser, killall, lsof, pgrep, pkill, pmap, ps, pstree, slabtop, top, uptime, vmstat, w, watch.
- `systemd` (`systemd.yaml`, `containers.yaml`): ansible, ansible-config, ansible-doc, ansible-galaxy, ansible-inventory, ansible-playbook, ansible-vault, at, batch, crontab, docker, docker-compose, halt, helm, init, journalctl, kubectl, poweroff, reboot, runlevel, screen, service, shutdown, systemctl, systemd-run, telinit, terraform, tmux.
- `net-tools` (`net.yaml`, `datatools.yaml`, `cloud.yaml`): arp, aws, az, dig, firewall-cmd, ftp, gcloud, host, ifconfig, ip, ip6tables, iptables, ldapsearch, masscan, mtr, netstat, nft, nmap, nslookup, openssl, ping, ping6, psql, redis-cli, route, rpcclient, smbclient, smbget, ss, tcpdump, telnet, tftp, tracepath, traceroute, tshark, ufw.
- `netcat` (`net.yaml`): nc, ncat, socat.
- `curl` (`net.yaml`): curl.
- `wget` (`net.yaml`): wget.
- `openssh` (`net.yaml`): autossh, scp, sftp, ssh, ssh-add, ssh-agent, ssh-copy-id, ssh-keygen, ssh-keyscan.
- `rsync` (`net.yaml`, `remote.yaml`): rclone, rsync.
- `git` (`remote.yaml`): git.
- `archive` (`archive.yaml`): 7z, 7za, ar, bunzip2, bzip2, compress, cpio, genisoimage, gunzip, gzip, isoinfo, mkisofs, pax, rar, uncompress, unrar, unxz, unzip, xz, zcat, zip, zstd.
- `pkgmgr` (`pkgmgr.yaml`, `toolchain.yaml`): air, ant, apk, apt, bacon, bun, bundle, cargo, cargo-audit, cargo-deny, cargo-expand, cargo-tarpaulin, cargo-watch, clojure, composer, conda, corepack, coursier, cross, deno, dlv, dnf, dotnet, dpkg, elixir, esbuild, flatpak, gem, go, gopls, goreleaser, gradle, groovy, grunt, gulp, hatch, ipython, jar, java, javac, javadoc, jbang, jshell, jupyter, keytool, kotlin, kotlinc, kotlinc-jvm, kscript, lein, lerna, mamba, mill, mix, mockgen, mvn, mvnd, next, nextest, node, node-gyp, nodemon, nox, npm, nuget, nuxt, nx, pacman, parcel, pdm, php, pip, pipenv, pipx, pm2, pnpm, poetry, pyinstaller, python, react-scripts, rollup, rpm, ruby, rust-analyzer, rustc, rustdoc, rustup, sbt, scala, scala-cli, scalac, snap, stringer, swag, swc, tox, trunk, ts-node, tsx, turbo, twine, uv, uvx, virtualenv, vite, wasm-pack, webpack, wire, yarn, yum, zig, zls, zypper.
- `build` (`build.yaml`, `plumbing.yaml`, `linting.yaml`): as, autopep8, ava, bandit, benchstat, biome, black, cargo-clippy, clippy-driver, cmake, cmp, concurrently, coverage, cross-env, cypress, diff, errcheck, eslint, file, flake8, gcc, gdb, ginkgo, go-junit-report, gofmt, gofumpt, goimports, gosec, gotestsum, govulncheck, ineffassign, isort, jest, ld, ltrace, make, mocha, mypy, ninja, nm, objdump, oxlint, patch, playwright, prettier, pydocstyle, pylint, pyright, pytest, readelf, revive, rimraf, ruff, rustfmt, serve, shellcheck, sphinx, staticcheck, strace, strings, strip, tsc, tsd, typedoc, uvu, valgrind, vitest.
- `security` (`security.yaml`): auditctl, ausearch, chage, chcon, chfn, chpasswd, chsh, getfacl, gpasswd, gpg, groupadd, groupdel, groupmod, passwd, restorecon, semanage, setfacl, sudo, useradd, userdel, usermod, visudo.
- `vcs` (`vcs.yaml`, `codehost.yaml`): bzr, darcs, fossil, gh, glab, hg, jj, svn.
- `bsd` (`bsd.yaml`): caffeinate, chflags, defaults, diskutil, dscl, launchctl, mdfind, mdls, open, pbcopy, pbpaste, isainfo, softwareupdate, sw_vers, sysctl, xattr.
- `builtin` (`builtins.yaml`, `plumbing.yaml`): bind, caller, cd, command, compgen, complete, declare, echo, enable, eval, exec, export, fc, hash, help, history, jobs, kill, local, mapfile, printf, pwd, read, readonly, set, source, test, trap, type, ulimit, umask, unset, wait, which.

### ParamKind / ValueSource

`ParamKind` classifies how a parameter is written; `ValueSource` says which token of the invocation becomes the effect's target.

```go
type ParamKind string

const (
	ParamFlag       ParamKind = "flag"       // -r, --recursive, -delete
	ParamOption     ParamKind = "option"     // -o FILE, --output=FILE
	ParamPositional ParamKind = "positional" // rm FILE, cp SRC DEST
	ParamAssign     ParamKind = "assign"     // dd of=FILE, if=FILE
	ParamSelf       ParamKind = "self"       // intrinsic: contributed by mere invocation
)

type ValueSource string

const (
	ValueArgs      ValueSource = "args"      // positional arguments
	ValueFlagValue ValueSource = "flagValue" // the value attached to the flag
	ValueStdin     ValueSource = "stdin"     // standard input
	ValueEnv       ValueSource = "env"       // the process environment
	ValueCwd       ValueSource = "cwd"       // the current working directory
	ValueSelf      ValueSource = "self"      // the command's own binary/image
	ValueLiteral   ValueSource = "literal"   // a literal encoded in the flag value
	ValueMatched   ValueSource = "matched"   // the positional word matched by value (a subcommand alias)
)
```

`ParamSelf` is the intrinsic parameter: an effect the command contributes by the mere fact of being invoked, with no token on the command line to bind it to. Its spec is a **bare name** (no leading `-`, no trailing `=` — conventionally the command's own name) and its effect must use `valueFrom: self`, so a command whose other parameters are all flags still contributes a concrete "this command ran" effect instead of an empty, non-conservative report. The authoring contract: use `kind: self` for effects that need no operand — e.g. a credential-access builtin that touches credentials merely by running. Live: 10 entries (`build.yaml`, `security.yaml`, `systemd.yaml` ×5, `toolchain.yaml` ×3).

### Effect / Param / Command

`Effect` reuses the core's closed `EffectKind`/`EffectMode` sets (see the engine spec) and adds the KB-specific value source. `fileRef` marks the `@file` convention.

```go
type Effect struct {
	Kind      engine.EffectKind `yaml:"kind"`
	Mode      engine.EffectMode `yaml:"mode"`
	ValueFrom ValueSource       `yaml:"valueFrom"`
	FileRef   bool              `yaml:"fileRef,omitempty"` // @path / @- ; requires ValueFlagValue
}

type Param struct {
	Spec   string    `yaml:"spec"`   // "-r", "-o", "FILE", "of="
	Kind   ParamKind `yaml:"kind"`
	Effect Effect    `yaml:"effect"`
	Also   []Effect  `yaml:"also,omitempty"` // secondary effects of the same token
}

type Command struct {
	Name    string   `yaml:"name"`
	Dialect Dialect  `yaml:"dialect"`
	Aliases []string `yaml:"aliases,omitempty"`
	Params  []Param  `yaml:"params"`
}
```

`Also` lets one parameter declare a second, independent effect: a package manager's `install`/`add`/`update` subcommand both reaches a registry (`NetEgress`) and rewrites the local store or manifest (`FSWrite`), and a VCS `update`/`sync` both fetches and rewrites the working copy. Every entry is lowered by exactly the same path as a primary effect of its kind, so the egress-target gate, the taint join and the target vocabulary cannot drift between the two declarations; a duplicate kind, an invalid kind, or a secondary `fileRef` is a load error.

`Effect.Validate`, `Param.Validate` and `Command.Validate` enforce well-formedness; `Effect.EngineEffect(target, taint, certainty)` lowers a KB effect into a core `engine.Effect`, and `DefaultReversible(kind)` supplies the conservative reversibility default. `Command.buildIndex()` precomputes a `Spec`→position index (`paramIndex`) over `Params`, and `Command.AssignParams()` returns its `ParamAssign` params in declaration order (the binder consumes both for O(1) parameter lookup).

### DestructiveClass / Destructive

The classes are lettered A–E and line up with the core `Destructiveness` lattice (A ↔ None … E ↔ Critical), so a class folds into a report without a second taxonomy.

```go
type DestructiveClass string

const (
	ClassNone     DestructiveClass = "A" // None
	ClassLow      DestructiveClass = "B" // Low
	ClassMedium   DestructiveClass = "C" // Medium
	ClassHigh     DestructiveClass = "D" // High
	ClassCritical DestructiveClass = "E" // Critical
)

type Destructive struct {
	Command string           `yaml:"command"`
	Spec    string           `yaml:"spec"`
	Class   DestructiveClass `yaml:"class"`
	Value   ValuePredicate   `yaml:"value,omitempty"` // gates the row on a resolved operand value
	Reason  string           `yaml:"reason"`
}
```

`Value` gates a row on a **resolved operand value** rather than on the parameter alone: some parameters are destructive only for some of their values (a row keyed on `chmod`'s `MODE` would classify every `chmod`). `ValuePredicate` is the closed condition set — `""` (`ValueAlways`, the default: the parameter alone is enough) and `"suid"` (`ValueSuid`: the operand sets the set-user-ID/set-group-ID bit — chmod's octal special-bit digit or a symbolic `+s`/`=s` clause). The KB never sees an operand, so the binder evaluates the predicate and passes the satisfied set to the lookup. Live rows gated on `value: suid`: `install -m`, `install --mode`, `chmod MODE` (`kb/data/destructive.yaml`).

`DestructiveClass.Severity()` maps the class onto `engine.Destructiveness`.

### JavaScript models

JS knowledge uses separate `JSModules` and `JSCalls` collections and indexes. `JSModule` declares a canonical namespace, aliases, properties referring to canonical modules and exact integer constants. `internal` defaults to `false`; `true` marks property-only namespaces such as `fs.constants`, and `env` additionally sets `JSModule.Env` for dynamic environment access. Neither internal form resolves via `require`/`import`.

`JSCall` declares Module/Export, Style, Operation, Return, MinArgs/MaxArgs, Options/ModeArg/DataArg, OptionShape/OptionKeys, FlagOption/FlagDefault, Effects and Destructive. Omitted optional selectors use -1. Return models are `unknown`, `undefined`, `content`, `boolean` and `fileref` (a lazy synchronous filesystem reference with a required path and no effects, or a standard stream). `JSDestructive` selects recursive/force and carries the shared A–E severity class.

| Operation | Styles | Allowed effects |
| --- | --- | --- |
| `join`, `resolve`, `dirname`, `basename`, `homedir` | pure | none |
| `filesystem` | sync, callback, promise, stream | FSRead, FSWrite, FSMeta; at least one unless returning fileref |
| `shell` | tagged, value | exactly one CodeExec |
| `spawn` | sync, promise | exactly one ProcSpawn |
| `ffi` | sync | CodeExec, optionally FSRead |
| `listen` | sync | exactly one NetIngress |
| `connect`, `dns` | promise, sync | exactly one NetEgress |
| `env` | value, sync | EnvRead and/or EnvWrite |
| `stdio` | value, stream, sync, promise | exactly one Stdio |
| `sqlite` | construct | FSRead and/or FSWrite |

`JSEffect.arg` indexes a required argument for `path` (FS kinds), `prefix` (filesystem only) or `value` (non-FS). `receiver` selects a BunFile for filesystem methods; `implicit` selects a non-FS target when `minArgs` is zero. Both require `arg: -1`. Non-filesystem operations cannot repeat an effect kind. Option keys are closed per operation in `jsOperationFor`: examples include `cmd`, `cwd`, `env`, `stdin`, `stdout`, `stderr` for spawn, `hostname`, `port`, `socket`, `tls` for listen/connect, `family` for DNS, and `readonly`, `create` for SQLite. A valid key is not a guarantee that every runtime value is supported.

These are additional values, not new YAML fields, in `effect-kb/v4`. See [ADR-0025](../decisions/0025-bun-javascript-models.md) for the resolver and egress rules and [JavaScript Filesystem Models](javascript-filesystem.md) for the Node API matrix.

`JSModule(name)` and `JSCall(module, export)` return reviewed identities without adding shell commands. Load rejects unknown keys, duplicate identities/aliases, invalid selectors/options/operations/returns/styles, conflicting module properties/constants/exports, non-integer or inexact (beyond ±2^53) constants, internal modules that declare aliases or are not referenced by a property, and broken module references. v2/v3 shell-only documents remain readable; v4 JS fields require v4 even when their collections are empty. All documents in one load use the same version. Module and export names (module names, aliases, properties, constants) are bounded by `validJSName` — at most 128 bytes, no whitespace or NUL (`kb/js.go`) — and integer constants by `maxJSConstant` (±2^53 inclusive: the integers exact in float64).

### KB

```go
type KB struct {
	Version     string        // the single schema version shared by all documents
	Commands    []Command     // sorted by Name
	Destructive []Destructive // sorted by (Command, Spec)
	JSModules []JSModule
	JSCalls []JSCall

	byName    map[string]*Command     // keyed by name and every alias
	byDestr   map[string]*Destructive // keyed by "command|spec"
	jsModules map[string]*JSModule    // keyed by canonical name and every alias
	jsCalls   map[string]*JSCall      // keyed by module + "\x00" + export (jsCallKey)
}
```

Lookups: `Command(name)` (name or alias), `DestructiveFor(command, spec)`, `CommandNames()`, and `Validate()`.

## Flow

```
kb/data/*.yaml  (embedded via //go:embed data — the whole directory)
        │
        ▼  Load()
   loadFS(dataFS, "data")
        │
        ├─ documentNames()        enumerate + sort *.yaml / *.yml names
        │
        ▼  for each document name (sorted)
   parseDocument(raw, src)         minimal YAML reader → document
        │
        ▼
   KB.merge(doc, src)              require a known, single, non-conflicting version
        │
        ▼  after all documents
   KB.build()                      stable-sort Commands by Name,
        │                          stable-sort Destructive by (Command, Spec),
        │                          build byName (name + aliases), byDestr, and the
        │                          jsModules/jsCalls lookup maps,
        │                          and each Command's Spec→position index
        ▼
   KB.Validate()                   version known; every Command/Param/Destructive valid;
                                   every destructive entry references a declared param
        │
        ▼
      *KB  (cached by Default())
```

`Load` reads only from the embedded filesystem, so it works from any working directory with no external files present. `Default()` parses the embedded KB at most once (`sync.Once`).

## Invariants

- Every data document declares exactly one schema version, and all documents in a load agree on it; a missing, unknown, or conflicting version is a hard error.
- `kb` imports the frozen core (`github.com/v0lka/flowsh/engine`); the core never imports `kb` — the dependency is one-way.
- Loading reads only the embedded filesystem; it never opens a file on disk at run time.
- `build` canonicalises order before indexing: `Commands` is sorted by `Name`, `Destructive` by `(Command, Spec)`; the indexes hold pointers into those sorted slices.
- Command names and aliases are unique across the whole KB; a duplicate name/alias is a build error.
- Destructive entries are unique by `(command|spec)`.
- Every destructive entry refers to a parameter that is actually declared on a known command (referential integrity).
- A parameter's `spec` syntax matches its `kind`: `flag`/`option` specs start with `-`, `assign` specs end with `=`, `positional` specs do not start with `-`, and `self` specs are bare names (no leading `-`, no trailing `=`). A `self` parameter requires `valueFrom: self`, and an `option` never takes its value from the invocation's positional arguments (`valueFrom: args` on an option is a load error — the value is the flag's).
- An effect's `kind` and `mode` are members of the core's closed sets, and `fileRef` is set only when `valueFrom: flagValue`.
- `valueFrom: matched` is valid only on a `positional` parameter matched by value: its target is the matched word itself (a subcommand alias such as `npm test`, whose script is the alias and not an operand after it), and a word the analysis cannot see is ⊤.
- A parameter's `also` entries are valid effects of distinct kinds, and none of them sets `fileRef` (a payload reference belongs to the primary effect).
- A package-manager/toolchain subcommand that installs, adds, updates or otherwise resolves packages declares both `FSWrite` and `NetEgress` (one as the primary, the other in `also`); the only exceptions are the documented index refreshes (`apt update`, `apk update`), which fetch the package index (`NetEgress` only — no `FSWrite`), and `nuget add`, which copies a package into a local folder feed and so contacts no registry (`FSWrite` only).
- Distinct documents' commands are merged by appending; conflicts surface either as a duplicate name/alias (build) or a duplicate destructive key.
- A command belongs to exactly one dialect, and every dialect listed in `Dialects` is exercised by at least one command (`TestDialectCoverage` in `kb/loader_test.go`).
- The `openssh` rows model both directions of a remote invocation, not only its command line. `ssh`'s `HOST` positional is the destination the connection leaves by — including the standard input ssh forwards to the remote command (or to the login shell it starts when no `COMMAND` is given) — so a frontend that degrades an stdin command language to ⊤ must keep the row bound (the HOST `NetEgress` is the channel the bytes leave through and the binder's `taintEgress` marks it with the stdin provenance). The `COMMAND` positional is *remote* command text: it is `CodeExec`, and its words name no local file, so the frontend's credential-path scan stops at the destination (`front/bash` `sshLocalOperands`). `scp`'s/`rsync`'s `DEST` is the same remote/local distinction for a copy destination (`binding_corrections.go`).

## Configuration

- `SchemaVersion` = `"effect-kb/v4"` — the value every data file declares (`version: effect-kb/v4`). v4 adds the separate JS namespaces/call models; v3 added `also`, and v2 added `fileRef`.
- `KnownVersions` = `[]string{"effect-kb/v2", "effect-kb/v3", SchemaVersion}` — the explicit list the loader accepts; extend it to add a version.
- `dataDir` = `"data"` — the directory inside the embedded FS holding the schema documents.
- Document discovery accepts `.yaml` and `.yml`; at least one document must exist.
- Supported YAML subset (a strict, documented subset): block mappings, block sequences, single-line flow collections, plain/single/double-quoted scalars, and `#` comments. Tab indentation is an explicit error, and a multi-line scalar is rejected as unexpected content; anchors, aliases and tags have no separate recognition — their sigils are read as plain scalar text (`&a wipes` decodes as the literal `&a wipes`) rather than rejected.
- `Default()` caches a single parsed KB; use `Load()` for a fresh, independently-parsed copy.

## Extension Points

- **Add a command or parameter**: append to the relevant `kb/data/*.yaml` document (or add a new `*.yaml` file — discovery is automatic). Keep the `kind`/`spec` syntax consistent; validation rejects drift.
- **Add a dialect**: append to the `Dialect` constants and to the `Dialects` slice in `kb/schema.go`.
- **Add a destructive flag**: add a `(command, spec, class, reason, value?)` entry to `kb/data/destructive.yaml`. The spec must already be declared on the command; `value` is the optional resolved-operand predicate (`suid`) that gates the row.
- **Add a parameter/effect field shape**: bump `SchemaVersion` and add the new value to `KnownVersions` (this is exactly why v2 added `fileRef` and v3 added `also`, each bumping the version rather than extending the previous one in place).
- **Add a new `ParamKind`/`ValueSource`/`DestructiveClass`**: extend the corresponding slice; `Valid()` derives from the slice's membership set.

## Related Specs

- [Binding](binding.md) — consumes the KB to bind a normalized invocation into effects.
- [Bash Frontend](bash-frontend/README.md) — produces the normalized invocations the binder binds.
- [PowerShell Frontend](powershell-frontend.md) — resolves against its own alias/cmdlet tables, not the bash KB.
- engine core (`engine/effect.go`, `engine/lattice.go`) — defines the `EffectKind`/`EffectMode` sets and the `Destructiveness` lattice the KB maps onto.
