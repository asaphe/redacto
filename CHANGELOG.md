# Changelog

## Unreleased

- **Changed**: a rule set change (a new release or a different `--patterns`)
  now drops every clean stamp in the watermark, not only cached unresolved
  results, so the next run reads every file again. Before, a rule added in a
  new release never reached a file already stamped clean. Expect one full
  re-scan after each upgrade.

## v0.3.0
- **Changed**: the plugin no longer sweeps every log sink at every session start.
  About 20 sessions starting together ran 13 full sweeps at once over an 18 GB
  corpus. Each used up to 1 GB, some ran 53 minutes and outlived their
  sessions, and the machine went down. Now each session sweeps only its own
  files: its transcript, its tool results and subagent transcripts, its file
  history, its scratchpad and its image cache. It does this from a background
  `Stop` hook after each turn, plus a detached pass started by `SessionEnd`.
  A sweep of every sink runs only on `redacto-log-sweep.sh --all`, by hand or
  from a schedule you install; the README has a launchd example. A bare run
  from cron now sweeps nothing, so add `--all` to such a job. See README § How
  the plugin works.
- **Added**: one kernel `flock` on `~/.local/state/redacto/sweep.lock` for
  every sweep, so at most one runs at a time and none rewrites a file another
  is rewriting. A crash or `SIGKILL` releases it. `--all` exits 75 while it is
  held.
- **Added**: `image-carrier-sweep.py --scoped`, where an empty path list sweeps
  nothing instead of every transcript. A file target's directory is now also
  searched for a killed rewrite's temp file.
- **Fixed**: an exemption directory whose name holds `[`, `]`, `*`, `?`, `{`
  or `}` was used as a raw glob. It could miss its own subtree or exclude
  others. Those characters are now escaped.
- **Fixed**: `redacto --write` checked a file for changes before writing its
  replacement, not just before renaming it. An append that landed while a
  large file was being written was lost. The file is now checked again
  immediately before the rename.
- **Fixed**: the stamp recorded after a rewrite was read from the path after
  the rename, so an append in between could be marked as scanned. It is now
  read from the replacement before it is published.
- **Fixed**: the replacement file is created exclusively, never wider than the
  original's mode, and fsynced along with its directory. The watermark is
  saved by temp file and rename, so a killed run no longer leaves torn JSON
  that forces a full re-scan.
- **Fixed**: a file with matches that could not be rewritten in `--write` mode
  was labelled `dry-run`, and the run still exited 0 with the secret on disk.
  It is now labelled as not written and counted in a new `file(s) not
  written` field of the summary line, and the run exits 1.
- **Changed**: the image sweep names each temp file after its transcript, so a
  run scoped to one transcript reaps only that file's leftovers.
- **Fixed**: a file left with an unpaired private-key marker or an unsafe line
  was never watermarked, so every run re-read it in full. On one machine that
  was 177 of the 180 files a full sweep matched. The watermark now records
  what such a file holds. An unchanged file is reported from that record
  without being read, and is read again when it changes or the rule set does.
- **Added**: `redacto-filter`, a Claude Code `PostToolUse` hook that masks secrets
  in a tool result before the model and the transcript receive it. See README §
  Masking tool results before they are stored.
- **Added**: `encoded-name-value`, redacting a base64 run that decodes to
  `name=<high-entropy value>`, such as a cookie match inside a WAF rule.
- **Changed**: `redacto --config` now says on stderr when the file is missing,
  as it already did for one that does not parse.

## v0.2.6

- **Added**: `openai-admin-key`, `openai-service-account-key` and
  `openai-project-key`, redacting `sk-admin-`, `sk-svcacct-` and `sk-proj-`
  keys with a tail of 40 or more characters.
- **Added**: the log sweep proves each run with a known-positive control. A
  temp file of three synthetic OpenAI-style keys, built at runtime, is swept in
  the same invocation as the sinks; unless all three come back redacted the
  hook reports `CONTROL FAILED` and the sinks count as unswept, so a binary that
  predates the new rules no longer reads as a clean sweep. The control's own
  redactions are left out of the reported total.

## v0.2.5

- **Added**: `password-assignment`, the first key-anchored secret rule. A quoted
  value of 8+ characters after a `password`, `passwd` or `pwd` key and `=` or `:`
  is redacted, keeping the key and quotes; both sides of a Terraform
  `"old" -> "new"` update are redacted. It closes a measured miss: a database
  password printed in plain text by `terraform show` of a `terraform_data`
  whose `output` mirrors its input passed every token rule. Templates,
  placeholders, `(sensitive value)` and unquoted values are left alone.

## v0.2.4

- **Fixed**: the session-start sweep still blocked every new session, and its
  median run of about 23 seconds left little room under the 30-second timeout,
  so a busy machine often stopped it part-way. The hook now runs in the
  background (`async`), so a session starts at once, and its timeout is 120
  seconds. A sweep stopped at the timeout is still safe for the reasons given
  under v0.2.3.

## v0.2.3

- **Fixed**: the session-start sweep had a 60-second hook timeout and a median
  run of about 23 seconds, so a slow machine held every new session for up to a
  minute. The hook now times out at 30 seconds. Stopping a sweep early is safe:
  each file is written through a temp file and a rename, and the per-file
  watermark lets the next session continue where this one stopped.

## v0.2.2

- **Fixed**: the sweep rewrote git checkouts under its roots. A clone in the
  session scratchpad had its secret-shaped test fixtures redacted in place, and a
  `git add -A` would then have staged the damage. Any directory holding a `.git`
  entry below a root is now excluded from both stages, the same way a
  `.redacto-exempt` marker is; a root that is itself a repository is still swept.
- **Fixed**: `.redacto-exempt` markers were only searched 5 levels deep, and the
  session scratchpad's own prefix takes three of them, so a marker two directories
  into the scratchpad was silently ignored. Markers and work trees are now searched
  8 levels deep.

## v0.2.1

- **Changed**: the crate declares `rust-version = "1.88"`, and CI builds on 1.88.
  Measured rather than inferred: 1.88 builds, and 1.87 fails because `globset`
  0.4.20 requires 1.88.
- **Changed**: `redacto --version` reports the release version. The crate version
  had stayed at 0.1.0 through the 0.2.0 release.
- **Changed**: dependency updates — `clap` 4.6.6, `globset` 0.4.20, `toml` 1.1.6.
- **CI**: actions pinned by commit SHA, a full-history gitleaks scan, and a checkout
  that does not persist the token.

## v0.2.0

- **Fixed**: a redacting write no longer drops the file's mode. `write_atomically`
  created the temp file with `std::fs::write` — born with the umask default — and
  renamed it over the original, so a `0600` log came back `0644`. Measured on a
  real install: `~/.claude/history.jsonl` and every transcript under
  `~/.claude/projects` are `0600`, umask is `022`, and a write-temp-then-rename
  cycle turns `600` into `644`. The sweep was therefore making exactly the files
  that had held pasted secrets group- and world-readable, every run. The image
  sweep already preserved mode via `os.fchmod`; nothing in the crate did.
  Regression test asserts `0o600` as a literal rather than against the mode read
  back, and fails `left: 420, right: 384` with the fix removed.
- **Fixed**: the `SessionStart` hook discarded PEM-only findings. Its
  clear-if-nothing-happened check tested redactions, validation failures and
  unsafe lines, but not the unresolved-PEM-marker count carried on the same
  summary line — contradicting `report()`, which counts an unresolved orphan as
  not-clean and exits 1 for it.
- **Fixed**: a crashing binary was indistinguishable from a clean sweep. The
  summary was captured by piping into `grep`, which discards the exit status, and
  a panic carries no `redacto:` prefix to survive the filter, so every count
  defaulted to zero and the hook exited 0 with no output. Output and status are
  captured separately now. Note the subtlety: a non-zero exit is *not* proof of
  failure, since `report()` exits 1 on a completed-but-not-clean run — the
  presence of a summary line is what distinguishes the two, and it is captured
  before the zero-count blanking so a real finding is never overwritten by a
  false failure message.
- **Fixed**: the same crash-reads-as-clean trap on the image half of the hook.
  `image-carrier-sweep.py`'s output was piped straight into `grep`, and an
  uncaught exception carries no `image-carrier-sweep` prefix, so a traceback was
  filtered away and the sweep reported nothing — for the pass that handles
  screenshot-borne secrets, which no text scan can see. `main()` has a single
  exit path (`return 0`), so any non-zero status is a crash; output and status
  are captured separately and the failure is reported with the traceback's last
  lines. `shellcheck -o all` flags this line as SC2312, the same masked-status
  family as the SC2155 findings below.
- **Fixed**: `shellcheck -x` findings in the hook scripts — SC1091 in
  `redacto-log-sweep.sh` (sourcing a sibling by `$DIR`, resolved with
  `source-path=SCRIPTDIR`, which resolves relative to the script's own directory
  — a literal path would encode one checkout's layout) and SC2155 twice in
  `redacto-sinks.sh`, where
  `local scratch="/tmp/claude-$(id -u)"` masked the command substitution's exit
  status. Behaviour-neutral: all four sink functions emit byte-identical output
  before and after. `shellcheck -x` now runs in CI beside `bash -n`, which
  catches syntax only and passed on all three of these.
- **Fixed**: the plugin install note recommended `cargo install --path .`
  without `--locked`, so the packaged `Cargo.lock` was ignored and all 61
  dependencies re-resolved from crates.io at install time, build scripts
  included — for a binary a `SessionStart` hook then runs unattended over the
  local log sinks.

- **Fixed**: a fresh install reported an all-zero sweep on every `SessionStart`.
  `redacto_sink_paths` emitted `paste-cache`, `file-history` and `backups`
  unconditionally, unlike every other sink beside them. The CLI treats a missing
  root as trouble and exits 1 with an all-zero summary, and the hook restores the
  summary whenever the exit is non-zero — so anyone without those directories got
  a useless message every session, with the `path does not exist` line stripped by
  the `^redacto:` filter so it did not even say which path. Measured: 5 sink paths
  of which 3 absent, hook noisy; after, 2 paths and silent. All four sink
  functions emit byte-identical output on a machine where everything exists.
- **Fixed**: the RTK tee mirror was swept on macOS only. The path checked is the
  Application Support convention; a Linux install keeps it under
  `${XDG_DATA_HOME:-$HOME/.local/share}`, so the guard was simply false there and
  the mirror went unswept — silent incomplete coverage, which is the failure this
  plugin exists to prevent. Both paths are checked now.
- **Fixed**: the no-`python3` fallback emitted invalid JSON. `tr -d
  '\000-\010\013\014\016-\037'` skips 011 (tab) and 015 (CR), and the `sed`
  chain escapes only `\` and `"`, so a tab or CR in a swept path produced a
  systemMessage that `jq` rejects — RFC 8259 forbids bare control characters in a
  string. The range is now everything except LF, which `awk` still needs to split
  on. Verified: the old form fails `jq empty` on a tab-and-CR report, the new form
  passes, and multi-line output still joins with `\n`.
- **Fixed**: `case_marker_search_covers_sweep_roots` failed open. It returned
  silently when `scripts/redacto-sinks.sh` was absent, so a rename or a move
  would have retired the control while the suite still printed `all controls
  passed` and exited 0 — the same report-clean-when-it-is-not shape as the hook
  defects above, this time in the thing that checks them. It now fails with the
  path it looked in. Verified both ways: with the file hidden, the old code
  exited 0 and the new code exits 1. It was the only fail-open early return
  across all 17 controls.
- **Added**: `cargo audit` to CI, inside the required `test` job rather than a
  job of its own — 61 dependencies shipped with no advisory gate, for a binary a
  `SessionStart` hook runs unattended with `--write`, so an advisory should block
  the merge. Installed from source rather than through a third-party action:
  fetching a prebuilt binary to audit a supply chain is the wrong shape.
- **Added**: `SECURITY.md` (private reporting via GitHub Security Advisories,
  and what counts as a vulnerability for a tool whose failure mode is reporting
  clean when it is not) and `.github/dependabot.yml` covering `cargo` and
  `github-actions`. Dependabot security alerts were already on; version updates
  need the config file to exist.
- **Added**: `permissions: contents: read` on the workflow. The repository
  default is already read-only, so this is belt-and-braces — it pins the grant at
  the workflow rather than leaving it to a repository setting that can change.
- **Added**: `scripts/image-carrier-sweep.py`, wired into the plugin's
  `SessionStart` hook. A secret pasted as a screenshot was invisible to the
  text sweep, and the run reported the corpus clean — the strongest form of
  the failure this tool exists to prevent. The carrier also lands in two
  sinks at once (`~/.claude/image-cache/` and a byte-identical base64 copy
  inlined in the transcript), so removing either alone leaves a live copy.
  The new pass handles both together: image payloads older than
  `--max-age-hours` (default 24) become a 1×1 transparent PNG, and cache
  files past the same window are deleted. Blanket by age deliberately —
  without OCR nothing distinguishes an image holding a secret from one
  holding a chart, and the alternative fails silently. Covers both
  `source.data` and `toolUseResult.file.base64`; stripping only the first
  leaves the image fully recoverable while looking scrubbed. Guarded by a
  live-window skip, a per-record structural-equality check that aborts the
  whole rewrite rather than writing a partial one, a line-count assertion,
  and atomic replace. 49 controls in `tests/probe-image-carrier-sweep.py`,
  now run in CI alongside `bash -n` on the hook scripts.
- **Added**: `redacto_sink_excludes` and a `.redacto-exempt` opt-out marker.
  A directory whose secret-shaped literals *are* its content — a detector's
  patterns, its test corpora, a control fixture — can now exclude its own
  subtree. Without it, sweeping a working checkout silently rewrites the
  fixtures that prove a scanner works. Also excludes VCS, build output, and
  vendored dependency trees by default. The marker binds both stages: the
  same globs reach `image-carrier-sweep.py` via `--exclude`, so an exempt
  fixture holding a deliberate inline image keeps it. An exclusion honoured
  by only one stage would destroy precisely what it appeared to protect.
- **Added**: `~/.claude/local` and the session scratchpad
  (`/tmp/claude-$(id -u)`) to the swept sinks. Both accumulate fetched
  values and raw command dumps as ordinary files; neither was covered.

- **Fixed**: four rules could consume adjacent text under `--write`.
  `gitlab-pat` (`glpat-[\w-]{20,}`), `slack-bot-token` (trailing
  `[a-zA-Z0-9-]*`) and `github-oauth` (`{36,}`) were open-ended, and
  `slack-webhook-url` matched a single `[A-Za-z0-9+/]{43,56}` span with the
  path separator *inside* the charset. Measured before the fix: a
  `GITLAB_TOKEN:` line lost `-prod-runner-shared-config`, and a real
  `services/` webhook URL lost the following `/archive/2026` path. Each rule
  is now left-anchored and bounded to the vendor's real token length, with
  the webhook path bounded per segment.
- **Fixed**: a routable GitLab PAT was half-redacted. The classic rule
  consumed the body greedily up to the `.` and left `.<9 chars>` behind; a
  `gitlab-pat-routable` rule now runs ahead of it and redacts the token whole.
  Its body is alphanumeric-only and its checksum `\b`-terminated: upstream
  relies on an entropy gate this crate does not have, and with `-`/`_`
  admitted the greedy body spanned ordinary kebab-case prose as far as any
  dotted nine-letter word and deleted all of it.
- **Added**: token shapes that were passing through in cleartext —
  `slack-legacy-bot-token` (two-segment `xoxb-`), `slack-legacy-token`
  (`xoxs-`/`xoxo-`) and `slack-legacy-workspace-token` (`xoxa-`/`xoxr-`,
  documented five-segment form only, since gitleaks' looser variant relies
  on an entropy gate this crate does not have).
- **Behaviour change**: `slack-bot-token` now requires a secret segment of
  at least 16 chars. `xoxb-<digits>-<digits>` with a shorter or absent third
  segment was redacted by the previous release and is not a usable
  credential, but the narrowing is real and is recorded here rather than
  discovered later.
- **Known, unchanged**: with no lookahead, a ranged body cannot both always
  match and never over-consume, so every ranged rule can run past a real token
  into adjacent *in-charset* text by up to the width of its range —
  `slack-user-token` by 2 chars past a real 32-char tail, `slack-bot-token` by
  up to 8, `slack-legacy-bot-token` by up to 2. Narrowing a charset instead
  drops any real token containing that character — measured in both directions
  for `slack-user-token`. Tests pin the current behaviour rather than implying
  it is absent.
- **Testing**: the five registered-but-untested rules (`slack-bot-token`,
  `gitlab-pat`, `github-oauth`, `slack-webhook-url`,
  `clickhouse-cloud-api-secret-key`) now have coverage, and the five ranged
  Slack rules assert both ends of their tail bound by exact output — asserting
  only that the match *stops by* the cap is satisfied by any shorter match too,
  which would let a cap be lowered silently and truncate a live credential.
  Still unasserted, and listed so the next change knows: the numeric-segment
  ceilings, `gitlab-pat-routable`'s 300-char body cap, `slack-webhook-url`'s
  six path-segment quantifiers, and left-anchor
  or alternation coverage for `aws-access-token` (including its `ASIA`
  temporary-credential branch), `stripe-access-token` and `jwt`.

Found via real-world testing against a large personal Claude Code log
corpus (2.86GB, 3400+ files) — first genuine end-to-end validation beyond
synthetic fixtures:

- **`--patterns secrets|infra|all` flag, default `secrets`.** Infra-ID
  patterns produced 3.84 million redactions when applied by default against
  real operational logs (every file path and session/message ID matches
  them) — appropriate for their original purpose (sanitizing content before
  sharing), destructive to a log's own searchability otherwise. PEM
  structural handling now only runs when the selection includes secrets.
- **Fixed**: `FileKind` detection trusted the file extension unconditionally;
  a real `.json`-extension file held JSONL-shaped content (multiple
  newline-delimited records) and failed whole-file JSON validation forever,
  silently blocking its redactions at exit code 0. Detection now sniffs
  actual content shape when the extension-implied parse fails, falling back
  to JSONL or plain-text handling as the content actually warrants.
- **Added**: a known-benign-value filter (currently: AWS's own published
  `AKIAIOSFODNN7EXAMPLE`) — confirmed via the same real-world test to appear
  constantly in code/docs discussing secret detection, never as a real leak.
- Confirmed via the same real-world pass: zero validation failures, zero
  unsafe JSONL lines, zero PEM structural-ambiguity aborts, and the one
  genuine pre-existing finding (real AWS temporary credentials in a file the
  original manual secret-scrub effort had explicitly deferred) still
  surfaces correctly — the noise-reduction fixes don't hide real findings.
- **Added**: nine prefixed vendor token patterns — `github-pat` (`ghp_`),
  `github-app-token` (`ghu_`/`ghs_`/`ghr_`), `github-fine-grained-pat`,
  `slack-user-token`, `slack-app-token`, `google-api-key`, `anthropic-api-key`,
  `npm-access-token` and `docker-pat`. The set covered `gho_` but not `ghp_`,
  so the GitHub token a developer actually pastes went undetected; a scan of a
  real log corpus confirmed live tokens of several of these types that every
  prior run had reported clean. Provenance is not uniform and the differences
  matter: the GitHub, Google, npm and Slack rules follow gitleaks' shapes;
  `anthropic-api-key` follows gitleaks' `api03`/`admin01` form including its
  required infix and `AA` terminator; `docker-pat` has **no** gitleaks
  equivalent and is pinned to Docker Hub's fixed 27-character body.
- **Every one of the nine is left-anchored and pinned to the vendor's exact
  body length.** Detection tooling can afford loose bounds because a human
  triages every hit; an in-place rewriter cannot, so the same looseness is a
  silent unrecoverable edit. Two concrete failures caught in review before
  release: an unanchored fixed-length window over a base64 alphabet collides
  inside ordinary base64 — brute-forcing 427MB of random base64 produced 10
  natural collisions, one of which truncated a PNG payload inside a transcript
  record, and the JSON validity gate cannot catch that because the damaged
  result is still valid JSON — and a `-` in a body charset with no left anchor
  matches ordinary kebab-case prose after any word ending in `sk`. Where
  gitleaks wraps a rule in its `\b(...)` boundary helper, that anchor is
  reproduced here rather than dropped.
- **`--version` now reports the git revision the binary was built from**, e.g.
  `redacto 0.1.0 (21af8f70fdfc)`, with a `-dirty` suffix when the working tree
  had uncommitted changes. A bare `0.1.0` is identical across every build, so an
  install predating a fix could not be told apart from a current one — an install
  built before the PEM-orphan fix stayed live and undetected, and the only way to
  check was grepping the binary for a symbol. A build with no git metadata
  (crates.io, tarball) reports `unknown` rather than a fabricated revision.
- **Fixed**: the README's built-in pattern list named only the original eight
  secret rules, omitting the nine added since.
- A standalone AWS secret-access-key rule stays deferred: a bare 40-char
  base64 string has no self-delimiting shape and needs the keyword-context
  `generic-api-key` rule rather than a pattern that would over-match under
  `--write`.

- **Fixed**: `--version` could report a revision the binary was not built from.
  A copy vendored into an unrelated repository was stamped with *that*
  repository's HEAD — `git ls-files` only rules out an *untracked* copy, and a
  committed `vendor/` subdirectory is tracked — so the repo root must now also
  be this crate's own manifest directory, and such a build reports `unknown`.
  A crate packaged from a modified tree was stamped with a clean-looking sha;
  cargo records `"dirty": true` in `.cargo_vcs_info.json` and that now surfaces
  as a `-dirty` suffix rather than asserting a provenance the artifact lacks.
- **Fixed**: `.cargo_vcs_info.json` is parsed as JSON instead of split on the
  `"sha1"` key. Splitting took the first occurrence anywhere in the document,
  so a sibling object yielded a sha from the wrong one and a half-written file
  still answered confidently; the short form is also truncated by character
  rather than by byte, which panicked mid-character and aborted the build.

## v0.1.0

Initial implementation:
- Secret-value pattern engine (aws-access-token, jwt, private-key,
  slack-bot-token, gitlab-pat, github-oauth, slack-webhook-url,
  clickhouse-cloud-api-secret-key), adapted from gitleaks' MIT default
  ruleset.
- Infrastructure-identifier pattern engine (AWS resource/instance IDs,
  Route53 zone IDs, AWS account IDs, home paths, GitHub org/repo, UUIDs,
  `--repo` flags).
- PEM structural handler: LIFO BEGIN/END stack-match with containment-merge,
  never crosses a physical-line boundary.
- Per-filetype validity gate (JSON/JSONL) before any write.
- Watermark-based incremental scanning, with a live-file exclusion window.
- CLI: `redacto <path>... [--write] [--config] [--exclude]`.
- Custom pattern support via `redacto.toml`.
