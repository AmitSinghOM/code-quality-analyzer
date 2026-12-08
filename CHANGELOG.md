# Changelog

All notable changes are documented in this file. Versions follow semantic versioning for the analyzer CLI and independent semantic versions for report and ruleset contracts.

## 4.5.0 - 2026-12-08

Major release (ADR 006). It ships the 4.0 analysis-engine work and the 4.5
features taken from comparing cqa with Semgrep/Opengrep, ast-grep, CodeQL,
SonarQube, Snyk Code and Checkmarx One. 4.0.0 was never published.

Report schema 1.14.0 -> 1.15.0 (additive), ruleset 2.27.0 -> 3.1.0,
TypeScript adapter 1.0.0 -> 1.1.0. Scoring policy, baseline schema and exit
codes are unchanged. Configuration fingerprints change only for projects that
set the new `[sql]` or `[[custom_rules]]` keys.

### Added (4.5)

- **Custom rules** in `.code-quality.toml` (`[[custom_rules]]`): a regular
  expression over comment- and string-blanked code (or raw `source`), with
  `pattern_not`, `languages`, `paths`/`exclude` globs, a literal `contains`
  pre-filter, severity, category and a `fix` hint. They take part in
  baselines, changed-line gates, suppressions, `[rules."ID"]` policy and
  SARIF like built-in rules.
- **`--test-rules`**: checks Semgrep-style `ruleid: ID` / `ok: ID`
  annotations in a fixture tree against the findings, for custom and
  built-in rules. Exit 0 when every annotation holds.
- **`SECRET-001` hard-coded credential** (any language, CWE-798): AWS,
  GitHub, GitLab, Slack, npm, Stripe live, Google, OpenAI and Anthropic key
  formats and private key blocks. Reports the kind only; the value never
  reaches a report or a baseline. Default severity `warning`, like every
  security rule.
- **SQL sanitizers**: `[sql] sanitizers = ["emit.Lit"]` makes a call to the
  project's own quoting helper a constant operand for `*-COR-002`. Go
  `strconv.Itoa`/`Format*` and Java `Integer.toString`/`Long.toString` are
  built in, and an argument consumed by a numeric printf verb (`%d`, `%f`,
  `%t`, `%x`, ...) in Go, Java and C is no longer reported.

### Changed (4.0)

- **Every finding carries `evidence`** (`syntax`, `lexical` or `dataflow`;
  plugin rules report `unspecified`), in JSON, SARIF result properties and
  SARIF rule descriptors. Built-in rules that match blanked text instead of a
  parse tree no longer report `confidence: high`; they report `medium`.
  Python rules, the `[deep]` complexity and duplication rules and the
  invalid-manifest rules are `syntax`. Suppressed findings carry the same
  label.
- **Test-idiom findings are graded `note` in test files**: duplication,
  dynamic SQL, ignored standard-library errors and blocking calls in async
  code, on the paths `test_paths.is_test_path` recognises. A severity set in
  `.code-quality.toml` still wins. Findings are kept, not dropped.
- **Dynamic SQL (`*-COR-002`, regex languages) ignores SQL built only from
  constants**: file-local constant propagation over `+` chains and format
  arguments, plus every Go `const` initializer. Calls, indexing and mutable
  variables are still reported.
- **`TS-PKG-001`** treats a `package.json` with a `pnpm-workspace.yaml`
  beside it as a workspace root, and no longer reads import-like text inside
  string literals as an import.

### Performance

- `[deep]` providers find functions with a native tree-sitter query; the Go
  lexer is regex-driven (identical output, about 4.5x faster); signal text
  matching runs a substring pre-filter before its regex. A 1,617-file Go
  service scans in 8.0 s instead of 13.4 s with identical complexity and
  duplication results.

## 3.5.0 - 2026-11-17

Minor release: rule help on every surface (`--explain` / `--list-rules` on
the CLI, `helpUri` + `help.markdown` in SARIF, a heading for every rule in
`docs/RULES.md`), a README that opens with a real run, a measured-precision
page, community files, and an internal options refactor with a byte-for-byte
golden lock. CLI defaults, finding rules, exit codes (0-6), report schema
1.14.0, baseline schema 2.0.0, ruleset 2.27.0 and scoring policy 2.1.0 are
unchanged. Analyzer 3.4.2 -> 3.5.0.

### Added

- **`--explain RULE_ID` and `--list-rules [--language LANG]`** (E5, #71).
  `--explain` prints a rule's id, title, language, family, severity,
  confidence, CWE (security rules), what it detects, remediation, the cases
  it deliberately stays silent on, and its `docs/RULES.md` link pinned to
  the running version; ids are case-insensitive, and an unknown id exits 2
  with the nearest ids (`did you mean PY-COR-007, PY-COR-006, PY-COR-005?`).
  `--list-rules` prints every built-in rule as `ID  severity  title`, one
  per line, no header; `--language` narrows it to one adapter language id
  (`c_cpp`, `csharp`, `go`, `java`, `kotlin`, `python`, `rust`,
  `typescript`). Both answer from `rule_metadata`, read no project file,
  and run without a `PROJECT_PATH`, which stays required for an analysis
  (argparse's own `the following arguments are required: PROJECT_PATH`,
  exit 2). New stdlib-only `cqa_analyzer/rule_catalog.py`.
- **SARIF rule help** (E3, #69). Every `tool.driver.rules[]` descriptor
  carries `helpUri` and `help.markdown` beside the existing `help.text`.
  `helpUri` is the release-pinned rule reference,
  `https://github.com/AmitSinghOM/code-quality-analyzer/blob/v<version>/docs/RULES.md#<anchor>`,
  where `<anchor>` is the GitHub heading anchor that documents the rule
  (its own heading, or the combined heading it shares with sibling rules).
  `help.markdown` is the rule title, what it detects, the CWE when
  anchored, the remediation, every `not_when` condition as a bullet, and
  that same link: the text GitHub code scanning renders beside an alert.
  `rule_metadata.help_url(rule_id, version)` resolves the anchor from a
  frozen `id -> anchor` map, so the runtime opens no file and fails closed
  on an uncataloged id. Both fields derive from `RuleMetadata` only, never
  from scanned source, so `--anonymize` and `--redact-paths` leave them
  byte-identical. SARIF with both fields validates against the vendored
  OASIS 2.1.0 schema. No JSON report change.
- **`docs/RULES.md`: a `### <ID>: <Title>` subsection for each of the 27
  `*-SEC-*` rules** (#69), generated from the summary table and
  `RuleMetadata` (name, CWE, security-severity, confidence, test-path
  behaviour, what it fires on, `not_when`, remediation), so each of the 95
  rules has a heading an alert can link to. The summary table stays; no
  rule text was changed or invented. `docs/SARIF.md` gains a "Rule help
  links" section. `tests/test_rule_help.py` locks every rule id to a
  RULES.md heading anchor (GitHub slug rules) and the frozen map to the
  document.
- **`docs/PRECISION.md`** (E22, #73): every recorded per-rule precision
  number (corpus project, hits before, true positives, false-positive class
  removed, release) with a `RECORD:line` citation into the review records,
  CHANGELOG, calibration tables and AACR-Bench notes; a "how we measure"
  and a "what is not measured" section. No new scan was run; one known
  disagreement between records (PY-COR-003 on requests: 7 in the review
  ledger, 9 in the CHANGELOG) is reported as both. Two docs-drift tests
  lock the citations and rule ids.
- **Community files** (E15, #70): `CONTRIBUTING.md` (gates, fail-first
  test rule, contract version rules, privacy invariants),
  `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, verbatim except the
  contact line), issue forms for bugs, false positives and feature requests
  with blank issues disabled, a pull request checklist, and
  `GOVERNANCE.md`. Reporting a false positive now produces what a fixture
  needs (rule id, synthetic snippet, why it is safe, `-v` output).
  `tests/test_community_files.py` locks the files and the forms' shape.
- **README first screen** (E13, #72): a "What a run looks like" section
  with the analyzer's real text output on a committed synthetic fixture
  (`tests/fixtures/readme_sample/`, stored as `*.sample` so the
  repository's own gate never reads it), a two-line try-it, and
  code-locked catalog counts (95 rules, 62 patterns, eight languages). The
  project tree moved to a complete `docs/ARCHITECTURE.md`: how one run
  flows (CLI -> discovery -> adapter parse -> rule packs and signal
  providers -> project providers -> rater/reporters) plus a module map
  naming 14 modules the README tree had missed; `rule_catalog.py` joins the
  map (#74). `tests/test_readme_links.py` keeps README links, the output
  sample, the counts and the module map in step with the code.

### Changed

- Internal: `cqa_analyzer/__main__.py` passes one frozen `AnalysisOptions`
  (and an `AnalysisResults` bundle) through `_run_analysis`, `_exit_code`
  and the three reporters instead of 9-20 positional arguments; no string,
  ordering, output or exit-code change. Golden CLI tests
  (`tests/test_analysis_options.py`, `tests/fixtures/golden/`) lock every
  reporter, privacy mode and gate byte for byte against 3.4.2 output;
  regenerate them after a version bump with
  `CQA_UPDATE_GOLDENS=1 pytest tests/test_analysis_options.py` and read the
  diff. (#76)

### Design notes

- ADR 005, `docs/adr/005-path-scoped-rule-policy.md` (#75): path-scoped
  rule policy (E8) and baseline unmatched count (E6), target 3.6.0. Decides
  the `[overrides."<glob>"]` config shape and glob precedence, the `note`
  severity, `*-SEC-*` disabling by path, the policy ledger and
  `policy_source`, and the single 1.14.0 -> 1.15.0 report-schema bump that
  ships both. No code.

### Not changed, on purpose

- No `help_uri` key in the JSON report: the link lives in SARIF
  (`helpUri`, `help.markdown`) and on the CLI (`--explain`), so report
  schema 1.14.0 holds and no consumer re-validates.
- E6 (`baseline.unmatched_count`) and E8 (glob-scoped rule overrides) ship
  together in 3.6.0 under ADR 005, not separately here: a finding a path
  rule hides would otherwise read as fixed debt in the unmatched count.
- The baseline was not regenerated; every PR above passed the ratchet with
  0 new findings.

### Documentation

- README: `### Looking up a rule` under **Usage** (`--explain`,
  `--list-rules`, `--language`), the SARIF `helpUri` / `help.markdown` note
  under **Use in CI**, and the `docs/PRECISION.md` link under **What it
  detects** (the follow-ups #71, #69 and #73 carried in their bodies).
- Version pins read 3.5.0: `cqa-analyzer==3.5.0` and `rev: v3.5.0` in the
  README, `rev: v3.5.0` in `docs/PRE_COMMIT.md`, the `--version`
  placeholder in the bug and false-positive issue forms, and the
  `docs/ROADMAP.md` count snapshot.

## 3.4.2 - 2026-11-13

Patch release: hardening of the MCP and diff boundaries, a privacy fix for
`--anonymize`, hostile-input resilience, and metadata/doc corrections. CLI
defaults, finding rules, exit codes (0-6), and baseline/report schema
versions are unchanged. Analyzer 3.4.1 -> 3.4.2.

### Security and privacy

- **`--anonymize` no longer leaks source paths through provider health.**
  `scan_health.project_analysis[<provider>]` and
  `project_analyses[<provider>].health` were verbatim copies of each project
  provider's discovery summary, so a file the complexity provider skipped
  (`too_many_functions`) kept its real path in a report whose `privacy`
  block said `paths_redacted: true`. Every provider health block is now
  tokenized like the top-level examples. Needs `--complexity`, which
  `cqa-action` never passes.
- **Hostile nested TOML/JSON no longer crashes the CLI.** A 20000-deep
  `[[[[` in `.code-quality.toml`, `pyproject.toml`, a changed-lines
  manifest, a baseline, `Cargo.toml`, `package.json` or a Gradle version
  catalog escaped as an uncaught `RecursionError` (exit 1 with a
  traceback, which the MCP `gate` then mislabelled as a score failure).
  Each parser now reports exactly what it reports for any other
  unreadable input: same message, same exit code, no traceback.

### Changed

- The MCP server now rejects unknown tool arguments and wrong-typed values
  with `isError`. 3.4.1 ignored unknown keys and coerced types
  (`int(params.get("timeout_seconds"))`, `bool(params.get("check_disk"))`);
  keys outside the advertised schema were never supported, hence
  patch-level. Clients that relied on coercion must send the declared
  types.
- Parse unified diff records on LF only, preserving Unicode separators and
  control characters inside source lines without corrupting changed-line
  selection.
- Fix full-suite canary installs to include `jsonschema` without pinning
  drift dependencies; remove unused canary Ruff installation and validate
  workflow changes through normal CI.
- Validate MCP envelopes and advertised tool arguments before dispatch.
  Ignore notifications without tool effects; reject duplicate keys/non-finite
  JSON; contain malformed input and close oversized frames at 32 MiB.
- Add explicit MCP `anonymize` passthrough for scan/gate and minimize error
  details when requested. Document host disclosure, explicit gate
  thresholds, baseline identity limits, and CI artifact boundaries.
- The pre-commit hook triggers for every registered language (Python, Go,
  TypeScript/JavaScript, Java, Kotlin, C#, C/C++, Rust), the manifests the
  adapters read at any depth, and the root policy files; it previously
  matched only `.py`/`.go` plus two root manifests.
- PyPI metadata: the summary names the eight languages and the SARIF,
  baseline, changed-line gate and MCP surfaces (it said "for Python
  packages"); keywords, `Changelog` and `GitHub Action` project URLs, and
  the `Python :: 3 :: Only`, `Topic :: Security` and `Topic :: Software
  Development :: Testing` classifiers are added.
- `complexity.py`: `_detect_recursion_pattern` drops an unused parameter.

### Release machinery

- `publish.yml` gains a `dry_run` dispatch input (build and `twine check`
  only, no upload); release tooling is installed from a hashed
  `requirements-release.txt`.
- `requirements-release.txt` is compiled with `uv pip compile --universal`,
  so keyring's Linux-only dependencies (`SecretStorage`, `jeepney`) are
  pinned behind `sys_platform` markers; the host-platform lock made
  `pip install --require-hashes` refuse on the ubuntu build job.

### Compatibility

- Python 3.15 (final since October 2026) joins the CI test matrix and the
  trove classifiers; `requires-python` stays `>=3.11`. The `[deep]` extra is
  still exercised on 3.11 and 3.14 because tree-sitter 0.26.1 has no 3.15
  wheel yet (it builds from sdist).
- The stdlib-only import test now recognises build-generated standard
  library modules: CPython 3.15's `traceback` imports
  `_missing_stdlib_info`, which lives in the stdlib directory but is absent
  from `sys.stdlib_module_names`, so the monthly canary reported it as a
  third-party import (the second failure behind issue #53). The probe
  accepts a module whose file is under sysconfig's stdlib directory and not
  under site-packages; two negative checks keep real third-party imports
  reported.
- The canary's pre-release job moves from `3.15-dev` to `3.16-dev`, and a
  test now locks it to one minor above the newest CI matrix entry so a
  Python release cannot again turn the pre-release job into a stable one.

### Documentation

- `docs/MAINTENANCE.md` said two pinned runtime dependencies (`click`,
  `rich`); there are zero. `docs/ROADMAP.md` opens with the current
  eight-language matrix and keeps the original Python + Go-pilot table as
  history. The README exit-code table lists exit 6
  (`--expect-config-fingerprint`) and states that 31 DSA + 31
  system-design = 62 patterns. New `docs/README.md` indexes every page,
  ADR, review and history file. The root `Action-Plan guide.md` (August
  2026, Python-only scope) moves to `docs/history/2026-08-action-plan.md`
  with a historical banner. Pre-commit examples pin `rev: v3.4.2`.
  Tests derive these claims from code so they cannot drift again.

## 3.4.1 - 2026-09-21

### Precision

- **A docs-only or config-only pull request no longer fails a strict
  changed-lines gate.** Since 3.3.0 (review 5, A7) every manifest file no
  analyzer saw counted as `files_not_analyzed`, and under `--strict` as a
  coverage gap (exit 3) -- including files whose extension no adapter
  registers (Markdown, YAML, TOML, JSON, lockfiles). With the GitHub
  Action's defaults (`strict: true`, `changed-lines: auto`) that failed any
  pull request touching only documentation or CI configuration; the
  analyzer's own CI-only PR #49 was the first to hit it once the action
  installed 3.4.0. `files_not_analyzed` is now scoped to files the analyzer
  promised to check: a changed file with a registered source extension that
  discovery dropped (size or file limit, minified/bundled, failed to parse,
  outside the root) is still a gap and still named. Report schema 1.14.0
  unchanged (same keys, narrower population); ruleset 2.27.0 unchanged.

## 3.4.0 - 2026-09-21

Review 6 (Staff, Product, Security, CTO; record in
`docs/reviews/2026-09-21-four-seat-review-6.md`, with the candidates that
were dismissed and why) over surfaces no earlier review reached. Every fix
ships with a test proven to fail on 3.3.0. Analyzer 3.3.0 -> 3.4.0; ruleset
2.26.0 -> 2.27.0 (Python pack 2.16.0 -> 2.17.0: rule behaviour changed for the
precision fixes below; other packs unchanged); report schema 1.13.0 -> 1.14.0;
baseline schema 1.0.0 -> 2.0.0 (1.0.0 still loads).

### Baselines

- **Fingerprints no longer key on the line number.** Baseline schema 1.0.0
  hashed the rule, path, line, column and message, so one inserted line above
  a baselined finding, a re-indent, or a reworded rule message made
  `--new-findings-only` re-report it as new and re-fail the PR. Schema 2.0.0
  hashes the rule, the redaction-independent path, the whitespace-collapsed
  text of the reported line, and an ordinal among identical lines, so twins
  are baselined individually and deleting one never resurrects the other.
  Existing 1.0.0 baselines still load and compare with the legacy hash; new
  baselines are written as 2.0.0. The report's `baseline.schema_version` now
  states which hashing was used. Findings that carry no line text (package
  and duplication provider findings) keep their line-and-column identity and
  take an ordinal only among findings at the same position, so fixing one
  never renumbers the others.

### Report contract (1.13.0 -> 1.14.0, additive)

- Each reported finding carries `fingerprint`, the schema-2.0.0 hash, and SARIF
  results carry the same value as `partialFingerprints["cqaFingerprint/v2"]`.
  GitHub code scanning keys alert identity on `partialFingerprints`, so one
  alert now stays open across line shifts instead of closing and reopening on
  every edit above it; any report can be reconciled with a baseline written
  from the same scan. Fingerprints are omitted under `--anonymize` because they
  derive from the real path and line text.

### Precision (measured on a shallow clone of psf/requests, 37 files)

Every non-maintainability hit was read at source. Four false-positive classes
were found and removed; all other rule counts were byte-identical before and
after each fix.

- **PY-SEC-001** no longer fires on `pickle.loads(pickle.dumps(x))` (7 of 7
  hits on requests): the bytes are produced in the same expression, so no
  attacker input reaches the deserializer. Only a direct `dumps()`/`dump()`
  payload qualifies -- a name bound elsewhere, a non-`dumps` call, or
  `load(fh)` still fire.
- **PY-COR-002** no longer fires on `except BaseException: cleanup(); raise`:
  that is a `finally` with access to the exception and the only way to
  guarantee cleanup on `KeyboardInterrupt`; ruff `BLE001` exempts the same
  shape. Only a bare `raise` or `raise <bound name>` as the final statement
  qualifies -- `raise Wrapped() from exc`, logging without re-raising, and a
  non-final `raise` still fire.
- **PY-PKG-001** ignores imports under `if TYPE_CHECKING:` (and
  `typing.TYPE_CHECKING`) when building the import graph: they never execute,
  so they cannot close a cycle. requests' `_types.py` annotates the models
  that import it and was reported as an 8-module circular group with no
  runtime edge. The guard's `else` branch and function-local imports still
  count.
- **PY-COR-002** no longer fires on a handler whose body is only `pass`/`...`:
  PY-COR-003 reports the swallow, so one handler yields one finding. On
  pallets/click 7 of 20 PY-COR-002 hits were the same line as a PY-COR-003
  hit, scoring the handler twice.
- **PY-COR-003** grades `except ImportError: pass` (optional-dependency probe)
  and `except StopIteration: pass` (iterator exhaustion) as `note` with a
  message naming the idiom, instead of `warning` (3 of 9 hits on requests).
  The finding stays visible; a bare `except:`, `Exception`, or a tuple mixing
  in any other type (`(ImportError, AttributeError)`) keeps the warning.

### Correctness

- **Latent circular import fixed.** `python_rules` -> `python_security` ->
  `languages._parity`/`_security` executed `languages/__init__`, which imports
  every adapter, and the Python adapter imports `python_rules` back while it
  is half-initialised. The `ImportError` only fired when `python_rules` was
  the first import, so two releases of green full-suite runs were
  order-dependent. `is_test_path` and the secret-name classifier moved to
  leaf modules (`test_paths`, `secret_names`) with re-exports; a new test
  imports every package module first in its own interpreter.

### Cache

- **Parsed-artifact cache invalidates on upgrade and on lexer edits.** Entries
  keyed only on a hand-maintained `adapter_version` that no lexer fix ever
  bumped (3.3.0 shipped three; all fourteen constants still read `1.0.0`), so
  a `--cache` directory written by an older release served pre-fix lexer
  output for every unchanged file. Entries now also key on the released
  version and a digest of the adapter module's source; a mismatch is an
  ordinary miss.

### Diagnostics

- Refused baseline, changed-lines-manifest and configuration reads name the
  actual cause (`is a symbolic link; pass the real file`, `resolves outside
  the project root`) instead of `not readable valid JSON` / `could not be
  read safely`.

### Checked and cleared

- The regexes 3.3.0 added for secret-name segmentation and constant
  resolution were timed on 32k-character identifiers and 200k-character lines:
  linear. Locked as fuzz tests so a future edit cannot regress them.
- Every SARIF shape the reporter emits (results with `partialFingerprints`,
  suppressed results with `suppressions[]`, `--anonymize`, `--redact-paths`,
  empty run) validates against the vendored OASIS 2.1.0 schema
  (`additionalProperties: false`); `jsonschema` is pinned in the `[dev]` extra
  and the check runs in CI. Runtime dependencies remain zero.
- Path containment on a hostile checkout (file and directory symlinks out of
  the root, symlinked config/baseline/manifest, oversized manifest): every
  escape refused or skipped-and-counted, the planted marker never reached a
  report.
- Anonymizer completeness: sixteen seed tokens on every source-derived
  surface (paths, identifiers, messages, suppression reasons, manifest paths,
  package metadata); zero survived in anonymized JSON, SARIF or text.

## 3.3.0 - 2026-09-21

Four-seat review of 3.2.1 (Staff, Product, Security, CTO; record in
`docs/reviews/2026-09-20-four-seat-review-3.2.1.md`, with the candidates that
were dismissed and why). Every fix ships with a test proven to fail on 3.2.1.

### Security

- The MCP server ran the analyzer as `python -m cqa_analyzer` from the host's
  working directory, and `-m` puts that directory first on `sys.path`; a scanned
  repository containing a `cqa_analyzer/__main__.py` therefore ran its own code
  the moment an agent called `scan`, `gate` or `preview`. The subprocess now runs
  with `-P`. The README's `python -m` troubleshooting tip carries the same advice.

### Precision (false positives removed, no rule IDs changed)

- Secret-shaped names for `PY-SEC-005`/`GO-SEC-003` are matched by whole
  identifier segment, and names carrying a quantity or position word (`max`,
  `index`, `rounds`, `delay`, ...) are counts, not secrets. `max_tokens`,
  `footprint`, `hotplug_delay`, `token_index`, `salt_rounds` and their camelCase
  forms no longer fire; on a sampling-code fixture 3.2.1 produced ten findings,
  eight false. Regex-language findings are anchored at the name, not at a
  preceding `{`.
- A bare identifier bound once to a string literal at module or package level
  (Go/TS/Java/Kotlin/C#/Rust `const`-style forms, C `#define`, Python module
  constants) is resolved before the shell, `eval`, `innerHTML` and
  deserialization rules classify the argument; Python additionally treats
  `shlex.join`, `shlex.quote` and f-strings whose every hole is `shlex.quote`
  as quoted by construction. Rebound or twice-defined names stay dynamic.

### Coverage (false negatives removed)

- The minified-content exclusion applied to every language, so a three-line
  `constants.py` holding one base64 blob or a `schema.go` with one DDL string
  was silently left out of every rule. The content rule now applies to
  JavaScript/TypeScript names only.

### Visibility

- In-source suppressions are reported: `scan_health.suppressed`
  (`count`, `by_rule`), a `suppressed_findings` list carrying each suppressed
  finding and its `suppression_reason`, SARIF results with
  `suppressions: [{kind: inSource, justification}]`, and a text summary line.
  Suppressed findings never reach the score, the exit code or baselines; the
  reason is redacted under `--anonymize`; package-level (`PY-PKG-*`) and
  duplication (`PY-DUP-001`) suppressions are recorded too. Report schema 1.12.0 -> 1.13.0
  (`docs/report-schema-1.13.0.json`).
- A changed-lines manifest file no analyzer saw (unsupported, excluded,
  unparsed) is reported as `files_not_analyzed` with bounded examples and named
  in the text report (paths tokenized under `--anonymize`); under `--strict` it
  is a coverage gap (exit 3). Such a
  file was previously passed as clean.

### CLI

- Flags match exactly. argparse's default prefix matching let `--off` and
  `--output-form` work where click (2.x) never did; `allow_abbrev=False`.
- Directive line numbers in the regex-language suppression parser are counted
  incrementally rather than from offset zero per directive.

## 3.2.1 - 2026-09-19

Minified and bundled assets are left out of discovery. The 3.2.0 calibration
run produced four genuine-but-unactionable `TS-SEC-003` findings on ioredis's
`docs/assets/main.js` — a 42 KB single-line typedoc bundle with a plain `.js`
name. Discovery now excludes such files by name (`*.min.js`, `*-min.js`,
`*.bundle.js`, `*.pack.js`, `*.umd.js`, plus `.mjs`/`.cjs`/`.ts` forms) or by
content (a line of 5 000+ characters in a file whose lines average 500+, or
with at most ten lines; one long generated table inside ordinary code is
kept). Exclusions are accounted under `scan_health.excluded_generated` and
`excluded_generated_examples` (redacted/tokenized like every other path,
listed by `-v`), *separately from skips*, so a vendored bundle does not make
the analysis non-authoritative. The MCP `preview` tool and `plan_file`
mirror the name rule and document that the content rule is a read-time
decision. On a fresh ioredis clone: three bundles excluded, the four
findings gone, score and authority unchanged. `scan_health` is an open
object, so the report schema stays 1.12.0; ruleset 2.25.0 unchanged.
Roadmap item 14 (minified exclusion) closed.

## 3.2.0 - 2026-09-19

Security rule family. Twenty-seven `*-SEC-*` rules across all eight
languages for the defect classes a bounded lexer can report honestly — each
fires on a call shape or a literal it can see, never on where a value came
from. Taint tracking (Semgrep, CodeQL) and dependency-vulnerability scanning
(needs a database, so egress) are explicitly out of scope and documented as
such in `docs/RULES.md`. Ruleset 2.25.0; scoring policy and report schema
unchanged — findings are reported, never scored, and the 29-project
before/after run in `docs/reviews/2026-09-19-security-family-calibration.md`
shows every external score unchanged to the decimal.

Rules (CWE, SARIF `security-severity`):

- Python `PY-SEC-001..005`: unsafe deserialization (pickle/marshal/shelve/dill,
  `yaml.load` without a safe Loader; 502), shell command from a runtime
  string (`shell=True`, `os.system`; 78), `eval`/`exec` of a runtime string
  (95), TLS verification disabled (`verify=False`, unverified context,
  `CERT_NONE`, `check_hostname=False`; 295), `random` for a secret-shaped name
  (330).
- Go `GO-SEC-001..003`: `InsecureSkipVerify: true` (295), `exec.Command("sh",
  "-c", x)` (78), `math/rand` for a secret-shaped name (338).
- Java/Kotlin `*-SEC-001..003`: `ObjectInputStream`/`readObject`/`XMLDecoder`
  (502), `Runtime.exec(x)` / `ProcessBuilder("sh", "-c", x)` (78), trust-all
  TrustManager / no-op HostnameVerifier (295).
- C# `CS-SEC-001..003`: `BinaryFormatter` and friends, Newtonsoft
  `TypeNameHandling` (502), `Process.Start(shell, x)` (78), certificate
  callbacks returning `true` (295).
- TypeScript `TS-SEC-001..004`: `eval` / `new Function` (95), `child_process`
  exec with template or concatenated command, `shell: true` (78),
  `innerHTML` / `insertAdjacentHTML` / `document.write` /
  `dangerouslySetInnerHTML` sinks (79), `rejectUnauthorized: false` /
  `NODE_TLS_REJECT_UNAUTHORIZED=0` (295). The `child_process` binding is
  resolved from the import so `RegExp.prototype.exec` is never confused
  with it.
- C/C++ `C-SEC-001..003`: unbounded writes (`gets`, `strcpy`, `strcat`,
  `sprintf`, …; 120/676), `system`/`popen` with a runtime string (78),
  `printf`-family format from a runtime string as the last argument
  (`-Wformat-security`; 134).
- Rust `RS-SEC-001..003`: `unsafe` without a `SAFETY` comment (clippy
  `undocumented_unsafe_blocks`; 119), `Command::new("sh").arg("-c").arg(x)`
  (78), reqwest `danger_accept_invalid_*` / rustls `.dangerous()` (295).

Behaviour shared by the family: category `security`, default severity
`warning` (an existing `--fail-on error` gate does not start failing on
upgrade); a conventional test path downgrades the fixture-shaped rules (TLS
off, trust-all, deserialization, HTML sinks, `unsafe`) to `note`, never the
shell/`eval` rules; every rule has `not_when` clauses for `explain_rule`.

Cross-language suppression. The reason-required same-line directive Python
has had since 2.x now works in every language and for every rule:
`// cqa: ignore=GO-SEC-001 reason="local test proxy"` (`#`, `/* */` and
`--` comments too). A blank reason or a different rule ID does not suppress.

SARIF. Rule descriptors for CWE-anchored rules carry
`properties.security-severity` and `properties.tags:
["security", "external/cwe/cwe-NNN"]`, which is what GitHub code scanning
uses to classify and rank security alerts. The eight dynamic-SQL rules
(`PY-COR-007`, `*-COR-002`) keep their identifiers (deprecation promise) and
gain `CWE-89` / `8.8`. `RuleMetadata` gains `cwe` and `security_severity`.

Calibration discipline. New dev tool `scripts/findings_snapshot.py`
(`snapshot` / `diff`) records per-rule findings and scores across the corpus
so a rule release is judged by a mechanical before/after diff rather than
by eye. On this release it caught two false-positive classes before they
shipped — a TypeScript interface method literally named
`eval(script: string, …)` (ioredis, 9 hits) and C adjacent-literal
concatenation around `#ifdef` inside `fprintf` (jq) — both fixed and locked
by tests. 84 new tests (795 total).

## 3.1.0 - 2026-09-14

Delegate mode for the MCP server. A host agent that does its own review
reasoning can now borrow the analyzer's deterministic half — which files
count, which rules apply, what those rules deliberately ignore — without the
analyzer ever calling a model, running git, or reading source text. The
split follows the design Alibaba published with open-code-review
(deterministic file selection and rule matching; agent judgment on top).

Analysis output is unchanged: ruleset 2.24.0, scoring policy 2.1.0, report
schema 1.12.0, identical JSON and SARIF, identical exit codes.

### Added

- `RuleMetadata.not_when`: every one of the 68 built-in rules now carries the
  conditions under which its detector deliberately stays silent, or under
  which a reported finding should not be forwarded (test-path downgrade,
  literal blanking, density thresholds, allowlists, manifest ancestry).
  Written from the detector code, not from intent. Exposed by
  `explain_rule` and `rules_for_files`. `tests/test_mcp_server.py` locks
  68/68 coverage.
- MCP tool `preview`: the scan plan without a scan. Walks the tree with the
  same skip directories, include/exclude, gitignore, adapter ownership and
  size cap as discovery, never reads contents, and accounts for every
  source file as planned or excluded-with-reason, with a `coverage_rate`.
  A parity test asserts its planned set equals `iter_source_files`.
- MCP tool `rules_for_files`: for project-relative paths, the analyzer's
  selection verdict per file and the enabled rules (configured severity
  applied, disabled rules omitted), grouped by identical rule set so shared
  rules appear once. Hostile paths (absolute, `..`, URL scheme, drive
  letter, NUL) are rejected as tool errors.
- MCP tool `diff_to_manifest`: pure-Python unified-diff parser producing
  the changed-lines manifest (schema 1.0.0). Post-change line numbers;
  pure deletions anchored to the following line (`include_deletions`);
  new, deleted, renamed, binary and git-C-quoted paths handled; hunk counts
  drive parsing so content lines beginning `+++`/`---` are never mistaken
  for headers. Output is validated by the same code that validates
  manifests on disk, so it is accepted by construction. Verified against a
  real 771-line diff with an independent `git diff -U0` oracle: 0 uncovered.
- `changed_lines.parse_changed_lines(payload)`: the manifest validator
  split from file loading so producers and consumers share it.
- `docs/AACR_BENCH.md`: feasibility of Alibaba's AACR-Bench (Apache-2.0,
  196 PRs, 1,506 annotations) as an external calibration corpus; a keyword
  pass puts ~17% of annotations within reach of deterministic rules.

### Changed

- The MCP `timeout_seconds` error now says the scan is all-or-nothing and
  points to `preview` and `max_files` for bounding the tree.

### Not changed, on purpose

- Per-glob rule policies (`rules."PY-MAINT-003"` under `tests/**` only) and
  a wall-clock scan deadline with partial results are recorded in
  `docs/ROADMAP.md`, not shipped: both need scanner-level changes and
  deserve their own release.

## 3.0.0 - 2026-09-13

The stdlib core (ADR 004, ROADMAP item 12 Phase 2). **No runtime
dependencies.** The CLI is `argparse`, text rendering is
`cqa_analyzer/text_render.py`, and the optional `[deep]` extra is the only
third-party code the package can load. A pure-stdlib core has nothing left
to rot; that is the whole reason for the major version.

Analysis output is unchanged: ruleset 2.24.0, scoring policy 2.1.0, report
schema 1.12.0, identical JSON and SARIF, identical exit codes.

### Removed

- `click` and `rich` as dependencies. `pip install cqa-analyzer` installs
  one package.

### Changed

- CLI parsing on `argparse`. Every flag, short option, default and exit code
  is the same as 2.x (`tests/test_stdlib_core.py` locks the surface). Usage
  errors still exit 2 with the same messages (`--new-findings-only requires
  --baseline`, `Unknown output format …`, `Invalid value: …`); fatal errors
  still exit 1 with `Error: <message>` on stderr.
- Text output is plain and deterministic everywhere — terminal, pipe, CI
  log, test — with no colour codes and no terminal-width wrapping. Panels
  and tables use light box-drawing characters; inline style tags are
  stripped; user-controlled text is escaped exactly as before. Whole lines
  of the text-authority golden are unchanged.
- `--version` prints `code-quality-analyzer, version 3.0.0` (same shape).
- Package metadata: a test proves a fresh interpreter importing the CLI and
  the MCP server loads nothing outside `sys.stdlib_module_names`.

### Migration

- Nothing to change for CLI users, CI, the GitHub Action or the MCP server.
- Test suites that drove the CLI through `click.testing.CliRunner` can use
  `tests/clirunner.py`, a stdlib stand-in with the same `Result` shape
  (`exit_code`, `output`, `stdout`, `stderr`, `exception`). This suite
  changed one import line in 18 files and no assertions.
- Colour on interactive terminals is gone by design. If demand appears it
  returns as a reporter plugin, never as a dependency of the core.

### Tests

- `tests/test_stdlib_core.py` (9): zero declared dependencies, no
  third-party imports in a fresh interpreter, the full 2.x flag surface,
  exit-code and message shapes, and the renderer (tag stripping, rich-
  compatible `escape`, deterministic panels and tables, nested capture).
  656 total.

## 2.45.0 - 2026-09-13

Positioning and longevity release (ADR 004). No analysis output changes:
ruleset 2.24.0, scoring policy 2.1.0 and schema 1.12.0 are unchanged.

### Added

- **MCP server for coding agents.** `cqa-mcp` (also
  `python -m cqa_analyzer.mcp_server`) serves the analyzer over the Model
  Context Protocol stdio transport with four tools: `gate` (pass/fail,
  reason, exit code, flat findings with remediation, score, configuration
  fingerprint), `scan` (the full JSON report verbatim), `explain_rule` and
  `list_rules`. Stdlib only — no SDK dependency. A transport, not a second
  analysis path: `scan` and `gate` run the installed CLI with
  `--output-format json --offline`, so an agent sees byte-for-byte what CI
  sees. README section "For coding agents (MCP)".
- **Canary workflow** (`.github/workflows/canary.yml`), monthly: newest
  compatible runtime dependencies on Python 3.11 and 3.14, newest
  tree-sitter grammars with the `[deep]` bounds deliberately ignored, and
  the next Python pre-release. Failure opens or refreshes one `canary`
  issue so ecosystem drift is learned before a user reports it.
- ADR 004 (`docs/adr/004-positioning-and-longevity.md`): the judgment /
  verification distinction, why deterministic offline gates gain value as
  models improve, the repositioning debate, and the decisions below.
  ROADMAP item 12: the seven-year plan and the compatibility promise.

### Changed

- Runtime dependencies are compatible ranges, not exact pins:
  `click>=8.3.3,<9` (floor is the PYSEC-2026-2132 fix), `rich>=13,<16`.
  Exact pins in a tool installed into a project's own environment
  guarantee resolver conflicts. Dev and CI pins are unchanged.
- The architecture score is retained as a reproducible pattern inventory
  and frozen at 62 IDs; the README leads with the gate and the agent
  workflow. `docs/MAINTENANCE.md` gains the canary as the response
  mechanism for dependency, grammar and interpreter drift.
- README sweep: catalog headings 31 DSA / 31 design with the six 2.44.0 IDs
  listed; Rust is no longer described as a pilot; `[deep]` names Rust.

### Deferred, by decision

- Stdlib core (argparse instead of click, `rich` as an optional `[pretty]`
  extra) is scheduled as 3.0 with a deprecation path, not bundled here.

### Tests

- `tests/test_mcp_server.py` (16): protocol negotiation, notifications,
  JSON-RPC errors, newline-delimited transport, each tool, the CLI-parity
  guarantee, and the option mapping. 647 total.

## 2.44.0 - 2026-09-12

Scoring policy **2.1.0** (ADR 003). Two reviews found the 56-pattern catalog
blind to the coordination-and-safety mechanisms that lead the maintainer's own
backends (leases / `SKIP LOCKED`, expected-version writes, HMAC signing and
SSRF egress control, schedulers) and to several chapters of labuladong's
algorithm framework. Scores are not comparable with policy 2.0.0; reports
carry `scoring_policy_version`. Ruleset stays 2.24.0 (no rule changed),
schema 1.12.0.

### Added — catalog 56 → 62

- Design: `distributed_locking` (leases, fencing tokens, `SKIP LOCKED`,
  advisory locks, redlock), `optimistic_concurrency` (expected-version
  writes, version conflicts, row versions), `security_hardening`
  (SSRF/egress control, HMAC signing and verification, constant-time
  compares, replay windows), `scheduling` (cron, periodic and background
  jobs; two signals required).
- DSA: `ring_buffer` (circular buffers; `deque(maxlen=)` needs a ring
  anchor), `randomized_sampling` (weighted choice, reservoir sampling,
  Fisher-Yates, alias tables; plain `random()` is not evidence).
- Specs live once in `production_patterns.py` and are inherited by all eight
  language catalogs, so the fairness gate holds by construction; Python and
  Rust add library imports (redis.lock/redlock/etcd3, apscheduler/celery
  beat/croniter, `rand::distributions::WeightedIndex`, tokio-cron-scheduler…).
- `SHARED_ANCHOR_EXTENSIONS` / `extend_shared_anchors`: labuladong
  vocabulary added to eight existing DSA IDs — monotonic queue, difference
  array, two-heap median, ordered maps (TreeMap, SortedDict, BTreeMap, skip
  list, red-black, AVL), Floyd-Warshall/SPFA, bipartite and cycle checks,
  flood fill, sweep line / meeting rooms, Rabin-Karp / rolling hash / KMP.

### Changed

- `MATURITY_PATTERN_TARGET` 28 → 31 (half the vocabulary, as ADR 002 set
  it). Curves unchanged: the new patterns are rarer than the 2.0.0
  additions, so added weight lifts only projects that have them.

### Calibration (24 projects, full rerun)

- 17 scores moved, range −0.1 … +0.5, median +0.1; the three −0.1 moves are
  the maturity target alone. Rank order within each domain unchanged.
- Four anchors removed after tracing hits to source: HTTP constant tables
  (`IF_MATCH`, `PRECONDITION_FAILED`, `CONTENT_SECURITY_POLICY` on javalin),
  generic allow/deny lists (fzf keybindings), bare `import secrets` (wallet
  load script), atomic `CompareAndSwap` (HUMM circuit breaker).
- Maintainer repos, which motivated the design IDs: fastapi-microservices-
  platform 8.1 → 8.6, cloudscale 7.3 → 8.0, HUMM 7.4 → 7.5, wallet 6.0.

### Tests

- `tests/test_catalog_policy_2_1.py` (22): every new ID and every extension
  anchor reachable in all eight catalogs, one recognition and one refusal
  per new ID, one recognition per labuladong anchor; golden fixture and
  policy pins updated. 631 total.

## 2.43.0 - 2026-09-12

Rust is a full language. The 2.42.0 pilot was gated on `tree-sitter-rust`
on the argument that a Rust project without duplication and complexity
would be scored on fewer dimensions; that argument applies equally to Go
and C/C++, which have always shipped in the default install with
`available: false` for the deep metrics. The gate is removed and the rule
catalog is brought to parity with the other seven languages. No weight or
curve changed; scoring policy stays 2.0.0, schema 1.12.0. Ruleset 2.24.0.
68 rules.

### Changed

- Rust registers in the default install (`register_rust_plugins` in
  `plugins.py`); `RS-DUP-001`/`RS-MAINT-001/002` self-report availability
  like Go's and C/C++'s. Adapter and rule pack are 1.0.0.
- Rust import anchors match whole `::` segments (`_RustFileSignals`): the
  shared substring test let `hyper` match ripgrep's local `hyperlink`
  module and `cached` match `…::cached_…`.
- Rust catalog: universal syntax removed as evidence (`dyn`, `impl From<`,
  `new`, `from`, `default`, `as_ref`, `into_inner`, `state`, `span`,
  `counter`, `starts_with`, bare `fn union(`, `capacity`, `.chunks(`);
  `repository_pattern` needs two anchors. ripgrep 8.6 → 6.8 (16 phantom
  patterns), redis-rs 9.3 → 8.7, axum 9.0 → 8.6.

### Added

- `RS-COR-002` SQL assembled with `format!`/`write!`/`writeln!` or
  `"…".to_string() + &x`. The shared detector now steps over Rust's
  `r#`/`b`/`br#` literal prefixes and takes a per-language `concat_right`.
- `RS-COR-003` blocking call in `async fn` — `thread::sleep`, `std::fs::*`,
  `.block_on`, `TcpStream::connect`, `reqwest::blocking`. Closure bodies are
  excluded (`spawn_blocking(|| …)` is the fix); a file importing
  `tokio::fs`/`async_std::fs`/`async_fs`/`smol::fs` keeps its unqualified
  `fs::` calls.
- `RS-COR-004` crate-wide `#![allow(dead_code | unused | unused_imports |
  unused_variables | warnings | clippy::all)]` without `reason = "…"`.
- Calibration corpus: Rust rows in all three domains (redis-rs, axum,
  ripgrep); `docs/calibration-latest.json` now holds 24 rows;
  `docs/CALIBRATION.md` records the fairness alarm the first run raised and
  the two defects it exposed.
- README: Rust pilot section; language lists say eight.

### Tests

- `tests/test_rust.py` 19 (SQL, blocking-in-async with closure and
  `tokio::fs` cases, crate-wide allow, deep providers unavailable without
  the grammar); `signal_languages()` is a fixed eight-language list;
  609 total.

## 2.42.0 - 2026-09-12

Rust pilot (experimental), gated on the `[deep]` extra. Decision recorded as
roadmap item 10: without duplication and complexity a Rust project would be
scored on fewer dimensions than every other language, so the whole pilot
registers only when `tree-sitter-rust` is installed. A plain install neither
discovers `.rs` files nor mentions Rust. No weight or curve changed; scoring
policy stays 2.0.0, report schema 1.12.0. Ruleset 2.23.0.

### Added

- `languages/rust.py`: lexer (nested block comments, `r#"…"#` raw and `b"…"`
  byte strings, char literals vs lifetimes, `r#ident` raw identifiers),
  `use`/`extern crate` roots as imports, bounded identifiers, portable cache
  codec.
- `RS-COR-001` `.unwrap()` density outside test code (`#[cfg(test)]` blocks,
  `#[test]`/`#[tokio::test]`/`#[rstest]` functions, `tests/`, `benches/`,
  `examples/` excluded; `.expect("why")` not counted).
- `RS-PKG-001` undeclared crate against the nearest `Cargo.toml` chain
  (all dependency tables, `[workspace.dependencies]`, `package =` renames,
  separator-insensitive names) and `RS-PKG-002` unreadable manifest.
- `rust_patterns.py`: full 56-ID catalog anchored on std collections
  (`BinaryHeap`, `VecDeque`, `BTreeMap` …) and the crate ecosystem (tokio,
  serde, sqlx, tracing, axum …); fairness-gated like every other language.
- `RS-DUP-001`, `RS-MAINT-001`, `RS-MAINT-002` through `RUST_SPEC` in the
  deep engine; `_ =>` is the default arm, closures are their own scope.
- `pyproject` `[deep]` extra adds `tree-sitter-rust>=0.23,<0.25`;
  `deep.availability()` reports it; CI's `deep-test` job runs
  `tests/test_rust.py` and fails on unexpected skips.

### Calibration (axum, ripgrep, sqlx — 866 files, 0 lexer failures, 8,843 functions)

- `use` paths are read from *blanked* text: ripgrep embeds
  `extern crate snap;` and prose beginning "use the …" inside string
  literals, which became phantom crates before the fix.
- Crate names are compared with `-`/`_` removed: sqlx declares `md-5` and
  imports `md5::Md5`.
- `mod r#type;` (raw identifier) was lexed as a raw-string opener.
- `Vec::dedup` no longer claims the `idempotency` pattern in Rust.
- Remaining `RS-PKG-001` on sqlx (`sqlx_rt` in a `#![allow(dead_code)]`
  file) verified as a genuine dead import.

### Tests

- `tests/test_rust.py` (14; one runs only *without* the grammar);
  `signal_languages()` conftest helper for the gated adapter list; 606 total.

## 2.41.0 - 2026-09-12

Parity release. Before this, "seven languages" meant Python's 18 rules plus
one empty-catch rule in each other language. A Stack Overflow review of the
most-voted questions per language tag (2025 survey: JavaScript 66 %, SQL
58.6 %, Python 57.9 %, …) showed the same defect classes Python already
covers are the top concerns elsewhere; this release adds 20 rules (39 → 59)
so every language has correctness rules anchored to its own idioms. No
weight or curve changed; scoring policy stays 2.0.0, report schema 1.12.0.
Ruleset 2.22.0. All 12 probed calibration scores are unchanged to the
decimal — findings are reported, never scored.

### Added — dynamic SQL, every language

- `PY-COR-007`, `GO-COR-002`, `TS-COR-002`, `JAVA-COR-002`, `KT-COR-002`,
  `CS-COR-002`, `C-COR-002`: a SQL statement assembled with interpolation,
  `+` concatenation or a formatting call. One classifier
  (`cqa_analyzer/sql_text.py`) decides "is this SQL" for all seven languages
  — statement and clause keywords must share case, so prose such as
  `"Select an item from the list"` is rejected. Python uses the AST; the
  regex languages read literals through the blanked text via
  `languages/_sql.py`, which honours multi-line literals, triple-quoted
  text blocks and C#'s `$`/`@` prefixes. Driver parameters, literal-only
  concatenation and numeric constants never fire. Precision on the
  calibration corpus: 0 findings across 11 non-SQL repositories; 19 in
  drogon's ORM, all genuine.

### Added — parity with the Python catalog

- `JAVA-COR-003`, `KT-COR-003`, `CS-COR-003`, `C-COR-003`: broad exception
  handler (PY-COR-002's counterpart). Java/Kotlin: `Exception`, `Throwable`,
  `RuntimeException`, `Error`, including multi-catch; C#: `Exception`,
  `System.Exception`, bare `catch` (exception filters exempt); C++:
  `catch (...)`. A handler that rethrows is a `note`.
- `CS-COR-004`, `KT-COR-004`, `TS-COR-003`: blocking call in an
  asynchronous body (PY-COR-005's counterpart) — `.Result`/`.Wait()`/
  `GetAwaiter().GetResult()` in `async`; `runBlocking`/`Thread.sleep` in
  `suspend fun` (expression bodies included); `*Sync` I/O in `async`
  functions. Nested lambdas are not attributed to the enclosing declaration.
- `TS-COR-004`: `@ts-ignore` / `@ts-expect-error` / `@ts-nocheck` without a
  reason.
- `TS-COR-005`, `KT-COR-005`: non-null assertion density (`!` / `!!`), one
  finding per file above four; `note` in test paths.
- `GO-COR-003`: unchecked single-value type assertion (`note` in
  `_test.go`); `GO-COR-004`: `defer` directly inside a loop.
- `C-COR-004`: file-scope `using namespace` in a header.

### Changed

- Rule-pack `ruleset_version`: python 2.14.0, go 2.6.0, java/kotlin/csharp/
  typescript/c_cpp 1.1.0.
- New shared helpers `languages/_parity.py` (`block_end`,
  `strip_nested_blocks`, `broad_catch_findings`,
  `blocking_in_async_findings`, `non_null_density_findings`,
  `is_test_path`, `downgrade_in_tests`).

### Calibration notes (precision fixes made before release)

- C# `.Result` requires a call-shaped or `*task*` receiver: StackExchange.Redis
  exposed `msg.Result` as a plain struct property (56 → 26 findings; the
  remainder are guarded-but-real `task.Result` reads).
- Unchecked Go assertions and `!`/`!!` density are graded `note` in test
  files: 167 of go-redis's 209 assertions and most of ktor's and nest's
  density were in tests.

### Tests

- `tests/test_sql_rules.py` (32) and `tests/test_parity_rules.py` (18);
  existing empty-catch fixtures that catch `Exception` are scoped to
  `*-COR-001` because the broad-catch rules now also fire on them, exactly
  as PY-COR-002 and PY-COR-003 both fire on `except Exception: pass`.

## 2.40.0 - 2026-09-10

Actionability release, found by dogfooding on a 391-file Python service
where one file failed to parse: the report said `parse_failures` but never
said *which* file. No rule, weight or curve changed; scoring policy stays
2.0.0, ruleset 2.21.0, report schema 1.12.0 (`scan_health` is an open
object, so the new field is additive).

### Added

- `scan_health.unparsed_examples`: up to five project-relative paths of files
  that were read but could not be parsed (`unparsed_files` remains the exact
  count). Paths honour `--redact-paths` and are tokenized under
  `--anonymize`, exactly like `skipped_examples`.
- `-v` lists the same paths under the "could not be parsed" warning and adds
  an "... and N more (see unparsed_files in the JSON report)" line when the
  bound is hit.

### Tests

- Scanner: examples are named, bounded (`UNPARSED_EXAMPLE_LIMIT`),
  deterministic, and redaction-aware. CLI: JSON and verbose text name the
  file, the overflow line appears only when needed, and the anonymized
  report never leaks the file name.

## 2.39.0 - 2026-09-10

Second staff-review release. Every finding from the round-2 review of
2.38.1 is addressed. No weight or curve changed; scoring policy stays
2.0.0.

### Security

- **CI gates can be pinned outside the tree being gated.** New
  `--config PATH` (use this file, ignore the repository's own
  `.code-quality.toml`), `--no-project-config` (defaults only), and
  `--expect-config-fingerprint SHA256` (exit **6** before analysis if the
  effective configuration differs). Previously a pull request could
  disable a rule or exclude a path and pass `--fail-on`.
- **Text reporter no longer crashes on markup in paths or names.** A file
  named `arr[/i].py` raised Rich's `MarkupError`; source-derived text is
  now escaped and C0 control characters stripped.
- **Total read budget** (512 MB, `truncated_reasons: ["byte_budget"]`)
  bounds memory against trees that would otherwise OOM the scanner.
- **`[deep]` tree cache is bounded** (2,000 files; larger languages
  re-parse) and cleared by the scanner when its providers finish.
- **gitignore character-class fuzzing** found that a body like `[s-:]`
  made `re.compile` raise; class bodies are now rendered safely.

### Fixed — regressions from 2.37.0

- TypeScript: `return'x'`, `case'a':`, `typeof'a'` (keyword-glued
  strings, common in minified code) are strings again; the JSX-apostrophe
  rule applies only to non-keyword identifiers.
- `[deep]` cyclomatic complexity no longer enters nested function
  literals or lambdas — the same scope as `PY-MAINT-001` and as cognitive
  complexity. (Deliberate deviation from gocyclo; parity wins.)
- `architecture_signal_scope.by_language` lists every scanned language,
  including ones with files but no signals.
- Skip-list pruning is accounted for (`pruned_directories`,
  `pruned_examples`), and `[analysis] keep_directories` opts first-party
  `external/`-style directories back in.

### Fixed — language logic

- Python: a commented `except: pass` is a documented swallow and reports
  `PY-COR-003` at `note`, matching the other five languages.
- Gradle: version-catalog aliases written as TOML dotted keys
  (`groovy.core = …`) flatten to `groovy-core`.
- CMake: `target_link_libraries(x ${VAR})` marks the manifest chain as
  unknowable (`variable_bound_links`) and suppresses `C-PKG-001`.
- gitignore: `[abc]`, `[a-z]`, `[!x]` character classes match like git.

### Added

- Release gate: the newest dated CHANGELOG heading must equal
  `__version__`.
- Fuzzing of the manifest parsers (Gradle regexes, catalog flattening,
  CMake tokenizer, glob translator).

### Changed

- Ruleset 2.20.0 → 2.21.0 (severity semantics of `PY-COR-003`; scope of
  `GO-MAINT-001`/`C-MAINT-001`).

## 2.38.1 - 2026-09-10

### Fixed

- README **Upgrade** section: the pinned-version example had gone stale
  one release after it was written. `docs/RELEASING.md` step 2 now names
  the bump, and `tests/test_release_metadata.py` fails when any README
  `cqa-analyzer==X.Y.Z` pin differs from `__version__` (lines marked
  "last release", such as the final Python 3.10 pin, are exempt).

No analyzer, rule, or scoring change.

## 2.38.0 - 2026-09-10

### Added

- **Cognitive complexity for Go and C/C++** (`GO-MAINT-002`,
  `C-MAINT-002`, `[deep]` extra), computed by exactly `PY-MAINT-002`'s
  rules on tree-sitter nodes: branches add `1 + nesting` with bodies one
  level deeper (so `else if` costs one more), switches add once with
  cases deeper, a same-operator boolean chain counts once, function
  literals and lambdas are not entered. Shared limit 15. The complexity
  payload gains `average_cognitive`, `over_cognitive_limit`,
  `cognitive_limit`, and per-function `cognitive`.
- README **Upgrade** section: pipx and pip upgrade commands, pinning a
  version, and what happens to caches and baselines across releases.

### Changed

- Ruleset 2.19.0 → 2.20.0 (two rules).

### Fixed

- The remaining quadratic term in C/Java/C# identifier extraction: even
  with possessive quantifiers, `finditer` retried the qualified-chain
  regexes from every word boundary inside `a::a::a::…`, each attempt
  re-consuming the rest of the chain (3–4 s on CI runners for a 45 KB
  line). Chain regexes now attempt only at a chain start; the
  pathological case takes 0.02 s, and the fuzz test asserts linear
  scaling (doubling input must not quadruple time) instead of wall-clock.

## 2.37.0 - 2026-09-10

Staff-level review release: every finding from the 2.36.0 review
(security, per-language lexer correctness, rule logic, scoring, CI) is
addressed here. No weight or curve changed; scoring policy stays 2.0.0.

### Fixed — lexers (each was making files silently non-authoritative)

- **TypeScript/TSX**: JSX text containing an apostrophe (`<p>Don't have
  an account?</p>`) opened a string and marked the file incomplete —
  the highest-impact bug in the review, affecting most React apps with
  English copy. An apostrophe glued to an identifier character is now
  code. Keyword-preceded regex literals after whitespace (`b in /re/`)
  are recognised (`last_word` no longer concatenates across spaces).
- **C/C++**: `case'a':` and C++17 `u8'a'` were read as C++14 digit
  separators because `e`/`8` and `a` are hex digits; a separator must
  now belong to a token that starts with a decimal digit.
- **ReDoS (found by the new fuzz suite)**: identifier extraction took
  42 s on 200 KB of adversarial C, and 4–5 s on a 45 KB dotted chain in
  Java and C#. All affected regexes use possessive quantifiers (Python
  3.11+); worst case is now 0.08 s / 0.3 s.

### Fixed — rules and manifests

- **Gradle version catalogs** (`implementation(libs.guava)`) and
  `platform()`/`enforcedPlatform()` BOMs now declare dependencies for
  `JAVA-PKG-001`/`KT-PKG-001`; catalogs are resolved from
  `gradle/*.versions.toml` (libraries and bundles). Unresolvable
  accessors suppress drift claims for that chain (`unresolved_catalog_refs`).
- **`C-PKG-001`** matched CMake tokens as substrings of the whole file:
  `"z"` made zlib undetectable, and a URL in a comment "declared" curl.
  Tokens are now whole words of ≥ 3 characters with comments removed.
- **Documented empty catches** (`catch (e) { /* best effort */ }`) are
  reported at `note` severity across all five regex languages, via one
  shared `empty_catch_finding` helper.
- Go `hash_map` dropped the generic `lookup`/`index` identifiers; text
  anchors respect word boundaries at their edges (`"lo, hi"` no longer
  matches `hello, hi`; `">> 1"` no longer matches `>> 10`).

### Fixed — `[deep]` extra

- A grammar/runtime **ABI mismatch** in `tree_sitter.Language()` crashed
  the scan; it now degrades to `available: false` with the reason.
- Generated Go/C# files (`// Code generated … DO NOT EDIT.`, `*.pb.go`,
  `*_generated.go`, `*.g.cs`, …) are skipped and counted; function names
  behind pointer/parenthesized declarators resolve; structure keys are
  SHA-256 digests instead of serialized bodies; each file is parsed once
  and shared by the duplication and complexity providers.

### Added

- `tests/test_lexer_fuzz.py`: seeded adversarial soup for all six lexers
  (length/newline preservation, blank-only-to-space, termination) plus
  linearity checks for identifier extraction.
- `architecture_signal_scope.by_language` (schema 1.12.0): per-language
  file counts and pattern lists for polyglot repositories; score unchanged.
- Discovery skips `vendor/`, `third_party/`, `external/`, `Pods/`,
  `.terraform/`, Bazel output directories, and CMake build directories.
- `docs/MAINTENANCE.md`: style-gate decision and documented analysis bounds.

### CI

- `deep-test` step runs with `pipefail`; pip is pinned like every other
  tool. README states what the PyPI attestation does and does not cover.

## 2.36.0 - 2026-09-10

### Added

- **Optional `[deep]` extra** (`pip install 'cqa-analyzer[deep]'`):
  tree-sitter depth for Go and C/C++, resolving roadmap item 3. Adds
  `GO-DUP-001`/`C-DUP-001` (cross-file duplicate functions with exactly
  `PY-DUP-001`'s thresholds, nesting rule, grouping, and reporting —
  the duplication analyzer is now language-neutral) and
  `GO-MAINT-001`/`C-MAINT-001` (cyclomatic complexity over the shared
  limit of 10; gocyclo's rule for Go). The default install stays pure
  Python; without the extra the providers report `available: false`
  with the install hint and never affect `authoritative`. Functions
  containing parse errors are excluded from duplication and counted
  (`functions_excluded_for_parse_errors`); `.h` files use the C grammar
  unless the blanked text shows C++ syntax. CI gains a `deep-test` job
  on Python 3.11 and 3.14 that fails if the deep tests skip.
- Calibration round 2 (`docs/CALIBRATION.md`): the most used CLI tool
  in each of the seven languages. Anchor depth does not order the
  languages; roadmap 5's depth question is settled.

### Fixed

- C `hash_map` never fired for C code (anchors were C++ STL names);
  hand-rolled hash tables (`find_bucket`, `hash_lookup`, uthash/khash)
  now count. TypeScript `testing` recognises Node's built-in
  `node:test`/`node:assert` runner, Bun, ava, uvu, and tap.

## 2.35.0 - 2026-09-10

### Added

- `docs/CALIBRATION.md` and `scripts/calibration_corpus.py`: round 1 of
  the cross-language fairness review (roadmap 5) — the same two domains
  (Redis client, web framework) in all seven languages, with pattern
  matrices and root causes for every non-authoritative result.
- `tests/test_fairness.py` locks catalog reach (every language can fire
  every one of the 56 IDs) and the curve-ceiling invariant.
- TypeScript/JavaScript: regular-expression literals are now lexed
  (previous-significant-token rule) and blanked, closing the documented
  minified-bundle bound. Go: `hash_map` anchored on map literal shapes.
  TypeScript: `segment_tree`, `fenwick_tree`, `minimum_spanning_tree`.

### Fixed

- Kotlin lexer: backtick identifiers containing apostrophes
  (``fun `can't …`()``) opened a char literal (javalin: 15 files
  non-authoritative); Kotlin 2.2 multi-dollar interpolation `$$"""`
  treated a literal `${` as a template (ktor). Trailing-lambda calls
  (`items.sortedBy { }`) are now captured as identifiers.
- Calibration effect: javalin 6.7 → 7.1, gin 5.2 → 5.6, 14/14 corpus
  projects authoritative; no project moved down. No weight or curve
  changed (scoring policy remains 2.0.0).

## 2.34.0 - 2026-09-10

### Added

- **C/C++ pilot** (`.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`,
  `.hxx`), resolving roadmap item 8 as a bounded "C-family lite":
  preprocessor directives are blanked (macro bodies are never evidence)
  and `#include` paths become imports; lexer handles `\`-continued
  comments, encoding prefixes, C++11 raw strings, and C++14 digit
  separators; `C-COR-001` empty catch; `C-PKG-001` conservative
  third-party header drift against the governing `CMakeLists.txt`
  chain (medium confidence); full shared catalog scored with
  include-anchored specs. Seven signal-capable languages. Calibrated on
  drogon (7.9) and hiredis (4.1).

### Fixed

- Shared catalog precision: `lfu_cache` matched any identifier containing
  `lfu` — including `redisContextSSLFuncs` (found live in hiredis). The
  substring anchors are now `lfucache`/`lfu_cache`/`lfu_` with `lfu` as
  a whole identifier; applies to every language.

### Changed

- Ruleset 2.16.0 → 2.17.0 (two C rules). `architecture_signal_scope`
  lists `["c_cpp", "csharp", "go", "java", "kotlin", "python",
  "typescript"]`.

## 2.33.0 - 2026-09-10

### Added

- **Kotlin pilot** (`.kt`, `.kts`): shares the JVM ecosystem with Java,
  so it reuses the Maven/Gradle package provider (drift `KT-PKG-001`,
  invalid manifests `KT-PKG-002`) and extends the Java signal catalog
  with Kotlin idioms (`kotlinx.coroutines`, Ktor/http4k, Exposed/Room/
  Ktorm, Koin/Hilt, kotest/MockK, collection builders). Kotlin-specific
  lexer: nested block comments, `$name`/`${expr}` templates lexed as
  code holes, raw `"""` strings terminated by the last quote of a run
  (edge found live in ktor-samples), semicolon-free imports with `as`
  aliases; `KT-COR-001` empty catch. Calibrated on ktor-samples.
- Roadmap: C and C++ recorded as decision-gated (preprocessor defeats
  regex blanking; no manifest standard; design catalog mismatch) with
  the two admissible paths spelled out.

### Changed

- Ruleset 2.15.0 → 2.16.0 (three Kotlin rules). Six signal-capable
  languages; `architecture_signal_scope` lists
  `["csharp", "go", "java", "kotlin", "python", "typescript"]`.
- Java package provider rule IDs are now class attributes so JVM
  languages can share it; the shared `signal_observations` helper
  lives in `languages/_shared.py`.

## 2.32.0 - 2026-09-10

**Scoring policy 2.0.0 — catalog 2.0.** Scores are not comparable to
policy 1.0.0; see
`docs/adr/002-scoring-policy-2-production-systems-catalog.md`.

### Added

- 13 design patterns covering production-systems engineering and GoF:
  `resilience` (retries with backoff, circuit breakers, bulkheads),
  `rate_limiting`, `idempotency`, `event_sourcing_cqrs`,
  `dead_letter_outbox`, `observability` (tracing, metrics, health
  checks), `concurrency`, `pagination`, `strategy_pattern`,
  `observer_pattern`, `adapter_pattern`, `decorator_pattern`,
  `builder_pattern`.
- 5 DSA patterns: `bit_manipulation`, `prefix_sum`, `string_matching`,
  `consistent_hashing`, `lfu_cache`.
- All new patterns are recognised in Python, Go, TypeScript/JavaScript,
  Java, and C# through a shared `production_patterns.py` spec merged with
  each language's idiomatic libraries (tenacity/resilience4j/Polly/
  gobreaker/cockatiel, OpenTelemetry/Micrometer/prom-client, Axon/
  MediatR/NestJS CQRS, errgroup/`java.util.concurrent`/
  `System.Threading.Channels`, …). Pilot catalog parity is
  regression-locked.
- Python `database_orm` now recognises raw drivers: `sqlite3`,
  `psycopg`/`psycopg2`, `asyncpg`, `aiosqlite`, `pymongo`/`motor`,
  `databases`, `duckdb`, `aiomysql`/`pymysql`.

### Changed

- `SCORING_POLICY_VERSION` 1.0.0 → 2.0.0: DSA/design curve ceilings
  scaled ×1.2/×1.5 and the maturity breadth target raised 20 → 28 for
  the 56-pattern catalog (partial scaling; the new patterns are rarer
  than the originals). Re-derive `--fail-under` thresholds once.

## 2.31.1 - 2026-09-10

Precision patch from a staff-level review of the signal catalog.

### Fixed

- Go, TypeScript/JavaScript, Java, and C# `two_pointers` and `union_find`
  definitions used generic tokens (`left`, `right`, `find`, `union`,
  `parent`, `rank`) that fired on any binary-tree or DOM-shaped code.
  They now use the Python catalog's specific tokens (`left_pointer`,
  `tortoise_hare`, `find_root`, `union_by_rank`, …); a cross-language
  regression test asserts tree-shaped code fires no algorithmic pattern.
- Java `config_management` no longer counts the ubiquitous `value`
  identifier; C# `error_handling` anchors `try {` instead of the bare
  substring `try`.
- Java and C# adapters now capture typed field, local, and parameter
  names (`ILogger logger;`, `int[] findParent;`), closing a recall gap
  where declared-but-uncalled names were invisible to signals.

## 2.31.0 - 2026-09-09

### Added

- **Java pilot** (`.java`): no-toolchain adapter (comments, strings,
  char literals, and `"""` text blocks blanked; imports; bounded
  identifiers from declarations, annotations, generic uses, `new`
  targets, and calls; safe cache codec), `JAVA-COR-001` empty catch
  blocks, Java-idiom architecture signals through the shared catalog,
  and passive Maven/Gradle module intelligence: nested `pom.xml` /
  `build.gradle(.kts)` discovery, `JAVA-PKG-002` invalid manifests, and
  deliberately conservative `JAVA-PKG-001` drift limited to a curated
  set of almost-always-direct libraries (Maven/Gradle make transitive
  classes importable, so common starter-provided libraries are never
  flagged).
- **C#/.NET pilot** (`.cs`): no-toolchain adapter blanking regular,
  verbatim, interpolated (nested holes), and raw strings plus char
  literals; `using` directives (static/alias/global), declared
  namespaces, bounded identifiers; `CS-COR-001` empty catch blocks
  (including `when` filters); .NET-idiom architecture signals; and
  `.csproj` intelligence: nested project discovery, `CS-PKG-002` invalid
  project files, and `CS-PKG-001` drift matching `using` namespaces to
  `PackageReference`s by prefix in either direction while skipping
  `System.*`, shared-framework `Microsoft.*`, and self-declared
  namespaces.
- Shared `manifests.py`: bounded nested-manifest discovery and hardened
  XML parsing that rejects any document declaring a DOCTYPE or entities
  before parsing.
- Build-output directories `target`, `obj`, `.gradle`, `.mvn`, and
  `TestResults` are excluded from discovery.

### Changed

- Ruleset 2.14.0 → 2.15.0 (six new rules). The architecture signal
  score now aggregates five languages; `architecture_signal_scope`
  lists `["csharp", "go", "java", "python", "typescript"]`.

## 2.30.1 - 2026-09-09

Fixes from a staff-level review of the 2.29–2.30 changes.

### Fixed

- TypeScript/JavaScript blanker: template literals are now tracked
  through `${...}` interpolations with nesting, so a nested template's
  content can no longer leak into blanked code text and count as
  pattern evidence, and interpolations containing strings, braces, or
  further templates lex correctly. Unterminated interpolations mark the
  file incomplete.
- `requirements.txt` removed: it had drifted from `pyproject.toml`
  after the 3.11 floor. CI now audits runtime dependencies derived from
  the installed package metadata — one source of truth.
- The publish workflow now attaches the built sdist and wheel to the
  GitHub release, matching the artifacts uploaded to PyPI.
- `duplication.py` pins every added AST for the analyzer's lifetime,
  making the id()-based node grouping safe by construction rather than
  by caller convention.

### Added

- Dependabot configuration for pip and GitHub Actions (weekly).
- Roadmap: cross-language scoring fairness review (curves and maturity
  gate predate multi-language scoring).

## 2.30.0 - 2026-09-09

### Added

- `docs/MAINTENANCE.md`: the maintenance policy — what does not rot
  (pure-Python artifact, host-`ast` parsing, versioned contracts), what
  does (Python EOL, pattern relevance, pins, CI infrastructure), the
  yearly minimum cadence, and the Python version policy.

### Removed

- Python 3.10 support, ahead of its October 2026 end-of-life.
  `requires-python` is now `>=3.11`; the `tomli` conditional dependency
  is gone in favor of the standard-library `tomllib` everywhere.

## 2.29.0 - 2026-09-09

### Added

- `architecture_signal_scope` report field naming the signal-capable
  languages (currently `["python"]`) and whether the score applies to
  this analysis.
- Exit code 5: `--fail-under` on a not-applicable score exits distinctly
  instead of silently passing or failing.
- Bounded Go identifier extraction: `GoFacts.identifiers` captures
  declared func/type/var/const and short-declaration names plus selector
  call sites from blanked source, the prerequisite for Go architecture
  signals. Go adapter and cache codec 1.0.0 → 1.1.0 (old cache entries
  miss safely).
- Go architecture signals: a `go-architecture-signals` provider matches
  Go-idiom DSA and design pattern definitions (`container/heap`,
  `sort.Search`, corroborated BFS/DFS, `net/http`/gRPC API design,
  `database/sql`/GORM, message queues, `sync.Once` singletons, JWT/crypto
  auth, and more) against blanked source through the shared
  language-neutral matcher. Go pattern IDs reuse the shared scoring
  catalog, so Go and mixed projects now earn real architecture signal
  scores; Go-only projects are no longer reported as not applicable.
- TypeScript/JavaScript pilot: a bounded no-toolchain adapter for
  `.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/`.cjs` blanks comments, strings, and
  template literals (interpolations included), extracts bounded
  identifiers and import specifiers, emits `TS-COR-001` for empty catch
  blocks, and passively reads the root `package.json` to flag
  imported-but-undeclared dependencies (`TS-PKG-001`) and invalid
  manifests (`TS-PKG-002`). Workspace manifests skip drift analysis;
  node builtins, path aliases, and non-npm-name specifiers are never
  flagged. TS/JS architecture signals match ecosystem idioms
  (`new Map`/`new Set`, memoization, express/fastify/NestJS/tRPC API
  design, Prisma/TypeORM data access, redis/react-query caching,
  kafkajs/bullmq queues, jsonwebtoken/next-auth authentication,
  vitest/jest/playwright testing) through the shared scoring catalog,
  so TS/JS-only projects earn real scores and full-stack projects
  aggregate one score across Python, Go, and TS/JS.
  Ruleset 2.13.0 → 2.14.0.
- Nested `package.json` discovery: dependency-drift analysis covers
  manifests in subdirectories (bounded), associating each TS/JS file
  with its nearest enclosing manifest, unioning declared dependencies
  up the ancestor chain, skipping workspace or unreadable chains, and
  locating findings at each manifest's project-relative path.
  TypeScript package provider capability 1.0.0 → 1.1.0.
- Frontend build-output directories (`.next`, `.nuxt`, `.turbo`,
  `.svelte-kit`, `out`, `coverage`, `bower_components`, `.yarn`,
  `.pnpm-store`) are now excluded from discovery.

### Changed

- Projects with no successfully analyzed Python source now report the
  architecture signal score as **not applicable** (`null` in JSON,
  an explicit panel in text output) instead of a misleading 1.0 floor.
  Report schema 1.10.0 → 1.11.0 (score and `rating` are now nullable).

## 2.28.0 - 2026-09-08

### Added

- `PY-DUP-001` cross-file duplicate function implementation detection: a
  default-enabled `python-duplication` project provider compares
  docstring-stripped function bodies, parameter lists, and return annotations
  by exact AST structure. Renamed and re-decorated copies still report;
  trivial functions (fewer than three statements or forty AST nodes) and
  functions nested inside an already-reported duplicate do not. Findings
  flow through the standard severity policy, baseline, changed-line, SARIF,
  suppression, and privacy contracts. JSON reports expose aggregate group
  data under `project_analyses` (`python:duplication`).
- `--version` flag that prints the analyzer version and exits.

### Changed

- Ruleset version 2.12.0 → 2.13.0 (new rule `PY-DUP-001`).
- README restructured to lead with the privacy-first data boundary and to
  pin the published `v2.27.0` pre-commit tag.

## 2.27.0 - 2026-09-01

First public release. Earlier 2.x versions were development-only and were not
tagged or published.

### Added

- Python package intelligence and optional complexity project providers
- Bounded Go adapter and `GO-COR-001` ignored-error pilot rule
- Mixed Python/Go reports with language counts and adapter versions
- Language-neutral plugin contracts and deterministic extension registry
- Built-in Python adapter and normalized Python rule-pack plugin
- Fully anonymized text and JSON reports with opaque source-identity tokens
- Explicit offline enforcement that denies socket operations during analysis
- Privacy-state metadata in the JSON report contract
- Privacy-safe finding baselines and severity-based CI gates
- Passive Python package metadata and import-graph analysis
- Source-located actionable Python findings
- Versioned JSON report metadata
- Versioned analysis-authority schema, score-migration ADR, and golden contract fixtures
- Bounded `.code-quality.toml` source selection and per-rule policy
- Root `.gitignore`-aware inventory with deterministic negation handling
- Reason-required Python inline suppressions that never expose reason text
- Privacy-safe effective-configuration fingerprints in JSON reports
- High-confidence Python findings for broad handlers, swallowed exceptions, and unreachable statements
- Measured Python cyclomatic and cognitive complexity findings
- Python findings for long functions, excessive parameters, and boolean mode proliferation
- Conservative Python findings for blocking async calls and unmanaged local resources
- Literal `__all__` checks for missing module bindings and duplicate exports
- Bounded setuptools PEP 420 namespace discovery using shared parsed artifacts
- `PY-PKG-006` for missing literal static setuptools package-data targets
- Deterministic, privacy-bounded SARIF 2.1.0 output with a stable built-in rule catalog
- Bounded changed-line manifests with aggregate-only text, JSON, and SARIF selection metadata
- First-class serial offline pre-commit hook with advisory and gated adoption profiles
- Explicit deterministic content-hash caching for bounded Python and Go parse artifacts

### Changed

- Renamed the PyPI distribution to `cqa-analyzer` and the import package to
  `cqa_analyzer`; the `code-quality-analyzer` CLI name is unchanged.
- Analyzer version advanced to 2.27.0; report schema remains 1.10.0 and ruleset remains 2.12.0
- Scanner instances are explicitly single-use to prevent accumulated results.
- Optional complexity analysis now handles set and generator comprehensions,
  compares competing space allocations correctly, and requires stronger binary-search evidence.
- Reports now qualify authority with source-candidate, readable-file, and successful-analysis counts, completeness ratio, and stable reason codes
- `architecture_signal_score` replaces `rating` as the primary score name; `rating` remains a documented equal-valued 2.x compatibility alias
- Source candidates with zero successful analyses now exit 3 even without strict mode
- Built-in text, JSON, and SARIF reporters implement the versioned reporter contract and are selected dynamically through the plugin registry
- The CLI emits an immutable report envelope through negotiated reporters instead of directly serializing JSON
- Go imports now preserve default, explicit, blank, and dot-import semantics; `GO-COR-001` follows explicit aliases without trusting blank or dot imports
- A passive Go project provider now aggregates multi-file packages and local module import edges from shared facts and a bounded `go.mod` read
- JSON reports expose privacy-projected project-provider results and generic project-analysis health
- Optional Python complexity analysis now consumes the scanner's shared AST artifacts instead of discovering, reading, and parsing source again
- Plugins now declare a core API target; project providers and reporters are resolved through explicit versioned capability negotiation
- Python package and complexity analysis now resolve through cached project providers
- Reports now inventory registered language adapters and analyzed language counts
- Anonymized package intelligence exposes aggregate facts only
- Verbose anonymized reports replace source-derived signals and reasoning
- Reports use project-relative paths and omit semantic evidence from malformed source
- Strict mode covers truncation, package metadata, and requested complexity gaps
- Big-O output is explicitly experimental

### Security

- Project metadata, source, configuration, baseline, changed-line, and Go module
  reads use bounded descriptor-based regular-file checks with symlink rejection.
- GitHub Actions are pinned to reviewed immutable commit SHAs.
- Parse caches enforce aggregate entry and byte limits with deterministic pruning.

- Offline mode blocks connection and name-resolution socket entry points
- Baselines retain stable private identities without exposing them in reports
- Baselines store bounded SHA-256 fingerprints rather than source identifiers
- Changed-line manifests are strictly bounded and reports retain aggregate selection metadata only
- The published pre-commit hook enforces analyzer runtime `--offline` mode
- Parse cache entries use bounded typed JSON, restrictive permissions, and atomic replacement
- Skipped-file examples no longer expose absolute paths
