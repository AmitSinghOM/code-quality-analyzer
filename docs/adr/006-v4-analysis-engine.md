# ADR 006 (draft): A v4 analysis engine for agent-driven review

**Status:** Proposed. Steps 4.0 and 4.5 are implemented on branch `feat/v4.5-rules` and ship together as 4.5.0 (not yet published; 4.0.0 is never released on its own). Written 2026-12-08.

## Context

ADR 004 says the main user is now a coding agent (Claude Code, Codex) that
calls cqa in a loop. That user needs three things from a finding: that it is
true, where exactly it is, and what to do about it. On those terms 3.5 has
four weak spots, measured on mf-migrate (Go, 2,040 functions) on 2026-12-08:

1. **Lexical rules report false positives with full confidence.**
   `GO-COR-002` (`languages/go.py:326`) matched 153 `fmt.Sprintf` SQL
   templates. Most of them build the query from constant table names, so
   nothing untrusted reaches the query. The rule cannot tell, because it reads
   blanked text, not code. Lexical rules such as `GO-COR-001` also set
   `confidence="high"`, so an agent has no way to rank them below
   parser-based findings.
2. **The parse depth is uneven.** Python uses `ast`. Go, C/C++ and Rust get
   tree-sitter only for complexity and duplication. TS/JS, Java, Kotlin and C#
   have no complexity or duplication at all (ROADMAP table).
3. **Duplication finds exact matches only.** `deep/_structure_key` hashes a
   whole function's node-kind sequence. Two functions that differ by one added
   statement are not reported.
4. **There is no structure for an agent to navigate.** Archify's comparison
   showed the same complexity numbers as cqa, but Archify also gives 25,184
   resolved calls and a module graph. cqa reports findings without the
   surrounding code, so an agent has to read whole files to judge them.

### Evidence from four more repositories (2026-12-08)

cqa 3.5.0 with `[deep]`, `--offline --complexity`, each repository at its
latest commit. Every file was analysed; nothing was skipped or truncated.

| Repository | Main language | Files | Time | Findings |
|---|---|---|---|---|
| mf-rail | Go | 1,617 | 14 s | 617 |
| mf-transaction | Java | 1,530 | 8 s | 672 |
| news-graph | Python, TS | 295 | 5 s | 136 |
| mf-prism-ui | TS (pnpm monorepo) | 1,986 | 17 s | 142 |

Checked by hand:

- **`GO-COR-002` (SQL), mf-rail: 0 of 19 non-test findings are unsafe.**
  14 join `const` fragments (`withPlanISINs`, `activeVRStatusesFilter`,
  `nseLatestSnapshotSQL`). Two build a `$1,$2,…` placeholder list with
  `strings.Join` and pass the values as bind arguments. Constant propagation
  (§3) clears the first group; recognising placeholder lists clears the
  second.
- **`TS-PKG-001` (undeclared package), mf-prism-ui: 0 of 28 are real.**
  26 packages are declared in a workspace member's `package.json`
  (`apps/web`), but the rule reads only the root manifest and ignores
  `pnpm-workspace.yaml`. The other two (`dependencies`, `2-left-aligned`) are
  words inside string literals in `scripts/arch-check.mjs`, such as
  `"... import loadable from 'jotai/utils' ..."`, that the regex read as
  imports. A syntax tree removes both kinds.
- **`GO-COR-001` (discarded error), mf-rail: 55 of 107 are in `_test.go`
  files.** Some non-test findings cannot fail, such as
  `strconv.ParseFloat(strconv.Itoa(n), 64)`. Others are real:
  `status.go:404` sorts by `ParseInt(OrderNo)` and silently treats a bad
  order number as 0.
- **Findings in test code are not separated out.** 54 of 110 `GO-DUP-001`,
  all 10 `PY-DUP-001` and 17 of 26 `TS-COR-003` are in tests or scripts,
  where duplicated setup code and synchronous I/O are normal.
- **Syntax-only rules are accurate but noisy.** `JAVA-COR-003` (catching
  `Exception`) fired 655 times in mf-transaction; 367 of those catch, wrap
  and rethrow, and are already lowered to `note`. 85 of 86 `TS-COR-001`
  empty catches have an explanatory comment and are also `note`. These need
  ranking, not a new parser.
- **Confidence does not separate good findings from bad.** Every finding
  above, including the 28 package false positives, was labelled
  `confidence: "high"`.

This adds three items to the plan: workspace-aware package rules (pnpm,
npm and Yarn workspaces, Go workspaces, Maven/Gradle multi-module builds),
a default test-path policy that lowers `*-COR-001` and `*-DUP-*` in test
files using `test_paths.py` and ADR 005 path policies, and confidence
derived from `evidence` (§1).

The parser itself is not the gap. With `[deep]` installed, cqa matched
go/types-based Archify on every function's cyclomatic complexity. The gap is
what is built on top of the parse.

## Decision (proposed)

Keep every ADR 004 invariant: offline, deterministic, never run a toolchain,
Git or a model, stdlib-only core. v4 changes the analysis layer only.

### 1. One parse layer for every language

- Use tree-sitter for all eight languages through **one** dependency,
  `tree-sitter-language-pack`, instead of one grammar wheel per language.
  That removes most of the grammar-ABI churn ADR 004 lists as rot vector 1,
  and the monthly canary tests one pin instead of five.
- Keep stdlib `ast` for Python. It is exact and has no dependency.
- Keep the regex adapters as the zero-dependency fallback. Every finding
  gets a new field, `evidence: "lexical" | "syntax" | "dataflow"`, and
  lexical findings are capped at `confidence: "medium"`. An agent can then
  trust syntax and dataflow findings and check lexical ones itself.

### 2. Rules as tree-sitter queries, not code

Write rules as `.scm` tree-sitter query files with a short YAML header (ID,
severity, message, remediation), loaded from `cqa_analyzer/rules/<lang>/`.

- A query matches a code structure, so comments, strings and line breaks
  can no longer cause false positives.
- An agent can read, write and test a rule without knowing the Python
  internals. That makes the "models as contributors" path in ADR 004 real:
  a model drafts the `.scm` and its fixture, and a person reviews it.
- ast-grep (`ast-grep-py`) offers similar rules written as code patterns.
  It is easier to write but is one more compiled dependency, so it is the
  alternative, not the default.

### 3. Data flow inside one function

Build a small control-flow graph per function from the tree-sitter tree and
run two textbook passes on it: **reaching definitions** and **constant
propagation**. This stays inside one function. It is not the cross-file
taint tracking that ROADMAP §14 rules out.

That is enough to fix the rules with the most noise:

- `*-COR-002` SQL: report only when a value that is *not* a constant
  (a parameter, a field, a call result) reaches a query sink
  (`Query`, `Exec`, `QueryRow`, `cursor.execute`) through `+` or a format
  call. `fmt.Sprintf(q, tableName)`, where `tableName` is a `const`, is no
  longer reported.
- `*-COR-001` discarded errors: use a table of standard-library signatures
  that return an error, plus the function's own declared results, instead
  of a fixed list of call names.
- Resource leaks (opened, not closed on every path) become a real path
  check on the CFG instead of a line heuristic.

### 4. A cross-file symbol graph without a toolchain

- Build a definition/reference graph from tree-sitter "tags" queries
  (the format GitHub code navigation uses), with per-language scope rules
  (Go: package plus imports; Python: module plus imports). It is
  approximate and labelled as such.
- Optionally **read** a SCIP index if the repository already produces one in
  CI (`scip-go`, `scip-typescript`, `scip-java`, `scip-python`). Reading a
  file is allowed by the invariants; running the indexer is not. SCIP is
  protobuf, and a varint reader fits in about 200 lines of stdlib. With an
  index present, calls are type-resolved, the same depth Archify gets from
  go/types.

### 5. Near-miss duplication

Replace whole-function hashing with **winnowing** (Schleimer, Wilkerson and
Aiken, 2003, the MOSS algorithm) over normalised token streams: identifiers
and literals become placeholders, take k-gram hashes, keep the minimum
hash in each window. That finds copied code that has been edited
(type-2 and type-3 clones) across all eight languages, and stays
deterministic and linear in time.

### 6. Output built for agents

- **Exact location:** byte range and enclosing function for every finding,
  plus SARIF `fixes` with replacement text where the fix is mechanical.
- **A `context` MCP tool:** for one finding, return the smallest slice that
  lets an agent judge it (the function, the definitions it depends on, its
  direct callers) under a token budget the caller sets. The agent stops
  reading whole files.
- **A `repo_map` MCP tool:** rank symbols with PageRank over the symbol
  graph from §4 and return the top ones within a token budget. This is the
  method Aider uses for its repository map.
- **Change-aware metrics:** for a changed-line manifest, report each changed
  function's complexity before and after (`12 → 18`), not only whether it
  crosses a limit. Both sides are computed from the files the caller supplies,
  so cqa still never calls Git.
- **MCP structured output:** declare `outputSchema` and return
  `structuredContent` (MCP 2025-06-18), and ship the ROADMAP §13 deadline
  with partial results so a long scan returns something instead of being
  killed.

## Order of work

| Step | Work | Why this order |
|---|---|---|
| 4.0 | `evidence` field, lexical confidence cap, workspace-aware `TS-PKG-001`, test-path policy, file-local constant propagation for `*-COR-002`, speed work | Built on `feat/v4.0-evidence`; results below |
| 4.0.x | `tree-sitter-language-pack` in place of per-grammar wheels | Deferred: changes every grammar version at once, so it needs its own before/after complexity check |
| 4.5 | Project SQL sanitizers, numeric printf verbs, `[[custom_rules]]`, `--test-rules`, `SECRET-001` | Taken from the six-tool comparison below; done |
| 5.0 | CFG and reaching definitions (local variables built from sanitizers); rewrite `COR-001` | Removes the next false-positive group: 34 of mf-migrate's 42 remaining warnings |
| 4.2 | `.scm` rule format; move existing rules over one language at a time | Rules become data that agents can contribute |
| 4.3 | Winnowing duplication; complexity for TS, Java, Kotlin, C# | Closes the uneven-depth gap |
| 4.4 | Tags symbol graph, `context` and `repo_map` tools, optional SCIP reader | Gives agents navigation |

Each step must keep or raise per-rule precision on the 24-project corpus
(`docs/PRECISION.md`). For 4.1 the target is checked on mf-migrate: 153
`GO-COR-002` findings today, re-labelled by hand, with the new rule's
precision reported against that set.

## 4.0 results (branch `feat/v4.0-evidence`, 2026-12-08)

Same five repositories, 3.5.0 against the branch, `--offline --complexity`,
`[deep]` installed.

| Repository | Warnings | `confidence: high` | Scan time |
|---|---|---|---|
| mf-rail (Go) | 609 → 466 | 557 → 448 | 14 s → 8.0 s |
| mf-migrate (Go) | 657 → 545 | 504 → 476 | — → 3.4 s |
| mf-transaction (Java) | 299 → 299 | 672 → 10 | 8 s → 6.4 s |
| news-graph (Python, TS) | 133 → 123 | 135 → 133 | 5 s → 3.9 s |
| mf-prism-ui (TS) | 56 → 11 | 115 → 0 | 17 s → 13.8 s |

- `TS-PKG-001` in mf-prism-ui: 28 → 0. All 28 had been checked by hand as
  false.
- `GO-COR-002` warnings: mf-rail 35 → 3, mf-migrate 153 → 63. The 63 left
  in mf-migrate are 41 values passed through the project's own quoting
  helpers (`emit.Lit`, `dateLit`), 5 `%d` integers, 16 table or column
  names spliced from variables (for example `internal/extract/children.go:490`,
  worth review) and one `strings.Join` value list. The first group is what
  Semgrep calls a sanitizer; declaring them in `.code-quality.toml` is 4.1.
- Test-path grading moved 56 `GO-DUP-001`, 55 `GO-COR-001` and all 10
  `PY-DUP-001` findings to `note`; they stay in the report.
- Every `GO-MAINT-*` and `GO-DUP-001` finding is byte-identical to 3.5
  (443 on mf-rail).

### Borrowed from Semgrep

- **Constant propagation.** Semgrep folds constants before matching, so
  `"SELECT … " + TABLE` with a constant `TABLE` is not injection. 4.0 does
  this per file in `languages/_sql.py`: names declared with a
  compiler-checked `const` (Go, Kotlin `const val`, C#, Rust, C++
  `constexpr`) are constant outright; single-assignment bindings (Java
  `final`, Kotlin `val`, TS `const`, C `#define`) count when their
  initializer is literals and constants joined by `+`; anything inside a Go
  `const` initializer is constant whatever file its parts come from. Calls,
  indexing and mutable variables keep the finding.
- **Literal pre-filter.** Semgrep checks that a rule's required strings
  occur in a file before it runs the matcher. `signals.FileSignals.has_text`
  now runs a plain substring test before its boundary-checking regex, and
  `identifier_contains` searches one joined string instead of looping.
- **Matching in native code.** In the same spirit, the `[deep]` providers
  find functions with a tree-sitter query instead of walking every node in
  Python, and the Go lexer jumps between comments and strings with the regex
  engine. The new lexer is checked byte-for-byte against the old one on
  2,072 real files and random input (`tests/test_go_lexer_equivalence.py`).

Not taken yet: `pattern-inside` / `pattern-not-inside` scoping and
machine-applicable `fix:` edits (4.5 ships a text hint only).

## 4.5: what the six-tool comparison added (2026-12-08)

cqa was compared with Semgrep/Opengrep, ast-grep, CodeQL, SonarQube, Snyk
Code and Checkmarx One. Everything taken had to fit ADR 004: offline,
deterministic, stdlib-only, no toolchain.

| Taken | From | What shipped |
|---|---|---|
| Sanitizers | Semgrep `pattern-sanitizers` | `[sql] sanitizers` in `.code-quality.toml`; built-in Go `strconv` and Java `Integer/Long.toString`; numeric printf verbs are safe in Go, Java and C |
| Project rules | Semgrep/Opengrep YAML, ast-grep | `[[custom_rules]]`: regex over blanked code, `pattern_not`, path filters, literal pre-filter, `fix` hint; full baseline/SARIF/policy support |
| Rule tests | Semgrep `ruleid:` / `ok:` | `--test-rules` checks annotations for custom and built-in rules |
| Secrets | Snyk, SonarQube, GitHub | `SECRET-001`, issuer formats only; the value never reaches a report or baseline |

Not taken, and why: taint tracking and cross-file data flow (CodeQL,
Snyk; needs the 5.0 CFG first), dependency CVEs (needs a network database,
against ADR 004), dashboards and IDE plugins (a server or editor
integration, outside a CLI).

mf-migrate `GO-COR-002` warnings: 153 (3.5) -> 63 (4.0) -> 63 (4.5, no
config) -> 42 with `sanitizers = ["emit.Lit", "emit.Hex", "dateLit",
"tsLit", "schemeSnapshotLit"]`. Of the 42: 34 pass a local variable (for
example `avg := "NULL"; avg = v`) that only reaching definitions can
follow, 4 use explicit `%[n]` indexes, 4 concatenate table or column
variables (`internal/extract/children.go:490`). No `SECRET-001` finding on
any of the five repositories. Scan times are unchanged within noise.

## Compatibility

v4 is a major version because `evidence` changes how `confidence` is set
and the SQL rules report fewer findings. Rule IDs stay the same. The report
schema change is additive. Baselines from 3.x stay readable; findings that
v4 no longer reports drop out of them as fixed, and the CHANGELOG says so.

## Alternatives considered

- **Run the language's own type checker (go/types, tsc, javac).** This is
  what Archify does and gives the deepest results, but it breaks ROADMAP
  §9 (never execute a toolchain) and needs each toolchain installed.
  Reading an existing SCIP index gets most of the benefit without that.
- **CodeQL, Semgrep or Opengrep as the engine.** All are strong. CodeQL's
  licence does not allow general use on closed-source code without GitHub
  Advanced Security, and Semgrep's cross-function data flow is in the paid
  tier. Opengrep (the LGPL fork of Semgrep's engine) is the closest fit, but
  it is a native binary: bundling it would end the stdlib-only core. Any of
  them would make cqa a wrapper around another product; borrowing their
  methods does not.
- **A model at runtime.** Still rejected, for the reasons in ADR 004.
