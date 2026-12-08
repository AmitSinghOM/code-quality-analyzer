"""4.0: evidence labels, test-path grading, constant propagation, TS imports.

Each case comes from a false positive measured on a real repository on
2026-12-08 (ADR 006): SQL built from constants in a Go service, packages
declared in a pnpm workspace member, and import-like text inside a string.
"""

import json
from pathlib import Path

import pytest
from clirunner import CliRunner

from cqa_analyzer.__main__ import main
from cqa_analyzer.findings import Finding, Location
from cqa_analyzer.languages.go import GoLanguageAdapter, GoRulePack
from cqa_analyzer.languages.java import JavaLanguageAdapter, JavaRulePack
from cqa_analyzer.languages.typescript import TypeScriptLanguageAdapter, TypeScriptRulePack
from cqa_analyzer.protocols import SourceFile
from cqa_analyzer.rule_metadata import (
    EVIDENCE_KINDS,
    builtin_rule_ids,
    rule_metadata,
)
from cqa_analyzer.scanner import _apply_rule_evidence, _downgrade_in_tests


def _scan(root: Path) -> dict:
    result = CliRunner().invoke(main, [str(root), "-f", "json", "--offline"])
    assert result.exit_code in (0, 1), result.output
    return json.loads(result.output)


# ---- evidence ----------------------------------------------------------------


def test_every_builtin_rule_has_an_evidence_kind_and_lexical_is_never_high():
    for rule_id in builtin_rule_ids():
        meta = rule_metadata(rule_id)
        assert meta.evidence in EVIDENCE_KINDS, rule_id
        if meta.evidence == "lexical":
            assert meta.confidence != "high", rule_id


@pytest.mark.parametrize(
    ("rule_id", "evidence"),
    [
        ("PY-COR-002", "syntax"),
        ("GO-DUP-001", "syntax"),
        ("GO-MAINT-001", "syntax"),
        ("TS-PKG-002", "syntax"),
        ("GO-COR-002", "lexical"),
        ("TS-PKG-001", "lexical"),
        ("JAVA-COR-003", "lexical"),
    ],
)
def test_evidence_follows_how_the_detector_reads_code(rule_id, evidence):
    assert rule_metadata(rule_id).evidence == evidence


def _finding(rule_id: str, path: str, confidence: str = "high") -> Finding:
    return Finding(
        rule_id=rule_id,
        category="correctness",
        severity="warning",
        confidence=confidence,
        message="m",
        location=Location(path, 1, 1, identity_path=path),
        remediation="r",
    )


def test_scanner_stamps_evidence_and_caps_lexical_confidence():
    lexical = _apply_rule_evidence(_finding("JAVA-COR-003", "A.java"))
    assert (lexical.evidence, lexical.confidence) == ("lexical", "medium")
    syntax = _apply_rule_evidence(_finding("PY-COR-002", "a.py"))
    assert (syntax.evidence, syntax.confidence) == ("syntax", "high")
    plugin = _apply_rule_evidence(_finding("ACME-001", "a.py"))
    assert (plugin.evidence, plugin.confidence) == ("unspecified", "high")


def test_json_findings_carry_evidence(project):
    source = "def f():\n    try:\n        g()\n    except Exception:\n        pass\n"
    root = project({"m.py": source})
    findings = _scan(root)["findings"]
    assert findings and all(f["evidence"] == "syntax" for f in findings)


# ---- test paths --------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule_id", "path", "severity"),
    [
        ("GO-COR-001", "svc/reader_test.go", "note"),
        ("GO-DUP-001", "svc/reader_test.go", "note"),
        ("GO-COR-002", "svc/reader_test.go", "note"),
        ("TS-COR-003", "web/a.test.ts", "note"),
        ("GO-COR-001", "svc/reader.go", "warning"),
        # Families outside the list keep their warning in tests.
        ("GO-SEC-001", "svc/reader_test.go", "warning"),
        ("JAVA-COR-003", "src/test/java/ATest.java", "warning"),
    ],
)
def test_test_idiom_families_are_graded_note_in_tests(rule_id, path, severity):
    assert _downgrade_in_tests(_finding(rule_id, path)).severity == severity


def test_configured_severity_wins_over_the_test_path_grade(project):
    root = project(
        {
            "svc/a_test.go": (
                "package svc\nimport \"encoding/json\"\n"
                "func T() { b, _ := json.Marshal(1); _ = b }\n"
            ),
            ".code-quality.toml": '[rules."GO-COR-001"]\nseverity = "error"\n',
        }
    )
    found = [f for f in _scan(root)["findings"] if f["rule_id"] == "GO-COR-001"]
    assert [f["severity"] for f in found] == ["error"]


# ---- constant propagation (SQL) --------------------------------------------

GO_SOURCE = """package p
import "fmt"
const filter = `status IN ('ACT')`
const (
  base = `SELECT id FROM t`
  other string = "x"
)
func f(id string, db DB) {
  const withCTE = `WITH ` + OtherFileCTE + ``
  db.Query(`SELECT 1 FROM a WHERE ` + filter)                 // ok
  db.Query(withCTE + `SELECT a FROM b`)                     // ok
  db.Query(fmt.Sprintf("SELECT * FROM %s", base))           // ok
  db.Query(`SELECT * FROM a WHERE id = ` + id)              // BAD
  db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", id))  // BAD
  db.Query(`SELECT * FROM a WHERE x = ` + filter + id)      // BAD
  db.Query(`SELECT * FROM a WHERE x = ` + strings.Join(p, ",")) // BAD
}
const qClaims = `SELECT id FROM t WHERE actor = '` + other.LegacyActor + `'` // ok
var qMutable = `SELECT id FROM t WHERE actor = '` + other.LegacyActor + `'` // BAD
"""

JAVA_SOURCE = """class A {
  static final String TABLE = "orders";
  private static final String Q = "SELECT * FROM " + TABLE;
  void f(String id) {
    run("SELECT * FROM " + TABLE);          // ok
    run("SELECT * FROM " + Other.TABLE_NAME); // ok
    run("SELECT * FROM t WHERE id = " + id); // BAD
    run(String.format("SELECT * FROM %s", TABLE)); // ok
    run(String.format("SELECT * FROM t WHERE id=%s", id)); // BAD
    run("SELECT * FROM %s".formatted(TABLE)); // ok
  }
}
"""

TS_SOURCE = """const T = 'orders';
let m = 'x';
export function f(id: string) {
  q("SELECT * FROM " + T);   // ok
  q("SELECT * FROM t WHERE a = " + m); // BAD
  q("SELECT * FROM t WHERE id = " + id); // BAD
  q(`SELECT * FROM t WHERE id = ${id}`); // BAD
}
"""


@pytest.mark.parametrize(
    ("adapter", "pack", "name", "rule_id", "source"),
    [
        (GoLanguageAdapter, GoRulePack, "a.go", "GO-COR-002", GO_SOURCE),
        (JavaLanguageAdapter, JavaRulePack, "A.java", "JAVA-COR-002", JAVA_SOURCE),
        (TypeScriptLanguageAdapter, TypeScriptRulePack, "a.ts", "TS-COR-002", TS_SOURCE),
    ],
)
def test_sql_built_only_from_constants_is_not_reported(adapter, pack, name, rule_id, source):
    parsed = adapter().parse(SourceFile(Path(name), name, name, source))
    reported = {f.location.line for f in pack().evaluate(parsed) if f.rule_id == rule_id}
    expected = {i for i, line in enumerate(source.splitlines(), 1) if "// BAD" in line}
    assert reported == expected


# ---- TS package drift --------------------------------------------------------


def test_pnpm_workspace_root_skips_drift_for_member_packages(project):
    root = project(
        {
            "package.json": '{"name": "mono", "private": true}',
            "pnpm-workspace.yaml": 'packages:\n  - "apps/*"\n',
            "apps/web/package.json": '{"name": "web", "dependencies": {"preact-iso": "1"}}',
            "apps/web/src/a.ts": "import { Router } from 'preact-iso';\n",
            "scripts/check.mjs": "import x from 'jotai';\n",
        }
    )
    assert [f for f in _scan(root)["findings"] if f["rule_id"] == "TS-PKG-001"] == []


def test_import_text_inside_a_string_is_not_an_import(project):
    root = project(
        {
            "package.json": '{"name": "app", "dependencies": {}}',
            "src/check.ts": (
                "const RULE = \"never import loadable from 'jotai/utils'\";\n"
                "import real from 'left-pad';\n"
            ),
        }
    )
    messages = [f["message"] for f in _scan(root)["findings"] if f["rule_id"] == "TS-PKG-001"]
    assert len(messages) == 1 and "'left-pad'" in messages[0]
