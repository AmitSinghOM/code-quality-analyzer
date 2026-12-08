"""4.5: SQL sanitizers, numeric printf verbs, custom rules, SECRET-001.

Each feature is borrowed from a tool compared on 2026-12-08 (ADR 006):
Semgrep/Opengrep sanitizers, rule files and ``ruleid:``/``ok:`` tests,
ast-grep fix hints, and the issuer-format secret scanners in Snyk and
SonarQube.
"""

import json
from pathlib import Path

import pytest
from clirunner import CliRunner

from cqa_analyzer.__main__ import main
from cqa_analyzer.config import ConfigError, load_config
from cqa_analyzer.custom_rules import expectations
from cqa_analyzer.languages._sql import GO_SQL, PROJECT_SANITIZERS, dynamic_sql_offsets
from cqa_analyzer.languages.go import GoLanguageAdapter
from cqa_analyzer.protocols import SourceFile
from cqa_analyzer.secret_literals import secret_findings

# A syntactically valid AWS key ID that is not AWS's documented example.
FAKE_AWS = "AKIA" + "QWERTYUIOPASDFGH"


def _scan(root: Path, *extra: str) -> dict:
    result = CliRunner().invoke(main, [str(root), "-f", "json", "--offline", *extra])
    assert result.exit_code in (0, 1), result.output
    return json.loads(result.output)


def _go_sql_lines(source: str) -> set[int]:
    parsed = GoLanguageAdapter().parse(SourceFile(Path("a.go"), "a.go", "a.go", source))
    code = parsed.facts.code_text
    return {
        source.count("\n", 0, offset) + 1 for offset, _ in dynamic_sql_offsets(source, code, GO_SQL)
    }


# ---- SQL: sanitizers and numeric verbs --------------------------------------

GO_SANITIZED = """package p
func f(id string, n int) {
  q(fmt.Sprintf("SELECT * FROM t WHERE id=%d", n))
  q(fmt.Sprintf("SELECT * FROM t WHERE id=%s AND n=%d", id, n))
  q(fmt.Sprintf("SELECT * FROM t WHERE id=%v", id))
  q(`SELECT * FROM t WHERE n = ` + strconv.Itoa(n))
  q(`SELECT * FROM t WHERE d = ` + emit.Lit(id))
  q(fmt.Sprintf("SELECT * FROM t WHERE d=%s", dateLit(id)))
  q(`SELECT * FROM t WHERE d = ` + other(id))
}
"""


def test_numeric_verbs_and_builtin_converters_are_safe():
    assert _go_sql_lines(GO_SANITIZED) == {4, 5, 7, 8, 9}


def test_project_sanitizers_count_as_constants():
    token = PROJECT_SANITIZERS.set(frozenset({"emit.Lit", "dateLit"}))
    try:
        assert _go_sql_lines(GO_SANITIZED) == {4, 5, 9}
    finally:
        PROJECT_SANITIZERS.reset(token)


def test_sanitizers_from_config_reach_the_scan(project):
    root = project(
        {
            "a.go": GO_SANITIZED,
            ".code-quality.toml": '[sql]\nsanitizers = ["emit.Lit", "dateLit"]\n',
        }
    )
    lines = {f["location"]["line"] for f in _scan(root)["findings"] if f["rule_id"] == "GO-COR-002"}
    assert lines == {4, 5, 9}
    # The setting is scoped to the scan, not leaked into the process.
    assert PROJECT_SANITIZERS.get() == frozenset()


# ---- custom rules ------------------------------------------------------------

CUSTOM = """
[[custom_rules]]
id = "ACME-LOG-001"
languages = ["go"]
message = "Use the structured logger."
pattern = '\\bfmt\\.Println\\('
pattern_not = ['Println\\("debug']
contains = ["fmt.Println"]
exclude = ["**/gen/**"]
fix = "logger.Info(...)"
"""


def test_custom_rule_reports_code_matches_only(project):
    root = project(
        {
            ".code-quality.toml": CUSTOM,
            "a.go": (
                "package p\n"
                "func f() {\n"
                '  fmt.Println("x")\n'
                '  fmt.Println("debug x")\n'
                '  s := "fmt.Println(" // fmt.Println(\n'
                "  _ = s\n"
                "}\n"
            ),
            "gen/b.go": 'package gen\nfunc g() { fmt.Println("x") }\n',
        }
    )
    report = _scan(root)
    found = [f for f in report["findings"] if f["rule_id"] == "ACME-LOG-001"]
    assert [(f["location"]["path"], f["location"]["line"]) for f in found] == [("a.go", 3)]
    assert found[0]["evidence"] == "lexical" and found[0]["confidence"] == "medium"
    assert "Suggested fix: logger.Info(...)" in found[0]["message"]


def test_custom_rule_appears_in_sarif_and_fingerprint(project):
    root = project(
        {".code-quality.toml": CUSTOM, "a.go": 'package p\nfunc f() { fmt.Println("x") }\n'}
    )
    sarif = json.loads(CliRunner().invoke(main, [str(root), "-f", "sarif", "--offline"]).output)
    rules = {rule["id"]: rule for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["ACME-LOG-001"]["helpUri"].endswith("#custom-rules")
    plain = load_config(root, use_project_config=False).fingerprint
    assert load_config(root).fingerprint != plain


def test_custom_rule_policy_can_disable_it(project):
    root = project(
        {
            ".code-quality.toml": CUSTOM + '\n[rules."ACME-LOG-001"]\nenabled = false\n',
            "a.go": 'package p\nfunc f() { fmt.Println("x") }\n',
        }
    )
    assert not [f for f in _scan(root)["findings"] if f["rule_id"] == "ACME-LOG-001"]


@pytest.mark.parametrize(
    ("snippet", "message"),
    [
        ('id = "GO-COR-002"\nmessage = "m"\npattern = "x"', "built-in"),
        ('id = "bad"\nmessage = "m"\npattern = "x"', "must look like"),
        ('id = "A-B-001"\nmessage = "m"\npattern = "("', "not a valid regular"),
        ('id = "A-B-001"\nmessage = "m"\npattern = "x"\nlanguages = ["cobol"]', "unknown language"),
        ('id = "A-B-001"\nmessage = "m"\npattern = "x"\nseverity = "fatal"', "severity"),
        ('id = "A-B-001"\nmessage = "m"\npattern = "x"\nmystery = 1', "Unknown"),
    ],
)
def test_invalid_custom_rules_are_config_errors(project, snippet, message):
    root = project({".code-quality.toml": f"[[custom_rules]]\n{snippet}\n"})
    with pytest.raises(ConfigError, match=message):
        load_config(root)


def test_sanitizer_names_are_validated(project):
    root = project({".code-quality.toml": '[sql]\nsanitizers = ["a b"]\n'})
    with pytest.raises(ConfigError, match="function names"):
        load_config(root)


# ---- ruleid: / ok: -------------------------------------------------------------


def test_annotation_targets_next_line_or_own_line():
    source = "// ruleid: A-B-001\nx\ny // ok: A-B-001, C-D-002\n# todoruleid: A-B-001\nz\n"
    assert expectations(source) == [
        (2, "A-B-001", True),
        (3, "A-B-001", False),
        (3, "C-D-002", False),
    ]


def test_test_rules_command_passes_and_fails(project):
    good = project(
        {
            ".code-quality.toml": CUSTOM,
            "a.go": (
                "package p\nfunc f() {\n"
                "  // ruleid: ACME-LOG-001\n"
                '  fmt.Println("x")\n'
                '  fmt.Println("debug") // ok: ACME-LOG-001\n'
                "}\n"
            ),
        }
    )
    result = CliRunner().invoke(main, [str(good), "--test-rules", "--offline"])
    assert result.exit_code == 0, result.output
    assert "2/2 rule annotations hold" in result.output

    bad = project(
        {
            ".code-quality.toml": CUSTOM,
            "a.go": 'package p\nfunc f() {\n  fmt.Println("x") // ok: ACME-LOG-001\n}\n',
        }
    )
    result = CliRunner().invoke(main, [str(bad), "--test-rules", "--offline"])
    assert result.exit_code == 1
    assert "a.go:3: ACME-LOG-001: expected no finding" in result.output


# ---- SECRET-001 ----------------------------------------------------------------


def test_secret_is_reported_without_its_value(project):
    root = project({"cfg.py": f'AWS_KEY = "{FAKE_AWS}"\n'})
    for output in ("json", "sarif"):
        result = CliRunner().invoke(main, [str(root), "-f", output, "--offline"])
        assert FAKE_AWS not in result.output
    found = [f for f in _scan(root)["findings"] if f["rule_id"] == "SECRET-001"]
    assert len(found) == 1
    assert found[0]["message"] == "Hard-coded AWS access key ID in source."
    assert found[0]["severity"] == "warning"


@pytest.mark.parametrize(
    "value",
    [
        "AKIAIOSFODNN7EXAMPLE",  # AWS's documented example
        "AKIAAAAAAAAAAAAAAAAA",  # one repeated character
        "-----BEGIN RSA PRIVATE KEY-----\\n...",  # documentation
    ],
)
def test_placeholders_are_not_secrets(value):
    assert list(secret_findings(f'k = "{value}"\n', "a.py", "a.py")) == []


def test_private_key_with_material_is_reported():
    # Assembled at runtime so this test file is not itself a SECRET-001 hit.
    header = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
    body = header + "\\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"
    found = list(secret_findings(f'k = "{body}"\n', "a.py", "a.py"))
    assert [f.message for f in found] == ["Hard-coded private key in source."]
