"""Deterministic SARIF 2.1.0 reporting contracts."""

import json

import pytest
from clirunner import CliRunner

from cqa_analyzer.__main__ import EXIT_FINDINGS, EXIT_OK, main
from cqa_analyzer.reporters import AnalysisReport, SarifReporter, SarifRun
from cqa_analyzer.rule_metadata import builtin_rule_ids


def _finding(
    rule_id="PY-COR-001",
    path="pkg/service.py",
    line=2,
    column=3,
    severity="warning",
    message="Mutable default argument.",
    end_line=None,
    end_column=None,
):
    location = {"path": path, "line": line, "column": column}
    if end_line is not None:
        location["end_line"] = end_line
    if end_column is not None:
        location["end_column"] = end_column
    return {
        "rule_id": rule_id,
        "category": "correctness",
        "severity": severity,
        "confidence": "high",
        "message": message,
        "location": location,
        "remediation": "Apply the documented remediation.",
    }


def _run(*findings, **extra):
    return SarifRun(
        analyzer_version="2.27.0",
        configuration_fingerprint="a" * 64,
        analysis_health={"complete": True, "authoritative": True},
        privacy={
            "anonymized": False,
            "paths_redacted": False,
            "offline_enforced": True,
        },
        baseline_selection={"newFindingsOnly": False},
        findings=tuple(findings),
        **extra,
    )


def _render(run):
    rendered = SarifReporter().render(AnalysisReport(sarif=run))
    return rendered, json.loads(rendered)


def test_empty_sarif_run_has_one_deterministic_run():
    rendered, payload = _render(_run())

    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(payload["runs"]) == 1
    run = payload["runs"][0]
    assert run["tool"]["driver"] == {
        "name": "Code Quality Analyzer",
        "rules": [],
        "semanticVersion": "2.27.0",
    }
    assert run["results"] == []
    assert run["properties"]["configurationFingerprint"] == "a" * 64
    assert rendered == SarifReporter().render(AnalysisReport(sarif=_run()))


def test_rules_results_levels_ranges_and_indexes_are_stable():
    python_finding = _finding(
        path="z module.py",
        severity="error",
        end_line=3,
        end_column=8,
    )
    go_finding = _finding(
        rule_id="GO-COR-001",
        path="cmd\\worker.go",
        line=7,
        column=18,
        message="Ignored error.",
    )

    _, payload = _render(_run(python_finding, go_finding))
    driver = payload["runs"][0]["tool"]["driver"]
    results = payload["runs"][0]["results"]

    assert [rule["id"] for rule in driver["rules"]] == [
        "GO-COR-001",
        "PY-COR-001",
    ]
    assert driver["rules"][1]["defaultConfiguration"]["level"] == "warning"
    assert [result["ruleId"] for result in results] == [
        "GO-COR-001",
        "PY-COR-001",
    ]
    assert [result["ruleIndex"] for result in results] == [0, 1]
    assert results[1]["level"] == "error"
    assert results[0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] == "cmd/worker.go"
    assert results[1]["locations"][0]["physicalLocation"]["region"] == {
        "endColumn": 8,
        "endLine": 3,
        "startColumn": 3,
        "startLine": 2,
    }


def test_sarif_is_byte_identical_for_permuted_findings_and_keeps_duplicates():
    first = _finding(path="b.py", message="Second")
    second = _finding(path="a.py", message="First")

    forward, payload = _render(_run(first, second, second))
    reverse, _ = _render(_run(second, first, second))

    assert forward == reverse
    assert len(payload["runs"][0]["results"]) == 3


@pytest.mark.parametrize(
    "path",
    ["", "/private/project.py", "../private.py", "pkg/../../private.py", "file.py\x00x"],
)
def test_sarif_rejects_unsafe_artifact_paths(path):
    with pytest.raises(ValueError, match="SARIF artifact paths"):
        _render(_run(_finding(path=path)))


@pytest.mark.parametrize("path", ["file:///tmp/a.py", "https://host/a.py", "C:\\a.py"])
def test_sarif_rejects_scheme_and_drive_paths(path):
    with pytest.raises(ValueError, match="project-relative"):
        _render(_run(_finding(path=path)))


def test_sarif_encodes_relative_uri_characters():
    _, payload = _render(_run(_finding(path="pkg/a file#1.py")))
    uri = payload["runs"][0]["results"][0]["locations"][0][
        "physicalLocation"
    ]["artifactLocation"]["uri"]

    assert uri == "pkg/a%20file%231.py"


def test_catalog_covers_every_current_builtin_rule():
    assert builtin_rule_ids() == (
        "C-COR-001",
        "C-COR-002",
        "C-COR-003",
        "C-COR-004",
        "C-DUP-001",
        "C-MAINT-001",
        "C-MAINT-002",
        "C-PKG-001",
        "C-SEC-001",
        "C-SEC-002",
        "C-SEC-003",
        "CS-COR-001",
        "CS-COR-002",
        "CS-COR-003",
        "CS-COR-004",
        "CS-PKG-001",
        "CS-PKG-002",
        "CS-SEC-001",
        "CS-SEC-002",
        "CS-SEC-003",
        "GO-COR-001",
        "GO-COR-002",
        "GO-COR-003",
        "GO-COR-004",
        "GO-DUP-001",
        "GO-MAINT-001",
        "GO-MAINT-002",
        "GO-SEC-001",
        "GO-SEC-002",
        "GO-SEC-003",
        "JAVA-COR-001",
        "JAVA-COR-002",
        "JAVA-COR-003",
        "JAVA-PKG-001",
        "JAVA-PKG-002",
        "JAVA-SEC-001",
        "JAVA-SEC-002",
        "JAVA-SEC-003",
        "KT-COR-001",
        "KT-COR-002",
        "KT-COR-003",
        "KT-COR-004",
        "KT-COR-005",
        "KT-PKG-001",
        "KT-PKG-002",
        "KT-SEC-001",
        "KT-SEC-002",
        "KT-SEC-003",
        "PY-COR-001",
        "PY-COR-002",
        "PY-COR-003",
        "PY-COR-004",
        "PY-COR-005",
        "PY-COR-006",
        "PY-COR-007",
        "PY-DUP-001",
        "PY-MAINT-001",
        "PY-MAINT-002",
        "PY-MAINT-003",
        "PY-MAINT-004",
        "PY-MAINT-005",
        "PY-PKG-001",
        "PY-PKG-002",
        "PY-PKG-003",
        "PY-PKG-004",
        "PY-PKG-005",
        "PY-PKG-006",
        "PY-SEC-001",
        "PY-SEC-002",
        "PY-SEC-003",
        "PY-SEC-004",
        "PY-SEC-005",
        "RS-COR-001",
        "RS-COR-002",
        "RS-COR-003",
        "RS-COR-004",
        "RS-DUP-001",
        "RS-MAINT-001",
        "RS-MAINT-002",
        "RS-PKG-001",
        "RS-PKG-002",
        "RS-SEC-001",
        "RS-SEC-002",
        "RS-SEC-003",
        "SECRET-001",
        "TS-COR-001",
        "TS-COR-002",
        "TS-COR-003",
        "TS-COR-004",
        "TS-COR-005",
        "TS-PKG-001",
        "TS-PKG-002",
        "TS-SEC-001",
        "TS-SEC-002",
        "TS-SEC-003",
        "TS-SEC-004",
    )


def test_sarif_fails_closed_for_uncataloged_rule():
    with pytest.raises(ValueError, match="Missing built-in rule metadata"):
        _render(_run(_finding(rule_id="PLUGIN-001")))


# --- Path-scoped rule policy (ADR 005, decision 4: SARIF) -------------------

POLICY_DROPPED = {
    "count": 3,
    "by_rule": {"PY-MAINT-003": 2, "PY-SEC-002": 1},
    "by_source": {"override:tests/**": 2, "project": 1},
    "security": 1,
}


def test_result_carries_policy_source_property_only_when_present():
    traced = _finding(path="a.py")
    traced["policy_source"] = "override:tests/**/*_test.py"
    plain = _finding(path="b.py")

    _, payload = _render(_run(traced, plain))
    results = payload["runs"][0]["results"]

    assert results[0]["properties"]["policySource"] == "override:tests/**/*_test.py"
    assert "policySource" not in results[1]["properties"]
    assert set(results[1]["properties"]) == {"category", "confidence", "remediation"}
    assert "policy_source" not in json.dumps(payload)


def test_result_policy_source_project_is_emitted_verbatim():
    finding = _finding()
    finding["policy_source"] = "project"

    _, payload = _render(_run(finding))

    assert payload["runs"][0]["results"][0]["properties"]["policySource"] == "project"


def test_result_policy_source_must_be_a_nonempty_string():
    finding = _finding()
    finding["policy_source"] = ""

    with pytest.raises(ValueError, match="policy_source"):
        _render(_run(finding))


def test_suppressed_result_inherits_policy_source():
    suppressed = _finding()
    suppressed["suppression_reason"] = "trusted"
    suppressed["policy_source"] = "override:src/**"

    _, payload = _render(_run(suppressed=(suppressed,)))
    result = payload["runs"][0]["results"][0]

    assert result["suppressions"][0]["kind"] == "inSource"
    assert result["properties"]["policySource"] == "override:src/**"


def test_run_properties_carry_policy_dropped_only_when_given():
    _, without = _render(_run(_finding()))
    _, with_counts = _render(_run(_finding(), policy_dropped=POLICY_DROPPED))

    assert "policyDropped" not in without["runs"][0]["properties"]
    assert with_counts["runs"][0]["properties"]["policyDropped"] == POLICY_DROPPED
    # Policy-dropped findings are counted, never emitted as results.
    assert len(with_counts["runs"][0]["results"]) == 1
    assert without["runs"][0]["results"] == with_counts["runs"][0]["results"]


def test_cli_emits_valid_sarif_before_finding_gate(project):
    root = project({
        ".code-quality.toml": (
            '[rules."PY-COR-001"]\nseverity = "error"\n'
        ),
        "pkg/a file.py": "def add(items=[]):\n    return items\n",
    })

    result = CliRunner().invoke(main, [
        str(root), "-f", "sarif", "--offline", "--fail-on", "warning",
    ])
    payload = json.loads(result.output)
    sarif_run = payload["runs"][0]

    assert result.exit_code == EXIT_FINDINGS
    assert sarif_run["results"][0]["level"] == "error"
    assert sarif_run["tool"]["driver"]["rules"][0][
        "defaultConfiguration"
    ]["level"] == "warning"
    assert sarif_run["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] == "pkg/a%20file.py"
    assert sarif_run["properties"]["privacy"]["offline_enforced"] is True
    assert str(root) not in result.output
    assert "file://" not in result.output


def test_cli_sarif_baseline_filters_before_render_and_gate(project, tmp_path):
    root = project({
        "existing.py": "def existing(items=[]):\n    return items\n",
    })
    baseline = tmp_path / "baseline.json"
    written = CliRunner().invoke(main, [
        str(root), "--write-baseline", str(baseline),
    ])
    assert written.exit_code == EXIT_OK

    unchanged = CliRunner().invoke(main, [
        str(root), "-f", "sarif", "--baseline", str(baseline),
        "--new-findings-only", "--fail-on", "warning",
    ])
    unchanged_payload = json.loads(unchanged.output)
    assert unchanged.exit_code == EXIT_OK
    assert unchanged_payload["runs"][0]["results"] == []

    (root / "new.py").write_text(
        "def introduced(cache={}):\n    return cache\n",
        encoding="utf-8",
    )
    changed = CliRunner().invoke(main, [
        str(root), "-f", "sarif", "--baseline", str(baseline),
        "--new-findings-only", "--fail-on", "warning",
    ])
    changed_payload = json.loads(changed.output)

    assert changed.exit_code == EXIT_FINDINGS
    assert len(changed_payload["runs"][0]["results"]) == 1
    assert changed_payload["runs"][0]["properties"]["baselineSelection"][
        "newFindingsOnly"
    ] is True


def test_cli_sarif_redaction_and_anonymization_are_privacy_bounded(project):
    root = project({
        "z/private.py": "def proprietary(secret_items=[]):\n    return secret_items\n",
        "a/internal.py": "def internal(private_cache={}):\n    return private_cache\n",
    })

    redacted = CliRunner().invoke(main, [
        str(root), "-f", "sarif", "--redact-paths",
    ])
    redacted_payload = json.loads(redacted.output)
    redacted_uris = [
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in redacted_payload["runs"][0]["results"]
    ]
    assert redacted.exit_code == EXIT_OK
    assert redacted_uris == ["internal.py", "private.py"]

    anonymous = CliRunner().invoke(main, [
        str(root), "-f", "sarif", "--anonymize", "--offline",
    ])
    anonymous_payload = json.loads(anonymous.output)
    anonymous_results = anonymous_payload["runs"][0]["results"]
    anonymous_uris = [
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in anonymous_results
    ]

    assert anonymous.exit_code == EXIT_OK
    assert anonymous_uris == ["file-0001", "file-0002"]
    assert all(
        result["message"]["text"] == "Finding reported by PY-COR-001."
        for result in anonymous_results
    )
    rendered = anonymous.output
    for sensitive in (
        "z/private.py",
        "a/internal.py",
        "proprietary",
        "secret_items",
        "private_cache",
    ):
        assert sensitive not in rendered
    for forbidden in (
        '"artifacts"',
        '"environmentVariables"',
        '"fingerprints"',
        '"invocations"',
        '"partialFingerprints"',
        '"snippet"',
    ):
        assert forbidden not in rendered


def test_cli_sarif_mixed_languages_are_sorted(project):
    root = project({
        "z.py": "def add(items=[]):\n    return items\n",
        "a.go": (
            "package worker\n\n"
            'import "os"\n\n'
            "func load(path string) []byte {\n"
            "    data, _ := os.ReadFile(path)\n"
            "    return data\n"
            "}\n"
        ),
    })

    result = CliRunner().invoke(main, [str(root), "-f", "sarif"])
    payload = json.loads(result.output)

    assert result.exit_code == EXIT_OK
    assert [
        item["ruleId"] for item in payload["runs"][0]["results"]
    ] == ["GO-COR-001", "PY-COR-001"]
