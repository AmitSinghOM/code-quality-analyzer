"""Built-in language-neutral report renderers."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote

from . import __version__
from .protocols import DEFAULT_CAPABILITY_VERSION, PLUGIN_API_VERSION
from .registry import PluginRegistry
from .rule_metadata import RuleMetadata, help_url, rule_metadata

SARIF_FINGERPRINT_KEY = "cqaFingerprint/v2"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/" "cs01/schemas/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_LEVELS = {
    "error": "error",
    "warning": "warning",
    "note": "note",
    "none": "none",
}


@dataclass(frozen=True, slots=True)
class SarifRun:
    """Privacy-projected inputs for one deterministic SARIF run."""

    analyzer_version: str
    configuration_fingerprint: str
    analysis_health: Mapping[str, object]
    privacy: Mapping[str, object]
    baseline_selection: Mapping[str, object]
    changed_line_selection: Mapping[str, object] | None = None
    findings: tuple[Mapping[str, object], ...] = ()
    suppressed: tuple[Mapping[str, object], ...] = ()
    """Findings removed by an in-source directive (review 5, A6). Emitted as
    results carrying ``suppressions: [{kind: inSource, justification}]`` so a
    SARIF consumer shows them as suppressed rather than absent."""
    policy_dropped: Mapping[str, object] | None = None
    """Counts of findings a path-scoped rule policy dropped (ADR 005,
    decision 4): ``{count, by_rule, by_source, security}``. Emitted under
    ``run.properties.policyDropped`` only when present; dropped findings are
    never emitted as results."""


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    """Immutable presentation envelope consumed by standard reporters."""

    structured: Mapping[str, object] | None = None
    text: str | None = None
    sarif: SarifRun | None = None


class JsonReporter:
    """Render the versioned structured report as deterministic JSON."""

    format_name = "json"
    capability_version = DEFAULT_CAPABILITY_VERSION
    plugin_api_version = PLUGIN_API_VERSION

    def render(self, report: object) -> bytes:
        if not isinstance(report, AnalysisReport) or report.structured is None:
            raise TypeError("JSON reporter requires structured report data")
        return json.dumps(report.structured, indent=2).encode("utf-8")


class SarifReporter:
    """Render normalized findings as deterministic, privacy-bounded SARIF."""

    format_name = "sarif"
    capability_version = DEFAULT_CAPABILITY_VERSION
    plugin_api_version = PLUGIN_API_VERSION

    def render(self, report: object) -> bytes:
        if not isinstance(report, AnalysisReport) or report.sarif is None:
            raise TypeError("SARIF reporter requires a SARIF run")
        payload = _sarif_payload(report.sarif)
        return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


class TextReporter:
    """Render the compatibility terminal report."""

    format_name = "text"
    capability_version = DEFAULT_CAPABILITY_VERSION
    plugin_api_version = PLUGIN_API_VERSION

    def render(self, report: object) -> bytes:
        if not isinstance(report, AnalysisReport) or report.text is None:
            raise TypeError("Text reporter requires rendered terminal text")
        return report.text.encode("utf-8")


def register_standard_reporters(registry: PluginRegistry) -> PluginRegistry:
    """Register deterministic built-in report formats."""
    registry.register_reporter(JsonReporter())
    registry.register_reporter(SarifReporter())
    registry.register_reporter(TextReporter())
    return registry


def _sarif_payload(run: SarifRun) -> dict:
    findings = sorted(run.findings, key=_finding_sort_key)
    suppressed = sorted(run.suppressed, key=_finding_sort_key)
    rule_ids = sorted({_finding_string(item, "rule_id") for item in (*findings, *suppressed)})
    catalog = [rule_metadata(rule_id) for rule_id in rule_ids]
    indexes = {metadata.rule_id: index for index, metadata in enumerate(catalog)}
    results = [_result(item, indexes) for item in findings]
    results.extend(_suppressed_result(item, indexes) for item in suppressed)
    return {
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Code Quality Analyzer",
                        "rules": [_rule_descriptor(item, run.analyzer_version) for item in catalog],
                        "semanticVersion": run.analyzer_version,
                    },
                },
                "results": results,
                "properties": _sarif_properties(run),
            }
        ],
        "version": SARIF_VERSION,
    }


def _suppressed_result(finding: Mapping[str, object], indexes: dict[str, int]) -> dict:
    result = _result(finding, indexes)
    result["suppressions"] = [
        {
            "kind": "inSource",
            "justification": _finding_string(finding, "suppression_reason"),
        }
    ]
    return result


def _sarif_properties(run: SarifRun) -> dict:
    properties = {
        "analysisHealth": dict(run.analysis_health),
        "baselineSelection": dict(run.baseline_selection),
        "configurationFingerprint": run.configuration_fingerprint,
        "privacy": dict(run.privacy),
    }
    if run.changed_line_selection is not None:
        properties["changedLineSelection"] = dict(run.changed_line_selection)
    if run.policy_dropped is not None:
        properties["policyDropped"] = dict(run.policy_dropped)
    return properties


def _rule_descriptor(metadata: RuleMetadata, version: str = __version__) -> dict:
    properties: dict[str, object] = {
        "category": metadata.category,
        "confidence": metadata.confidence,
        "evidence": metadata.evidence,
        "defaultSeverity": metadata.default_severity,
        "language": metadata.language,
    }
    if metadata.cwe:
        # GitHub code scanning classifies a result as a security alert from
        # the ``security`` tag and ranks it by ``security-severity``; the
        # ``external/cwe/cwe-NNN`` tag form is the one it links to CWE.
        properties["security-severity"] = metadata.security_severity
        properties["tags"] = ["security", *(f"external/cwe/{c.lower()}" for c in metadata.cwe)]
    url = help_url(metadata.rule_id, version)
    return {
        "defaultConfiguration": {
            "level": _sarif_level(metadata.default_severity),
        },
        "fullDescription": {"text": metadata.description},
        # ``help.markdown`` is what GitHub shows beside an alert; ``helpUri``
        # is the documented "primary documentation" link. Both derive from
        # RuleMetadata only, so ``--anonymize`` / ``--redact-paths`` leave
        # them untouched.
        "help": {"markdown": _help_markdown(metadata, url), "text": metadata.remediation},
        "helpUri": url,
        "id": metadata.rule_id,
        "name": metadata.name,
        "properties": properties,
        "shortDescription": {"text": metadata.title},
    }


def _help_markdown(metadata: RuleMetadata, url: str) -> str:
    lines = [f"**{metadata.title}** (`{metadata.rule_id}`)", "", metadata.description, ""]
    if metadata.cwe:
        lines += ["**CWE:** " + ", ".join(metadata.cwe), ""]
    lines += [f"**Remediation:** {metadata.remediation}", ""]
    if metadata.not_when:
        lines += ["**Not reported when:**", ""]
        lines += [f"- {condition}" for condition in metadata.not_when]
        lines.append("")
    lines.append(f"[{metadata.rule_id} in the rule reference]({url})")
    return "\n".join(lines)


def _result(finding: Mapping[str, object], indexes: dict[str, int]) -> dict:
    rule_id = _finding_string(finding, "rule_id")
    location = finding.get("location")
    if not isinstance(location, Mapping):
        raise ValueError(f"Finding {rule_id} has no valid location")
    region = {
        "startColumn": _positive_integer(location, "column", rule_id),
        "startLine": _positive_integer(location, "line", rule_id),
    }
    end_line = location.get("end_line")
    end_column = location.get("end_column")
    if end_line is not None:
        region["endLine"] = _positive_integer(location, "end_line", rule_id)
    if end_column is not None:
        region["endColumn"] = _positive_integer(
            location,
            "end_column",
            rule_id,
        )
    result = {
        "level": _sarif_level(_finding_string(finding, "severity")),
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _artifact_uri(_finding_string(location, "path")),
                    },
                    "region": region,
                },
            }
        ],
        "message": {"text": _finding_string(finding, "message")},
        "properties": {
            "category": _finding_string(finding, "category"),
            "confidence": _finding_string(finding, "confidence"),
            "evidence": finding.get("evidence", "unspecified"),
            "remediation": _finding_string(finding, "remediation"),
        },
        "ruleId": rule_id,
        "ruleIndex": indexes[rule_id],
    }
    if "policy_source" in finding:
        # ``result`` forbids unknown keys; ``properties`` is an open bag. The
        # value is already privacy-projected by the producer (redacted or
        # anonymized upstream), so it is emitted as given.
        result["properties"]["policySource"] = _finding_string(finding, "policy_source")
    fingerprint = finding.get("fingerprint")
    if isinstance(fingerprint, str) and fingerprint:
        # GitHub code scanning keys alert identity on partialFingerprints, so a
        # line-independent value keeps one alert open across line shifts
        # instead of closing and reopening it on every edit above the finding.
        result["partialFingerprints"] = {SARIF_FINGERPRINT_KEY: fingerprint}
    return result


def _finding_sort_key(finding: Mapping[str, object]) -> tuple:
    rule_id = _finding_string(finding, "rule_id")
    location = finding.get("location")
    if not isinstance(location, Mapping):
        raise ValueError(f"Finding {rule_id} has no valid location")
    return (
        _artifact_uri(_finding_string(location, "path")),
        _positive_integer(location, "line", rule_id),
        _positive_integer(location, "column", rule_id),
        rule_id,
        _finding_string(finding, "message"),
        _finding_string(finding, "remediation"),
    )


def _artifact_uri(path: str) -> str:
    if not path or "\x00" in path:
        raise ValueError("SARIF artifact paths must be nonempty and contain no NUL")
    normalized = path.replace("\\", "/")
    if normalized.startswith("/") or _SCHEME.match(normalized):
        raise ValueError("SARIF artifact paths must be project-relative")
    parts = normalized.split("/")
    if ".." in parts:
        raise ValueError("SARIF artifact paths cannot traverse parent directories")
    safe_parts = [part for part in parts if part not in {"", "."}]
    if not safe_parts:
        raise ValueError("SARIF artifact paths must identify a file")
    return quote("/".join(safe_parts), safe="/-._~")


def _sarif_level(severity: str) -> str:
    try:
        return _LEVELS[severity]
    except KeyError as error:
        raise ValueError(f"Unsupported SARIF severity {severity!r}") from error


def _finding_string(mapping: Mapping[str, object], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or (not value and key != "path"):
        raise ValueError(f"Finding field {key!r} must be a nonempty string")
    return value


def _positive_integer(
    mapping: Mapping[str, object],
    key: str,
    rule_id: str,
) -> int:
    value = mapping.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"Finding {rule_id} location {key!r} must be a positive integer")
    return value
