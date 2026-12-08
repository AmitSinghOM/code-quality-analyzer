"""Python project scanner assembled from language-neutral plugins."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

from .cache import CacheStore
from . import custom_rules
from .config import AnalyzerConfig, _glob_matches

from .discovery import (
    DEFAULT_MAX_FILE_SIZE,
    DEFAULT_MAX_FILES,
    DiscoveryReport,
    display_path,
    iter_source_files,
)
from .findings import Finding
from .package_intelligence import PackageIntelligence
from .plugins import create_default_registry
from .protocols import (
    ParsedFile,
    ProjectContext,
    ProviderResult,
    SignalObservation,
    SourceFile,
)
from .languages._sql import PROJECT_SANITIZERS
from .registry import PluginRegistry
from .secret_literals import secret_findings
from .signals import strip_comments_and_strings
from .rule_metadata import TEST_PATH_DOWNGRADED_NAMES, rule_metadata, stamp_evidence
from .suppression_ledger import SuppressionLedger, open_ledger
from .test_paths import is_test_path

# How many unparseable files are named in scan health / verbose output.
# Bounded so a corrupt tree cannot bloat the report; the count is exact.
UNPARSED_EXAMPLE_LIMIT = 5


@dataclass
class PatternHit:
    """One file's evidence for one pattern."""

    file: str
    signals: list[str] = field(default_factory=list)


class CodeScanner:
    """Scan Python through a registered adapter and normalized rule packs."""

    def __init__(
        self,
        project_path: str | Path,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        max_files: int = DEFAULT_MAX_FILES,
        redact_paths: bool = False,
        registry: PluginRegistry | None = None,
        configuration: AnalyzerConfig | None = None,
        cache_store: CacheStore | None = None,
    ):
        self.project_path = Path(project_path).resolve()
        self.max_file_size = max_file_size
        self.max_files = max_files
        self.redact_paths = redact_paths
        self.registry = registry or create_default_registry()
        self.configuration = configuration or AnalyzerConfig()
        self.cache_store = cache_store
        self.cache_enabled = cache_store is not None
        self._scanned = False
        self.suppressions = SuppressionLedger()
        self.language_counts: dict[str, int] = {}

        self.files_scanned = 0
        self.files_successfully_analyzed = 0
        self.analyzed_paths: set[str] = set()
        self.total_lines = 0
        self.unparsed_files = 0
        self.unparsed_examples: list[str] = []
        self.discovery = DiscoveryReport(
            root=self.project_path,
            redact_paths=redact_paths,
        )

        self.dsa_found: dict[str, list[str]] = {}
        self.design_found: dict[str, list[str]] = {}
        self.dsa_evidence: dict[str, list[PatternHit]] = {}
        self.design_evidence: dict[str, list[PatternHit]] = {}
        self.signal_observations: list[SignalObservation] = []
        self.signals_by_language: dict[str, dict] = {}
        self.findings: list[Finding] = []
        self.parsed_files: dict[str, dict[str, ParsedFile]] = {}
        self.project_results: dict[tuple[str, str], ProviderResult] = {}
        self.package_intelligence = PackageIntelligence()
        self.package_health = {"errors": 0, "complete": True}

    def scan(self) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """Scan all bounded files supported by the active registry once."""
        if self._scanned:
            raise RuntimeError("CodeScanner instances are single-use")
        self._scanned = True
        self.suppressions = open_ledger()
        # Set, not reset: reporters resolve custom rule metadata after scan().
        custom_rules.activate(self.configuration.custom_rules)
        sanitizers = PROJECT_SANITIZERS.set(frozenset(self.configuration.sql_sanitizers))
        try:
            self._scan_files()
        finally:
            PROJECT_SANITIZERS.reset(sanitizers)
        return self.dsa_found, self.design_found

    def _scan_files(self) -> None:
        for path, content in iter_source_files(
            self.project_path,
            self.registry.source_extensions(),
            max_file_size=self.max_file_size,
            max_files=self.max_files,
            report=self.discovery,
            analysis=self.configuration.analysis,
        ):
            self._scan_file(path, content)
        self._run_default_project_providers()
        # Deep providers share parse trees for the duration of this scan only.
        from .deep import clear_tree_cache

        clear_tree_cache()

    def _project_context(self, language_id: str) -> ProjectContext:
        return ProjectContext(
            root=self.project_path,
            parsed_files=self.parsed_files.get(language_id, {}),
            max_file_size=self.max_file_size,
            max_files=self.max_files,
            redact_paths=self.redact_paths,
        )

    def _run_default_project_providers(self) -> None:
        for provider in self.registry.default_project_providers():
            self._run_project_provider(
                provider.language_id,
                provider.capability,
            )
        self._sort_findings()

    def run_project_provider(
        self,
        language_id: str,
        capability: str,
    ) -> ProviderResult | None:
        """Run one registered optional project provider once."""
        result = self.project_results.get((language_id, capability))
        if result is not None:
            return result
        result = self._run_project_provider(language_id, capability)
        self._sort_findings()
        return result

    def _run_project_provider(
        self,
        language_id: str,
        capability: str,
    ) -> ProviderResult | None:
        provider = self.registry.negotiate_project_provider(
            language_id,
            capability,
            optional=True,
        )
        if provider is None:
            return None
        result = provider.analyze(self._project_context(language_id))
        self.project_results[(language_id, capability)] = result
        self._add_findings(result.findings)
        if capability == "package" and isinstance(
            result.payload,
            PackageIntelligence,
        ):
            self.package_intelligence = result.payload
            self.package_health = dict(result.health)
        return result

    def _add_findings(self, findings, content: str | None = None) -> None:
        """Apply language-neutral rule policy before storing findings.

        When ``content`` is given (per-file rule packs), each finding's
        location is stamped with the whitespace-normalised text of its line so
        baselines can identify it independently of its line number.
        """
        lines = content.splitlines() if content is not None else None
        for finding in findings:
            policy = self.configuration.policy_for(finding.rule_id)
            if not policy.enabled:
                continue
            finding = _apply_rule_evidence(finding)
            if policy.severity is not None:
                finding = replace(finding, severity=policy.severity)
            else:
                finding = _downgrade_in_tests(finding)
            if lines is not None and finding.location.context is None:
                context = _line_context(lines, finding.location.line)
                if context is not None:
                    finding = replace(
                        finding,
                        location=replace(finding.location, context=context),
                    )
            self.findings.append(finding)

    def _sort_findings(self) -> None:
        self.findings.sort(
            key=lambda item: (
                item.location.path,
                item.location.line,
                item.location.column,
                item.rule_id,
            )
        )

    def _scan_file(self, path: Path, content: str) -> None:
        adapter = self.registry.adapter_for_path(path)
        if adapter is None:  # Discovery only yields registered extensions.
            return

        internal_path = display_path(path, self.project_path, redact=False)
        report_path = display_path(
            path,
            self.project_path,
            self.redact_paths,
        )
        source = SourceFile(
            path=path,
            display_path=report_path,
            identity_path=internal_path,
            content=content,
        )
        parsed = self.cache_store.load(adapter, source) if self.cache_store is not None else None
        if parsed is None:
            parsed = adapter.parse(source)
            if self.cache_store is not None:
                self.cache_store.store(adapter, source, parsed)
        self.files_scanned += 1
        self.total_lines += parsed.line_count
        self.language_counts[adapter.language_id] = (
            self.language_counts.get(adapter.language_id, 0) + 1
        )
        if not parsed.complete:
            self.unparsed_files += 1
            # Name the files so the operator can act on the non-authoritative
            # verdict (bounded like skipped_examples; report_path already
            # honours --redact-paths).
            if len(self.unparsed_examples) < UNPARSED_EXAMPLE_LIMIT:
                self.unparsed_examples.append(report_path)
            return

        self.files_successfully_analyzed += 1
        self.analyzed_paths.add(internal_path)
        self.parsed_files.setdefault(adapter.language_id, {})[internal_path] = parsed
        for rule_pack in self.registry.rule_packs_for(adapter.language_id):
            self._add_findings(rule_pack.evaluate(parsed), content)
        self._add_findings(secret_findings(content, report_path, internal_path), content)
        self._run_custom_rules(adapter.language_id, parsed, content, report_path, internal_path)

        for provider in self.registry.signal_providers_for(
            adapter.language_id,
        ):
            for observation in provider.evaluate(parsed):
                self.signal_observations.append(observation)
                per_language = self.signals_by_language.setdefault(
                    adapter.language_id, {"dsa": set(), "design": set(), "files": 0}
                )
                per_language["dsa" if observation.category == "architecture.dsa" else "design"].add(
                    observation.signal_id
                )
                target = {
                    "architecture.dsa": (
                        self.dsa_found,
                        self.dsa_evidence,
                    ),
                    "architecture.design": (
                        self.design_found,
                        self.design_evidence,
                    ),
                }.get(observation.category)
                if target is not None:
                    self._record(
                        target[0],
                        target[1],
                        observation.signal_id,
                        observation.path,
                        observation.evidence,
                    )

    def _run_custom_rules(
        self,
        language_id: str,
        parsed: ParsedFile,
        content: str,
        report_path: str,
        internal_path: str,
    ) -> None:
        rules = [rule for rule in self.configuration.custom_rules if rule.applies_to(language_id)]
        if not rules:
            return
        code_text = _custom_code_text(language_id, parsed, content)
        for rule in rules:
            self._add_findings(
                custom_rules.evaluate(
                    rule,
                    source=content,
                    code_text=code_text,
                    display_path=report_path,
                    identity_path=internal_path,
                    path_selected=_glob_matches,
                ),
                content,
            )

    @staticmethod
    def _record(
        found: dict[str, list[str]],
        evidence: dict[str, list[PatternHit]],
        pattern: str,
        relative_path: str,
        matched,
    ) -> None:
        found.setdefault(pattern, []).append(relative_path)
        evidence.setdefault(pattern, []).append(
            PatternHit(file=relative_path, signals=list(matched))
        )

    def evidence_for(self, pattern: str) -> list[PatternHit]:
        """Return evidence rows for a pattern from either category."""
        return self.dsa_evidence.get(pattern) or self.design_evidence.get(pattern) or []

    def scan_health(self) -> dict:
        """Describe what was and was not analyzed."""
        health = self.discovery.as_dict()
        health["files_scanned"] = self.files_scanned
        health["files_successfully_analyzed"] = self.files_successfully_analyzed
        health["unparsed_files"] = self.unparsed_files
        health["unparsed_examples"] = list(self.unparsed_examples)
        health["languages"] = dict(sorted(self.language_counts.items()))
        health["suppressed"] = self.suppressions.health()
        health["package_analysis"] = self.package_health
        health["project_analysis"] = {
            f"{language_id}:{capability}": dict(result.health)
            for (language_id, capability), result in sorted(self.project_results.items())
        }
        return health

    def architecture_signal_scope(self) -> dict:
        """Describe which languages can contribute architecture signals.

        The compatibility architecture signal score is meaningful only when
        at least one file from a signal-capable language was successfully
        analyzed; otherwise the score must be reported as not applicable
        rather than as a floor value.
        """
        languages = list(self.registry.signal_capable_languages())
        applicable = any(self.parsed_files.get(language) for language in languages)
        # Per-language breakdown (staff review D2): a polyglot repository is
        # scored on the union of its signals; this shows which language
        # contributed what, without changing the score.
        by_language = {}
        for language in sorted(set(self.parsed_files) | set(self.signals_by_language)):
            found = self.signals_by_language.get(language, {"dsa": set(), "design": set()})
            by_language[language] = {
                "files": len(self.parsed_files.get(language, {})),
                "dsa_patterns": sorted(found["dsa"]),
                "design_patterns": sorted(found["design"]),
            }
        return {
            "languages": languages,
            "applicable": applicable,
            "by_language": by_language,
        }

    def analysis_authority(self) -> dict:
        """Return deterministic qualification for the analysis result."""
        candidates = self.discovery.source_candidates
        reasons = []
        if candidates == 0:
            reasons.append("no_source_candidates")
        if self.discovery.total_skipped:
            reasons.append("source_files_skipped")
        if self.unparsed_files:
            reasons.append("parse_failures")
        if self.discovery.truncated:
            reasons.append("discovery_truncated")
        if any(
            not result.health.get("complete", True) or bool(result.health.get("errors", 0))
            for result in self.project_results.values()
        ):
            reasons.append("project_analysis_incomplete")
        if candidates > 0 and self.files_successfully_analyzed == 0:
            reasons.append("no_successful_analysis")

        complete = not reasons
        ratio = self.files_successfully_analyzed / candidates if candidates else 0.0
        return {
            "complete": complete,
            "authoritative": complete and self.files_successfully_analyzed > 0,
            "source_candidates": candidates,
            "files_read": self.files_scanned,
            "files_successfully_analyzed": (self.files_successfully_analyzed),
            "completeness_ratio": round(ratio, 3),
            "reasons": reasons,
        }

    @property
    def has_coverage_gaps(self) -> bool:
        """Return whether any requested Python analysis was incomplete."""
        return (
            self.discovery.total_skipped > 0
            or self.discovery.truncated
            or self.unparsed_files > 0
            or self.package_health.get("errors", 0) > 0
            or any(
                not result.health.get("complete", True) or bool(result.health.get("errors", 0))
                for result in self.project_results.values()
            )
        )


def _custom_code_text(language_id: str, parsed: ParsedFile, content: str) -> str:
    """Comment- and string-blanked text, offset-aligned with ``content``."""
    code_text = getattr(parsed.facts, "code_text", None)
    if language_id != "python" and isinstance(code_text, str) and len(code_text) == len(content):
        return code_text
    # Python's signal text is lower-cased; re-blank with case kept.
    code_text, _ = strip_comments_and_strings(content)
    tail = content[len(code_text) :]
    if len(code_text) < len(content) and not tail.strip():
        code_text += tail  # splitlines() dropped the final newline
    # CRLF or a tokenizer failure: fall back to the raw text.
    return code_text if len(code_text) == len(content) else content


def _apply_rule_evidence(finding: Finding) -> Finding:
    """Stamp a built-in rule's evidence kind and cap lexical confidence."""
    return stamp_evidence(finding)


def _downgrade_in_tests(finding: Finding) -> Finding:
    """Grade test-idiom families ``note`` on conventional test paths."""
    if finding.severity != "warning":
        return finding
    try:
        name = rule_metadata(finding.rule_id).name
    except ValueError:
        return finding
    if name not in TEST_PATH_DOWNGRADED_NAMES:
        return finding
    path = finding.location.identity_path or finding.location.path
    if not is_test_path(path):
        return finding
    return replace(finding, severity="note")


def _line_context(lines: list[str], line: int) -> str | None:
    """Whitespace-collapsed text of a one-based line, or ``None`` if absent."""
    if line < 1 or line > len(lines):
        return None
    text = " ".join(lines[line - 1].split())
    return text or None
