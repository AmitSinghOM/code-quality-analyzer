"""Project-defined pattern rules (``[[custom_rules]]`` in ``.code-quality.toml``).

Borrowed from Semgrep/Opengrep and ast-grep, within cqa's invariants: a rule
is a regular expression run over the same comment- and string-blanked text
the built-in lexical rules read, so ``password`` inside a comment or a string
never matches unless the rule asks for raw ``source``. Rules carry
``pattern_not`` exclusions, path filters, an optional literal pre-filter and
an optional ``fix`` hint, and are tested with ``ruleid:`` / ``ok:``
annotations (see :func:`check_annotations`).

Leaf module: imports only stdlib and the finding/metadata types, so the
config loader can build rules without an import cycle.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from types import MappingProxyType

from .findings import Finding, Location
from .rule_metadata import ACTIVE_CUSTOM_RULES, RuleMetadata

CUSTOM_CATEGORIES = ("correctness", "security", "maintainability", "performance", "style")
CUSTOM_SEVERITIES = ("note", "warning", "error")
ANY_LANGUAGE = "any"


@dataclass(frozen=True, slots=True)
class CustomRule:
    """One validated project rule."""

    rule_id: str
    message: str
    pattern: re.Pattern
    languages: tuple[str, ...] = (ANY_LANGUAGE,)
    pattern_not: tuple[re.Pattern, ...] = ()
    severity: str = "warning"
    category: str = "correctness"
    remediation: str = ""
    target: str = "code"
    """``"code"`` (comments and string contents blanked) or ``"source"``."""
    contains: tuple[str, ...] = ()
    """Literal pre-filter: skip a file unless it holds every one of these."""
    # pattern_not: a match is dropped when the raw source of its line(s)
    # matches any of these (Semgrep's pattern-not, at line granularity).
    paths: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    fix: str | None = None

    def applies_to(self, language_id: str) -> bool:
        return ANY_LANGUAGE in self.languages or language_id in self.languages

    def fingerprint_payload(self) -> dict:
        return {
            "message": self.message,
            "pattern": self.pattern.pattern,
            "languages": list(self.languages),
            "pattern_not": [item.pattern for item in self.pattern_not],
            "severity": self.severity,
            "category": self.category,
            "target": self.target,
            "contains": list(self.contains),
            "paths": list(self.paths),
            "exclude": list(self.exclude),
            "fix": self.fix,
        }

    def metadata(self) -> RuleMetadata:
        return RuleMetadata(
            rule_id=self.rule_id,
            name="custom-" + self.rule_id.lower(),
            title=self.message,
            description=f"Project rule from .code-quality.toml: /{self.pattern.pattern}/",
            category=self.category,
            default_severity=self.severity,
            confidence="medium",
            remediation=self.remediation or self.fix or "See the project's rule definition.",
            language=",".join(self.languages),
            not_when=(
                "Matches inside comments and string contents are ignored unless "
                'the rule sets target = "source".',
            )
            if self.target == "code"
            else (),
            evidence="lexical",
        )


def activate(rules: Iterable[CustomRule]) -> None:
    ACTIVE_CUSTOM_RULES.set(MappingProxyType({rule.rule_id: rule.metadata() for rule in rules}))


def evaluate(
    rule: CustomRule,
    *,
    source: str,
    code_text: str,
    display_path: str,
    identity_path: str,
    path_selected,
) -> Iterator[Finding]:
    """Yield one finding per matching line."""
    if not _selects_path(rule, identity_path, path_selected):
        return
    text = source if rule.target == "source" else code_text
    if any(literal not in text for literal in rule.contains):
        return
    message = rule.message if rule.fix is None else f"{rule.message} Suggested fix: {rule.fix}"
    seen_lines: set[int] = set()
    for line, column in _match_positions(rule, source, text):
        if line in seen_lines:
            continue
        seen_lines.add(line)
        yield Finding(
            rule_id=rule.rule_id,
            category=rule.category,
            severity=rule.severity,
            confidence="medium",
            message=message,
            location=Location(display_path, line, column, identity_path=identity_path),
            remediation=rule.remediation or rule.fix or "See the project's rule definition.",
            evidence="lexical",
        )


def _selects_path(rule: CustomRule, identity_path: str, path_selected) -> bool:
    if rule.paths and not any(path_selected(glob, identity_path) for glob in rule.paths):
        return False
    return not any(path_selected(glob, identity_path) for glob in rule.exclude)


def _match_positions(rule: CustomRule, source: str, text: str) -> Iterator[tuple[int, int]]:
    """``(line, column)`` of each non-empty match that no ``pattern_not`` drops."""
    for match in rule.pattern.finditer(text):
        if match.end() == match.start():
            continue
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        # pattern_not reads the raw source of the matched lines, strings and
        # comments included, so an exclusion can name an argument literal.
        matched_lines = source[line_start : len(source) if line_end < 0 else line_end]
        if any(exclusion.search(matched_lines) for exclusion in rule.pattern_not):
            continue
        yield text.count("\n", 0, match.start()) + 1, match.start() - line_start + 1


# ---- ruleid: / ok: annotations ----------------------------------------------

_ANNOTATION = re.compile(
    r"(?:#|//|/\*|--)\s*(ruleid|ok|todoruleid)\s*:\s*([A-Z][A-Z0-9-]*(?:\s*,\s*[A-Z][A-Z0-9-]*)*)"
)


@dataclass(frozen=True, slots=True)
class AnnotationFailure:
    path: str
    line: int
    rule_id: str
    expected: bool

    def describe(self) -> str:
        verb = "expected a finding" if self.expected else "expected no finding"
        return f"{self.path}:{self.line}: {self.rule_id}: {verb}"


def expectations(source: str) -> list[tuple[int, str, bool]]:
    """``(line, rule_id, expected)`` from Semgrep-style annotations.

    An annotation on a line by itself applies to the next line; one after code
    applies to its own line. ``todoruleid`` is ignored (a known miss).
    """
    out = []
    lines = source.splitlines()
    for index, raw in enumerate(lines, 1):
        match = _ANNOTATION.search(raw)
        if match is None or match.group(1) == "todoruleid":
            continue
        own_line = raw[: match.start()].strip() != ""
        target = index if own_line else index + 1
        for rule_id in (item.strip() for item in match.group(2).split(",")):
            out.append((target, rule_id, match.group(1) == "ruleid"))
    return out


def check_annotations(
    files: Iterable[tuple[str, str]],
    findings: Iterable[Finding],
) -> tuple[int, list[AnnotationFailure]]:
    """Compare annotations in ``(identity_path, source)`` pairs with findings."""
    reported: set[tuple[str, int, str]] = {
        (f.location.identity_path or f.location.path, f.location.line, f.rule_id) for f in findings
    }
    checked = 0
    failures = []
    for path, source in files:
        for line, rule_id, expected in expectations(source):
            checked += 1
            if ((path, line, rule_id) in reported) != expected:
                failures.append(AnnotationFailure(path, line, rule_id, expected))
    return checked, failures
