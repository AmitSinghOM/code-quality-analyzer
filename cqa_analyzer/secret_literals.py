"""Hard-coded credentials with a recognisable issuer format (``SECRET-001``).

Borrowed from the secret scanners in Snyk, SonarQube and GitHub: only
formats an issuer documents with a fixed prefix and length are matched, so
precision stays high without entropy guessing. The report never contains
the secret: the message names the kind, and the baseline context is a
salted-free short hash of the value instead of the line text.

Runs on the raw file text of every analyzed source file, whatever the
language, because credentials live inside string literals that the lexical
rules blank.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator

from .findings import Finding, Location

RULE_ID = "SECRET-001"

_KINDS: tuple[tuple[str, re.Pattern], ...] = (
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    ("GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b")),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b")),
    ("Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b")),
    ("Stripe live secret key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    (
        "OpenAI API key",
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b"),
    ),
    ("Anthropic API key", re.compile(r"\b(sk-ant-(?:api|admin)\d\d-[A-Za-z0-9_-]{80,})\b")),
    ("npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    (
        "private key",
        re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"
        ),
    ),
)
_PREFILTER = (
    "AKIA",
    "ASIA",
    "gh",
    "github_pat_",
    "glpat-",
    "xox",
    "_live_",
    "AIza",
    "sk-",
    "npm_",
    "PRIVATE KEY",
)

# Documented placeholders and obvious fakes are not credentials.
_PLACEHOLDER = re.compile(r"EXAMPLE|example|XXXXXXXX|xxxxxxxx|0{12}|1234567890|(.)\1{11}")


def secret_findings(source: str, display_path: str, identity_path: str) -> Iterator[Finding]:
    """Yield one ``SECRET-001`` finding per line holding a credential."""
    if not any(marker in source for marker in _PREFILTER):
        return
    seen_lines: set[int] = set()
    for kind, match in _credentials(source):
        line = source.count("\n", 0, match.start()) + 1
        if line in seen_lines:
            continue
        seen_lines.add(line)
        yield _finding(kind, match, line, source, display_path, identity_path)


def _credentials(source: str) -> Iterator[tuple[str, re.Match]]:
    for kind, pattern in _KINDS:
        for match in pattern.finditer(source):
            if kind == "private key":
                if not _is_placeholder_key(source, match.end()):
                    yield kind, match
            elif not _PLACEHOLDER.search(match.group(1)):
                yield kind, match


def _finding(
    kind: str,
    match: re.Match,
    line: int,
    source: str,
    display_path: str,
    identity_path: str,
) -> Finding:
    column = match.start() - (source.rfind("\n", 0, match.start()) + 1) + 1
    digest = hashlib.sha256(match.group(1).encode("utf-8")).hexdigest()[:16]
    return Finding(
        rule_id=RULE_ID,
        category="security",
        # warning like every security rule, so an existing
        # ``--fail-on error`` gate does not start failing on upgrade.
        severity="warning",
        confidence="medium",
        message=f"Hard-coded {kind} in source.",
        location=Location(
            display_path,
            line,
            column,
            identity_path=identity_path,
            # Never the line text: the baseline identity would hold the secret.
            context=f"secret:{kind}:{digest}",
        ),
        remediation=(
            "Revoke and rotate the credential, then load it from the "
            "environment or a secret manager."
        ),
        evidence="lexical",
    )


def _is_placeholder_key(source: str, offset: int) -> bool:
    """A header followed by ``...`` or nothing key-like is documentation."""
    body = source[offset : offset + 80].lstrip("\\n\r\n \t\"'")
    return len(re.match(r"[A-Za-z0-9+/=]*", body).group(0)) < 20
