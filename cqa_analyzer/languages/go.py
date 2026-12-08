"""Bounded Go adapter and high-confidence pilot rule pack."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ..findings import Finding, Location
from ..go_patterns import GO_DESIGN_PATTERNS, GO_DSA_PATTERNS
from ..protocols import (
    DEFAULT_CAPABILITY_VERSION,
    PLUGIN_API_VERSION,
    ParsedFile,
    ProjectContext,
    ProviderResult,
    SignalObservation,
    SourceFile,
)
from ..registry import PluginRegistry
from ..safe_io import SafeReadError, read_bounded_text
from ..signals import FileSignals, pattern_is_present
from ._parity import block_end, downgrade_in_tests, strip_nested_blocks
from ._security import (
    SHELL_BINARIES,
    SHELL_COMMAND_FLAGS,
    DynamicCall,
    dynamic_call_findings,
    marker_findings,
    secret_random_findings,
)
from ._shared import line_column
from ._sql import GO_SQL, dynamic_sql_findings
from ._suppressions import apply_comment_suppressions

GO_ADAPTER_VERSION = "1.1.0"
GO_CACHE_CODEC_VERSION = "1.1.0"
GO_RULE_PACK_ID = "go-core"
_MAX_CACHED_GO_STRING = 4 * 1024 * 1024
_MAX_CACHED_GO_IMPORTS = 100_000
_MAX_GO_IDENTIFIERS = 20_000

_PACKAGE = re.compile(r"(?m)^\s*package\s+([A-Za-z_]\w*)\s*$")
_SINGLE_IMPORT = re.compile(
    r'(?m)^\s*import\s+(?:(?P<alias>[A-Za-z_]\w*|[._])\s+)?'
    r'"(?P<path>[^"]+)"'
)
_IMPORT_BLOCK = re.compile(r"(?s)\bimport\s*\((.*?)\)")
_IMPORT_SPEC = re.compile(
    r'(?m)^\s*(?:(?P<alias>[A-Za-z_]\w*|[._])\s+)?'
    r'"(?P<path>[^"]+)"'
)
_MODULE = re.compile(r"(?m)^\s*module\s+([^\s]+)\s*$")

_KNOWN_ERROR_CALLS = (
    "encoding/json.Marshal",
    "encoding/json.MarshalIndent",
    "encoding/json.Unmarshal",
    "io.ReadAll",
    "net/http.NewRequest",
    "net/http.NewRequestWithContext",
    "net/url.Parse",
    "os.Create",
    "os.Open",
    "os.ReadFile",
    "os.WriteFile",
    "strconv.Atoi",
    "strconv.ParseBool",
    "strconv.ParseFloat",
    "strconv.ParseInt",
    "strconv.ParseUint",
)
_CALL_PATTERN = "|".join(
    re.escape(call.rpartition(".")[2])
    for call in _KNOWN_ERROR_CALLS
)
_IGNORED_ERROR = re.compile(
    rf"(?P<first>[A-Za-z_]\w*|_)\s*,\s*(?P<ignored>_)\s*:?=\s*"
    rf"(?P<qualifier>[A-Za-z_]\w*)\.(?P<call>{_CALL_PATTERN})\s*\("
)

# Bounded identifier extraction from blanked Go source. Declarations are
# named definitions; selector calls capture the qualified use sites that
# future architecture signals corroborate against, mirroring the Python
# adapter's identifier semantics. Comments and string contents are blanked
# before extraction, so literals are never evidence.
_GO_DECLARATION = re.compile(
    r"\b(?:func|type)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
)
_GO_VALUE_DECLARATION = re.compile(
    r"\b(?:var|const)\s+([A-Za-z_]\w*)"
)
_GO_SHORT_DECLARATION = re.compile(
    r"\b([A-Za-z_]\w*)\s*:="
)
_GO_SELECTOR_CALL = re.compile(
    r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\("
)
_GO_KEYWORDS = frozenset({
    "break", "case", "chan", "const", "continue", "default", "defer",
    "else", "fallthrough", "for", "func", "go", "goto", "if", "import",
    "interface", "map", "package", "range", "return", "select", "struct",
    "switch", "type", "var", "_",
})


def _go_identifiers(code_text: str) -> tuple[str, ...]:
    """Extract bounded declared and selector-call identifiers."""
    names: set[str] = set()
    for pattern in (
        _GO_DECLARATION,
        _GO_VALUE_DECLARATION,
        _GO_SHORT_DECLARATION,
    ):
        for match in pattern.finditer(code_text):
            names.add(match.group(1))
            if len(names) >= _MAX_GO_IDENTIFIERS:
                break
    for match in _GO_SELECTOR_CALL.finditer(code_text):
        qualifier, member = match.group(1), match.group(2)
        names.update((qualifier, member, f"{qualifier}.{member}"))
        if len(names) >= _MAX_GO_IDENTIFIERS:
            break
    return tuple(sorted(names - _GO_KEYWORDS)[:_MAX_GO_IDENTIFIERS])


@dataclass(frozen=True, slots=True, order=True)
class GoImport:
    """One Go import with its effective local qualifier."""

    path: str
    local_name: str | None
    kind: str


@dataclass(frozen=True, slots=True)
class GoFacts:
    """Small adapter-owned Go fact model."""

    package_name: str
    imports: tuple[GoImport, ...]
    code_text: str
    identifiers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GoPackage:
    """Aggregated passive facts for one project-relative package directory."""

    directory: str
    package_names: tuple[str, ...]
    files: tuple[str, ...]
    imports: tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "directory": self.directory,
            "package_names": list(self.package_names),
            "files": list(self.files),
            "imports": list(self.imports),
        }


@dataclass(frozen=True, slots=True)
class GoPackageGraph:
    """Passive Go package inventory and local import edges."""

    module_path: str | None = None
    packages: tuple[GoPackage, ...] = ()
    local_edges: tuple[tuple[str, str], ...] = ()
    conflicts: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "module_path": self.module_path,
            "packages": [package.as_dict() for package in self.packages],
            "local_edges": [list(edge) for edge in self.local_edges],
            "conflicts": list(self.conflicts),
        }


class GoLanguageAdapter:
    """Extract bounded Go package/import facts without executing Go tools."""

    language_id = "go"
    adapter_version = GO_ADAPTER_VERSION
    plugin_api_version = PLUGIN_API_VERSION
    extensions = (".go",)
    cache_codec_version = GO_CACHE_CODEC_VERSION
    cache_runtime_version = "portable"

    def parse(self, source: SourceFile) -> ParsedFile:
        code_text, lexical_complete = _strip_comments_and_strings(
            source.content
        )
        metadata_text, metadata_complete = _strip_comments_and_strings(
            source.content,
            blank_strings=False,
        )
        package = _PACKAGE.search(code_text)
        facts = (
            GoFacts(
                package_name=package.group(1),
                imports=_imports(metadata_text),
                code_text=code_text,
                identifiers=_go_identifiers(code_text),
            )
            if package is not None
            else None
        )
        return ParsedFile(
            source=source,
            artifact=facts,
            facts=facts,
            line_count=len(source.content.splitlines()),
            complete=(
                lexical_complete
                and metadata_complete
                and facts is not None
            ),
        )

    def serialize_parsed(self, parsed: ParsedFile) -> Mapping[str, object]:
        facts = parsed.facts
        if facts is not None and not isinstance(facts, GoFacts):
            raise TypeError("Go cache codec requires GoFacts")
        return {
            "line_count": parsed.line_count,
            "complete": parsed.complete,
            "facts": None if facts is None else {
                "package_name": facts.package_name,
                "imports": [
                    {
                        "path": imported.path,
                        "local_name": imported.local_name,
                        "kind": imported.kind,
                    }
                    for imported in facts.imports
                ],
                "code_text": facts.code_text,
                "identifiers": list(facts.identifiers),
            },
        }

    def deserialize_parsed(
        self,
        source: SourceFile,
        payload: Mapping[str, object],
    ) -> ParsedFile:
        data = _go_exact_mapping(
            payload,
            {"line_count", "complete", "facts"},
        )
        line_count = _go_nonnegative_int(data["line_count"])
        complete = _go_boolean(data["complete"])
        encoded_facts = data["facts"]
        facts = None
        if encoded_facts is not None:
            fact_data = _go_exact_mapping(
                encoded_facts,
                {"package_name", "imports", "code_text", "identifiers"},
            )
            encoded_imports = fact_data["imports"]
            if (
                not isinstance(encoded_imports, list)
                or len(encoded_imports) > _MAX_CACHED_GO_IMPORTS
            ):
                raise ValueError("Cached Go imports are invalid")
            encoded_identifiers = fact_data["identifiers"]
            if (
                not isinstance(encoded_identifiers, list)
                or len(encoded_identifiers) > _MAX_GO_IDENTIFIERS
            ):
                raise ValueError("Cached Go identifiers are invalid")
            facts = GoFacts(
                package_name=_go_string(fact_data["package_name"]),
                imports=tuple(
                    _decode_go_import(item) for item in encoded_imports
                ),
                code_text=_go_string(fact_data["code_text"]),
                identifiers=tuple(
                    _go_string(item) for item in encoded_identifiers
                ),
            )
        return ParsedFile(source, facts, facts, line_count, complete)


class GoIgnoredErrorRule:
    """Detect ignored errors from a narrow set of standard-library calls."""

    rule_id = "GO-COR-001"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        allowed_calls = _allowed_calls(parsed.facts.imports)
        for match in _IGNORED_ERROR.finditer(parsed.facts.code_text):
            call = match.group("call")
            qualifier = match.group("qualifier")
            if (qualifier, call) not in allowed_calls:
                continue
            offset = match.start("ignored")
            line, column = line_column(parsed.facts.code_text, offset)
            yield Finding(
                rule_id=self.rule_id,
                category="correctness",
                severity="warning",
                confidence="high",
                message=(
                    f"Error returned by {qualifier}.{call} "
                    "is discarded."
                ),
                location=Location(
                    path=parsed.source.display_path,
                    line=line,
                    column=column,
                    identity_path=parsed.source.identity_path,
                ),
                remediation=(
                    "Bind the error result and handle or explicitly return it."
                ),
            )


class GoDynamicSqlRule:
    """Detect SQL text built with ``+`` or ``fmt.Sprintf``."""

    rule_id = "GO-COR-002"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        yield from dynamic_sql_findings(self.rule_id, parsed, GO_SQL)


# ``x.(T)`` — but not the type-switch form ``x.(type)``.
_TYPE_ASSERTION = re.compile(r"\.\(\s*(?!type\b)(?P<type>[\w.*\[\]]+)\s*\)")
# ``for ... {`` headers; composite literals in the header are rare enough
# that the first ``{`` is taken as the body.
_FOR_HEADER = re.compile(r"\bfor\b[^{]*\{")
_FUNC_LITERAL = re.compile(r"\bfunc\s*\([^()]*\)[^{;]*\{")
_DEFER = re.compile(r"\bdefer\b")


def _is_two_value_form(code_text: str, offset: int) -> bool:
    """True when the assertion at ``offset`` is bound as ``v, ok := x.(T)``.

    Looks at the statement head on the same line: a comma before the
    assignment operator means the ok-boolean is received.
    """
    line_start = code_text.rfind("\n", 0, offset) + 1
    head = code_text[line_start:offset]
    for token in (":=", "="):
        position = head.find(token)
        if position >= 0 and "," in head[:position]:
            return True
    return False


class GoUncheckedTypeAssertionRule:
    """Detect single-value type assertions, which panic on mismatch."""

    rule_id = "GO-COR-003"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        code_text = parsed.facts.code_text
        for match in _TYPE_ASSERTION.finditer(code_text):
            if _is_two_value_form(code_text, match.start()):
                continue
            line, column = line_column(code_text, match.start())
            finding = Finding(
                rule_id=self.rule_id,
                category="correctness",
                severity="warning",
                confidence="medium",
                message=(
                    f"Type assertion to {match.group('type')} is unchecked and "
                    "panics on mismatch."
                ),
                location=Location(
                    path=parsed.source.display_path,
                    line=line,
                    column=column,
                    identity_path=parsed.source.identity_path,
                ),
                remediation="Use the two-value form `v, ok := x.(T)` and handle !ok.",
            )
            yield downgrade_in_tests(parsed, finding)


class GoDeferInLoopRule:
    """Detect ``defer`` directly inside a ``for`` body (runs at function exit)."""

    rule_id = "GO-COR-004"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        code_text = parsed.facts.code_text
        reported: set[int] = set()
        for header in _FOR_HEADER.finditer(code_text):
            open_brace = header.end() - 1
            body_start = open_brace + 1
            body = code_text[body_start : block_end(code_text, open_brace) - 1]
            body = strip_nested_blocks(body, _FUNC_LITERAL)
            for defer in _DEFER.finditer(body):
                offset = body_start + defer.start()
                if offset in reported:  # nested loops share inner defers
                    continue
                reported.add(offset)
                line, column = line_column(code_text, offset)
                yield Finding(
                    rule_id=self.rule_id,
                    category="correctness",
                    severity="warning",
                    confidence="high",
                    message="defer inside a loop runs only when the function returns.",
                    location=Location(
                        path=parsed.source.display_path,
                        line=line,
                        column=column,
                        identity_path=parsed.source.identity_path,
                    ),
                    remediation=(
                        "Move the loop body into a function so each iteration's "
                        "defer runs, or release the resource explicitly."
                    ),
                )


# ---- security (GO-SEC) -----------------------------------------------------

_GO_INSECURE_TLS = re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")
# ``exec.Command("sh", "-c", cmd)`` / ``exec.CommandContext(ctx, "sh", "-c", cmd)``.
_GO_SHELL_COMMAND = DynamicCall(
    call=re.compile(r"\bexec\.Command(?=\()"),
    dynamic=2,
    pinned={0: SHELL_BINARIES, 1: SHELL_COMMAND_FLAGS},
)
_GO_SHELL_COMMAND_CONTEXT = DynamicCall(
    call=re.compile(r"\bexec\.CommandContext(?=\()"),
    dynamic=3,
    pinned={1: SHELL_BINARIES, 2: SHELL_COMMAND_FLAGS},
)
_GO_ASSIGNMENT = re.compile(r"(?m)(?:^|[{;])\s*(?:var\s+)?(?P<name>[A-Za-z_]\w*)\s*(?::=|=)\s*")
_MATH_RAND_PATHS = frozenset({"math/rand", "math/rand/v2"})


class GoInsecureTlsRule:
    """Detect ``tls.Config{InsecureSkipVerify: true}``."""

    rule_id = "GO-SEC-001"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        yield from marker_findings(
            self.rule_id,
            parsed,
            _GO_INSECURE_TLS,
            "TLS certificate verification is disabled (InsecureSkipVerify: true) (CWE-295).",
            "Verify certificates; load a private CA into tls.Config.RootCAs instead.",
            in_tests="note",
        )


class GoShellCommandRule:
    """Detect ``exec.Command("sh", "-c", <runtime string>)``."""

    rule_id = "GO-SEC-002"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        for spec in (_GO_SHELL_COMMAND, _GO_SHELL_COMMAND_CONTEXT):
            yield from dynamic_call_findings(
                self.rule_id,
                parsed,
                spec,
                "A shell runs a command string assembled at runtime (CWE-78).",
                "Call the binary directly with exec.Command(name, args...) so "
                "arguments are never re-parsed by a shell.",
            )


class GoInsecureRandomForSecretRule:
    """Detect ``math/rand`` output bound to a secret-shaped name."""

    rule_id = "GO-SEC-003"

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not isinstance(parsed.facts, GoFacts):
            return
        qualifiers = {
            imported.local_name or "rand"
            for imported in parsed.facts.imports
            if imported.path in _MATH_RAND_PATHS
        }
        if not qualifiers or "_" in qualifiers or "." in qualifiers:
            return
        random_call = re.compile(
            r"\b(?:" + "|".join(re.escape(q) for q in sorted(qualifiers)) + r")\.\w+\s*\("
        )
        yield from secret_random_findings(
            self.rule_id,
            parsed,
            random_call,
            assignment=_GO_ASSIGNMENT,
            message="A secret-shaped value is produced by math/rand (CWE-338).",
            remediation="Use crypto/rand for tokens, keys, nonces and passwords.",
        )


class GoPackageGraphProvider:
    """Build a passive multi-file Go package graph from shared facts."""

    provider_id = "go-package-graph"
    language_id = "go"
    capability = "package-graph"
    capability_version = DEFAULT_CAPABILITY_VERSION
    plugin_api_version = PLUGIN_API_VERSION
    enabled_by_default = True

    def analyze(self, project: ProjectContext) -> ProviderResult:
        module_path, module_error = _read_module_path(
            project.root,
            project.max_file_size,
        )
        grouped: dict[str, list[ParsedFile]] = {}
        for identity_path, parsed in sorted(project.parsed_files.items()):
            if isinstance(parsed.facts, GoFacts):
                graph_path = (
                    parsed.source.display_path
                    if project.redact_paths
                    else identity_path
                )
                directory = Path(graph_path).parent.as_posix()
                grouped.setdefault(directory, []).append(parsed)

        packages = []
        conflicts = []
        directories = set(grouped)
        for directory, parsed_files in sorted(grouped.items()):
            names = tuple(sorted({
                parsed.facts.package_name
                for parsed in parsed_files
                if isinstance(parsed.facts, GoFacts)
            }))
            if not _compatible_package_names(names):
                conflicts.append(directory)
            files = tuple(sorted(
                parsed.source.display_path for parsed in parsed_files
            ))
            imports = tuple(sorted({
                imported.path
                for parsed in parsed_files
                if isinstance(parsed.facts, GoFacts)
                for imported in parsed.facts.imports
            }))
            packages.append(GoPackage(directory, names, files, imports))

        edges = set()
        if module_path:
            for package in packages:
                for imported in package.imports:
                    target = _local_import_directory(module_path, imported)
                    if target in directories:
                        edges.add((package.directory, target))

        graph = GoPackageGraph(
            module_path=module_path,
            packages=tuple(packages),
            local_edges=tuple(sorted(edges)),
            conflicts=tuple(conflicts),
        )
        errors = int(module_error) + len(conflicts)
        return ProviderResult(
            payload=graph,
            health={
                "errors": errors,
                "complete": errors == 0,
                "package_count": len(packages),
                "local_edge_count": len(edges),
            },
        )


class GoRulePack:
    """Run the bounded built-in Go pilot rules."""

    rule_pack_id = GO_RULE_PACK_ID
    language_id = "go"
    ruleset_version = "2.8.0"
    plugin_api_version = PLUGIN_API_VERSION

    def __init__(self) -> None:
        self.rules = (
            GoIgnoredErrorRule(),
            GoDynamicSqlRule(),
            GoUncheckedTypeAssertionRule(),
            GoDeferInLoopRule(),
            GoInsecureTlsRule(),
            GoShellCommandRule(),
            GoInsecureRandomForSecretRule(),
        )

    def evaluate(self, parsed: ParsedFile) -> Iterable[Finding]:
        if not parsed.complete:
            return ()
        findings = apply_comment_suppressions(parsed, (
            finding
            for rule in self.rules
            for finding in rule.evaluate(parsed)
        ))
        return tuple(sorted(
            findings,
            key=lambda finding: (
                finding.location.path,
                finding.location.line,
                finding.location.column,
                finding.rule_id,
            ),
        ))


def _go_exact_mapping(value: object, keys: set[str]) -> dict:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("Cached Go object has unexpected fields")
    return value


def _go_string(value: object) -> str:
    if not isinstance(value, str) or len(value) > _MAX_CACHED_GO_STRING:
        raise ValueError("Cached Go string is invalid")
    return value


def _go_nonnegative_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("Cached Go integer is invalid")
    return value


def _go_boolean(value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError("Cached Go boolean is invalid")
    return value


def _decode_go_import(value: object) -> GoImport:
    data = _go_exact_mapping(value, {"path", "local_name", "kind"})
    local_name = data["local_name"]
    if local_name is not None:
        local_name = _go_string(local_name)
    kind = _go_string(data["kind"])
    if kind not in {"default", "alias", "blank", "dot"}:
        raise ValueError("Cached Go import kind is invalid")
    return GoImport(
        path=_go_string(data["path"]),
        local_name=local_name,
        kind=kind,
    )


class GoArchitectureSignalProvider:
    """Extract Go DSA and design signals from blanked adapter facts.

    Reuses the language-neutral pattern matcher over a signal view built
    from the Go adapter's blanked code text, bounded identifiers, and
    import paths, so literals are never evidence and generic patterns
    keep the same corroboration discipline as Python.
    """

    provider_id = "go-architecture-signals"
    language_id = "go"
    capability_version = DEFAULT_CAPABILITY_VERSION
    plugin_api_version = PLUGIN_API_VERSION

    def evaluate(self, parsed: ParsedFile) -> Iterable[SignalObservation]:
        facts = parsed.facts
        if not isinstance(facts, GoFacts):
            raise TypeError("Go signal provider requires GoFacts")
        signals = FileSignals(
            path=parsed.source.path,
            line_count=parsed.line_count,
            code_text=facts.code_text.lower(),
            identifiers={name.lower() for name in facts.identifiers},
            imports={imported.path.lower() for imported in facts.imports},
        )
        for category, definitions in (
            ("architecture.dsa", GO_DSA_PATTERNS),
            ("architecture.design", GO_DESIGN_PATTERNS),
        ):
            for signal_id, definition in definitions.items():
                present, matched = pattern_is_present(signals, definition)
                if present:
                    yield SignalObservation(
                        category=category,
                        signal_id=signal_id,
                        description=definition["description"],
                        path=parsed.source.display_path,
                        evidence=tuple(matched),
                    )


def register_go_plugins(registry: PluginRegistry) -> PluginRegistry:
    """Register the built-in Go pilot adapter and rules."""
    registry.register_language(GoLanguageAdapter())
    registry.register_rule_pack(GoRulePack())
    registry.register_signal_provider(GoArchitectureSignalProvider())
    registry.register_project_provider(GoPackageGraphProvider())
    return registry


def _allowed_calls(imports: tuple[GoImport, ...]) -> set[tuple[str, str]]:
    allowed = set()
    qualifiers = {
        imported.path: imported.local_name
        for imported in imports
        if imported.kind in {"default", "alias"}
    }
    for qualified_call in _KNOWN_ERROR_CALLS:
        module, _, call = qualified_call.rpartition(".")
        qualifier = qualifiers.get(module)
        if qualifier:
            allowed.add((qualifier, call))
    return allowed


def _imports(source: str) -> tuple[GoImport, ...]:
    imports = {
        _go_import(match.group("path"), match.group("alias"))
        for match in _SINGLE_IMPORT.finditer(source)
    }
    for block in _IMPORT_BLOCK.findall(source):
        imports.update(
            _go_import(match.group("path"), match.group("alias"))
            for match in _IMPORT_SPEC.finditer(block)
        )
    return tuple(sorted(imports))


def _go_import(path: str, alias: str | None) -> GoImport:
    if alias == "_":
        return GoImport(path, None, "blank")
    if alias == ".":
        return GoImport(path, None, "dot")
    if alias:
        return GoImport(path, alias, "alias")
    return GoImport(path, path.rpartition("/")[2], "default")


def _read_module_path(
    root: Path,
    max_file_size: int,
) -> tuple[str | None, bool]:
    module_file = root / "go.mod"
    try:
        content = read_bounded_text(
            module_file,
            max_file_size,
            root=root,
        )
    except FileNotFoundError:
        return None, False
    except (SafeReadError, ValueError):
        return None, True
    match = _MODULE.search(content)
    return (match.group(1), False) if match else (None, True)


def _compatible_package_names(names: tuple[str, ...]) -> bool:
    if len(names) <= 1:
        return True
    return len(names) == 2 and any(
        other == f"{name}_test"
        for name in names
        for other in names
        if name != other
    )


def _local_import_directory(module_path: str, imported: str) -> str | None:
    if imported == module_path:
        return "."
    prefix = f"{module_path}/"
    return imported[len(prefix):] if imported.startswith(prefix) else None


_GO_LEXEME = re.compile(r"//|/\*|[\"'`]")
_GO_STRING_REST = {
    '"': re.compile(r'[^"\\]*(?:\\[\s\S][^"\\]*)*"'),
    "'": re.compile(r"[^'\\]*(?:\\[\s\S][^'\\]*)*'"),
    "`": re.compile(r"[^`]*`"),
}
_NOT_NEWLINE = re.compile(r"[^\n]")


def _strip_comments_and_strings(
    source: str,
    *,
    blank_strings: bool = True,
) -> tuple[str, bool]:
    """Blank Go comments and optional string contents, preserving layout.

    The regex engine jumps between lexemes (``//``, ``/*``, quotes) instead
    of a Python loop visiting every character; output is identical to the
    3.5 state machine (``tests/test_go_lexer_equivalence.py``) and about
    ten times faster on a 1,600-file service.
    """
    pieces: list[str] = []
    position = 0
    length = len(source)
    complete = True
    while True:
        match = _GO_LEXEME.search(source, position)
        if match is None:
            pieces.append(source[position:])
            break
        start = match.start()
        pieces.append(source[position:start])
        lexeme = match.group()
        if lexeme == "//":
            end = source.find("\n", start)
            end = length if end < 0 else end
            pieces.append(_NOT_NEWLINE.sub(" ", source[start:end]))
        elif lexeme == "/*":
            close = source.find("*/", start + 2)
            if close < 0:
                end, complete = length, False
            else:
                end = close + 2
            pieces.append(_NOT_NEWLINE.sub(" ", source[start:end]))
        else:
            rest = _GO_STRING_REST[lexeme].match(source, start + 1)
            if rest is None:
                end, complete = length, False
            else:
                end = rest.end()
            literal = source[start:end]
            pieces.append(_NOT_NEWLINE.sub(" ", literal) if blank_strings else literal)
        position = end
    return "".join(pieces), complete


# Frozen pre-4.0 lexer, kept only as the oracle for the 4.0 lexer's equivalence test.
def _go_lexer_oracle(  # cqa: ignore=PY-MAINT-001,PY-MAINT-002,PY-MAINT-003 reason="test oracle"
    source: str,
    *,
    blank_strings: bool = True,
) -> tuple[str, bool]:
    """The 3.5 character state machine, kept as the equivalence oracle."""
    output = list(source)
    index = 0
    state = "code"
    quote = ""
    complete = True

    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if state == "code":
            if current == "/" and following == "/":
                output[index] = output[index + 1] = " "
                state = "line_comment"
                index += 2
                continue
            if current == "/" and following == "*":
                output[index] = output[index + 1] = " "
                state = "block_comment"
                index += 2
                continue
            if current in {'"', "'", "`"}:
                quote = current
                if blank_strings:
                    output[index] = " "
                state = "raw_string" if current == "`" else "string"
                index += 1
                continue
        elif state == "line_comment":
            if current == "\n":
                state = "code"
            else:
                output[index] = " "
            index += 1
            continue
        elif state == "block_comment":
            if current == "*" and following == "/":
                output[index] = output[index + 1] = " "
                state = "code"
                index += 2
                continue
            if current != "\n":
                output[index] = " "
            index += 1
            continue
        elif state == "raw_string":
            if current == "`":
                if blank_strings:
                    output[index] = " "
                state = "code"
            elif blank_strings and current != "\n":
                output[index] = " "
            index += 1
            continue
        elif state == "string":
            if current == "\\" and following:
                if blank_strings:
                    output[index] = " "
                    if following != "\n":
                        output[index + 1] = " "
                index += 2
                continue
            if current == quote:
                if blank_strings:
                    output[index] = " "
                state = "code"
            elif blank_strings and current != "\n":
                output[index] = " "
            index += 1
            continue

        index += 1

    if state in {"block_comment", "raw_string", "string"}:
        complete = False
    return "".join(output), complete
