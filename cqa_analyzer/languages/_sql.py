"""Detect SQL statements assembled from runtime values (shared, token based).

Every regex-language adapter blanks string and comment contents in
``facts.code_text`` while preserving offsets 1:1 with ``source.content``
(verified per adapter in ``tests/test_sql_rules.py``). That gives a cheap,
parser-free way to find string literals: a maximal run of blanked
characters whose first original character is a quote. The detector reads the
*original* literal, asks :mod:`cqa_analyzer.sql_text` whether it is the head
of a SQL statement, and then checks the three ways a runtime value can be
spliced in:

* string interpolation inside the literal (language specific: Kotlin ``$x``,
  TypeScript template ``${x}``, C# ``$"...{x}"``);
* ``+`` concatenation with a non-literal operand on either side;
* the literal being an argument of a formatting call (``String.format``,
  ``fmt.Sprintf``, ``snprintf`` ...) *and* carrying a format placeholder.

Driver parameters (``?``, ``$1``, ``:name``, ``@p``) never trigger a finding.
The rule is deliberately narrow: it reports how the statement is *built*, not
where it is executed, so a dynamically built query that is later passed to a
prepared-statement API is still reported — the string itself is the hazard.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass

from ..findings import Finding, Location
from ..protocols import ParsedFile
from ..sql_text import has_format_placeholder, is_sql_statement
from ._shared import line_column

_QUOTES = frozenset('"\'`')

# ``+`` on the right with a non-literal operand: ``"SELECT ..." + id``. An
# optional ``)`` lets ``std::string("SELECT ...") + id`` through.
_CONCAT_RIGHT = re.compile(r"^\s*\)?\s*\+\s*(?=[A-Za-z_(\[])")
# ``+`` on the left with a non-literal operand: ``prefix + "SELECT ..."``.
_CONCAT_LEFT = re.compile(r"[A-Za-z0-9_)\]]\s*\+\s*\(?\s*$")
# Literal prefixes the adapters blank together with the quote: C# ``$``/``@``
# (interpolated/verbatim), Rust ``r#``/``b``/``br#`` (raw/byte strings).
_PREFIXED_QUOTE = re.compile(r'(?:\$@|@\$|\$|@|br#*|r#*|b)?(["\'`])')

PROJECT_SANITIZERS: ContextVar[frozenset[str]] = ContextVar(
    "cqa_sql_sanitizers", default=frozenset()
)
"""Project-declared escaping or quoting helpers (``[sql] sanitizers`` in
``.code-quality.toml``). The scanner sets it for the duration of a scan; a
call to one of these names counts as a constant operand (Semgrep's
``pattern-sanitizers``). An entry matches the full dotted callee or its last
segment: ``"Lit"`` matches ``emit.Lit(x)`` and ``Lit(x)``."""

# printf-style verbs whose output cannot contain a quote: integers, floats,
# booleans and hex. ``%s``, ``%v``, ``%q`` and ``%c`` stay unsafe.
_PRINTF_VERB = re.compile(r"%(?:%|(\[\d+\])?[-+# 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?([A-Za-z]))")
_NUMERIC_VERBS = frozenset("dbBoOxXeEfFgGtiu")


@dataclass(frozen=True, slots=True)
class SqlSyntax:
    """Per-language knobs for the detector."""

    interpolates: Callable[[str, str, str], bool]
    """``(delimiter, prefix, content) -> bool`` — literal has interpolation.
    ``prefix`` is the (up to) two source characters before the delimiter."""

    format_call: re.Pattern | None
    """Matches ``code_text`` immediately *before* the literal when the literal
    is an argument of a formatting call (any earlier arguments allowed)."""

    format_method: re.Pattern | None = None
    """Matches ``code_text`` immediately *after* the literal for
    ``"...".format(x)`` / ``"...".formatted(x)`` styles."""

    concat_right: re.Pattern = _CONCAT_RIGHT
    """``+`` with a non-literal right operand; languages that need an adapter
    call between literal and ``+`` (Rust ``"…".to_string() + &id``) override."""

    const_decls: tuple[re.Pattern, ...] = ()
    """Declarations the *compiler* guarantees constant (Go ``const``, Kotlin
    ``const val``, C# ``const``, Rust ``const``/``static``, C++
    ``constexpr``). Group 1 is the name; the right-hand side is not checked
    because the language already rejects a runtime value there."""

    immutable_decls: tuple[re.Pattern, ...] = ()
    """Single-assignment bindings (Java ``final``, Kotlin ``val``, TS
    ``const``, Rust ``let``, C ``const``/``#define``). Group 1 is the name;
    the binding counts as constant only when its right-hand side is built
    from literals and other constants with ``+``."""

    const_blocks: bool = False
    """Go ``const ( a = ...; b = ... )`` blocks declare every name inside."""

    caps_are_constants: bool = False
    """Treat an ``UPPER_SNAKE`` name of three or more characters as a
    constant (Java/Kotlin convention for ``static final`` fields declared in
    another file)."""

    sanitizers: frozenset[str] = frozenset()
    """Built-in calls whose result cannot carry a quote (Go
    ``strconv.Itoa``); projects add their own through
    :data:`PROJECT_SANITIZERS`."""

    printf_verbs: bool = False
    """The formatting call uses printf verbs, so an argument consumed by a
    numeric verb (``%d``, ``%f``, ``%t``, ``%x``) is safe whatever it is."""


def _no_interpolation(delimiter: str, prefix: str, content: str) -> bool:
    return False


NO_INTERPOLATION = _no_interpolation


def _format_call(*names: str) -> re.Pattern:
    alternatives = "|".join(re.escape(name) for name in names)
    # ``name(`` followed by zero or more complete earlier arguments, ending
    # right before the literal. Arguments are approximated as comma-free
    # runs without parentheses, which covers ``snprintf(buf, n, "...")``.
    return re.compile(rf"(?:{alternatives})\s*\(\s*(?:[^,()]*,\s*)*$")


def _find_closer(source: str, start: int, limit: int, delimiter: str) -> int | None:
    """Return the offset just past the closing ``delimiter`` or ``None``.

    Backslash escapes are honoured for single-character delimiters; triple
    quotes (Java/Kotlin text blocks) close on the next triple.
    """
    if len(delimiter) == 3:
        close = source.find(delimiter, start, limit)
        return None if close < 0 else close + 3
    index = start
    while index < limit:
        current = source[index]
        if current == "\\":
            index += 2
            continue
        if current == delimiter:
            return index + 1
        index += 1
    return None


find_closer = _find_closer
PREFIXED_QUOTE = _PREFIXED_QUOTE


def literal_spans(source: str, code_text: str) -> Iterable[tuple[int, int]]:
    """Yield ``(start, end)`` of string literals as offsets into ``source``.

    Blanked runs (``code_text`` is a space where ``source`` is not) hold
    strings and comments; within a run the *source* is scanned for the
    closing delimiter so a literal followed by a comment on the same line is
    split correctly. Multi-line literals are yielded as one span.
    """
    length = len(code_text)
    index = 0
    pending: tuple[int, str] | None = None  # (start, delimiter)
    pending_end = 0
    while index < length:
        if code_text[index] != " " or source[index] in " \t\r":
            index += 1
            continue
        run_start = index
        while index < length and code_text[index] == " " and source[index] != "\n":
            index += 1
        run_end = index
        if pending is not None and code_text[pending_end:run_start].strip():
            # Code intervened: the literal ended where the adapter stopped
            # blanking (unterminated literals never reach a rule pack).
            yield pending[0], pending_end
            pending = None
        position = run_start
        while position < run_end:
            if source[position] in " \t":
                position += 1
                continue
            if pending is not None:
                close = _find_closer(source, position, run_end, pending[1])
                if close is None:
                    pending_end = run_end
                    break
                yield pending[0], close
                pending = None
                position = close
                continue
            prefixed = _PREFIXED_QUOTE.match(source, position, run_end)
            if prefixed is None:
                break  # comment or directive: skip the rest of the run
            position = prefixed.start(1)  # step over a blanked prefix to the quote
            current = source[position]
            delimiter = current * 3 if source.startswith(current * 3, position) else current
            close = _find_closer(source, position + len(delimiter), run_end, delimiter)
            if close is None:
                pending = (position, delimiter)
                pending_end = run_end
                break
            yield position, close
            position = close
    if pending is not None:
        yield pending[0], pending_end


# ---- constant propagation ---------------------------------------------------
# After Semgrep's constant propagation: a string built only from literals and
# constants carries no runtime value, so splicing it into SQL is not
# injection. It is file-local and lexical: names come from declarations in
# the same file, plus whatever the language itself guarantees constant.

_IDENT_END = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
_IDENT_AT = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_CAPS_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[A-Z]{3,}")
_GO_CONST_BLOCK = re.compile(r"\bconst\s*\(")
_GO_BLOCK_NAME = re.compile(r"(?m)^\s*([A-Za-z_]\w*)\b")
_MAX_FIXPOINT_ROUNDS = 6


class _Expr:
    """Operand-chain reader over one file's source and blanked code."""

    def __init__(self, source: str, code_text: str, syntax: SqlSyntax) -> None:
        self.source = source
        self.code = code_text
        self.syntax = syntax
        spans = list(literal_spans(source, code_text))
        self.starts = {start: end for start, end in spans}
        self.ends = {end: start for start, end in spans}
        self.consts: set[str] = set()

    def _skip_forward(self, q: int) -> int:
        while q < len(self.code) and q not in self.starts and self.code[q].isspace():
            q += 1
        return q

    def _skip_back(self, q: int) -> int:
        while q > 0 and q not in self.ends and self.code[q - 1].isspace():
            q -= 1
        return q

    def is_const_name(self, name: str) -> bool:
        last = name.rsplit(".", 1)[-1]
        if name in self.consts or last in self.consts:
            return True
        return self.syntax.caps_are_constants and _CAPS_NAME.fullmatch(last) is not None

    def operand(self, q: int) -> tuple[int, bool]:
        """Read one operand at ``q``: ``(end, is_constant)``."""
        q = self._skip_forward(q)
        if q in self.starts:
            return self.starts[q], True
        match = _IDENT_AT.match(self.code, q)
        if match is None:
            return q, False
        after = self._skip_forward(match.end())
        if after < len(self.code) and self.code[after] == "(" and self.is_sanitizer(
            match.group(0)
        ):
            close = self._close_paren(after + 1)
            if close is not None:
                return close + 1, True
        if after < len(self.code) and self.code[after] in "([":
            return after, False  # call or index: a runtime value
        return match.end(), self.is_const_name(match.group(0))

    def is_sanitizer(self, name: str) -> bool:
        names = self.syntax.sanitizers | PROJECT_SANITIZERS.get()
        if not names:
            return False
        return any(name == entry or name.endswith("." + entry) for entry in names)

    def _close_paren(self, q: int) -> int | None:
        """Offset of the ``)`` closing a call whose arguments start at ``q``."""
        depth = 0
        while q < len(self.code):
            if q in self.starts:
                q = self.starts[q]
                continue
            char = self.code[q]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    return q if char == ")" else None
                depth -= 1
            q += 1
        return None

    def _skip_arg(self, q: int) -> int:
        """Offset of the ``,`` or ``)`` that ends the argument starting at ``q``."""
        depth = 0
        while q < len(self.code):
            if q in self.starts:
                q = self.starts[q]
                continue
            char = self.code[q]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    return q
                depth -= 1
            elif char == "," and depth == 0:
                return q
            q += 1
        return q

    def chain(self, q: int) -> tuple[int, bool]:
        """Read ``operand (+ operand)*`` from ``q``: ``(end, all_constant)``."""
        q, constant = self.operand(q)
        while constant:
            nxt = self._skip_forward(q)
            if (
                nxt < len(self.code)
                and self.code[nxt] == "+"
                and self.code[nxt + 1 : nxt + 2] not in ("+", "=")
            ):
                q, constant = self.operand(nxt + 1)
            else:
                return q, True
        return q, False

    def left_constant(self, start: int) -> bool:
        """True when every ``+`` operand left of ``start`` is constant."""
        q = start
        while True:
            q = self._skip_back(q)
            if q == 0 or self.code[q - 1] != "+" or self.code[q - 2 : q - 1] == "+":
                return True
            q = self._skip_back(q - 1)
            if q in self.ends:
                q = self.ends[q]
                continue
            match = _IDENT_END.search(self.code, 0, q)
            if match is None or not self.is_const_name(match.group(0)):
                return False
            before = self.code[match.start() - 1 : match.start()]
            if before in (")", "]"):
                return False
            q = match.start()

    def args_constant(self, q: int, safe: frozenset[int] = frozenset()) -> bool:
        """True when ``, a, b)`` after a format literal holds only constants.

        Arguments whose zero-based position is in ``safe`` (consumed by a
        numeric printf verb) may be anything.
        """
        q = self._skip_forward(q)
        if q >= len(self.code) or self.code[q] != ",":
            # No arguments: placeholders are inline captures (Rust
            # ``format!("{id}")``) or the call is not understood.
            return False
        position = 0
        while q < len(self.code) and self.code[q] == ",":
            if position in safe:
                q = self._skip_arg(q + 1)
            else:
                q, constant = self.chain(q + 1)
                if not constant:
                    return False
                q = self._skip_forward(q)
            position += 1
        return q < len(self.code) and self.code[q] == ")"

    def _rhs_end(self, q: int) -> int:
        """End of a declaration's right-hand side: newline, ``;`` or an
        unbalanced ``)``, stepping over literals (raw strings span lines)."""
        depth = 0
        while q < len(self.code):
            if q in self.starts:
                q = self.starts[q]
                continue
            char = self.code[q]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    return q
                depth -= 1
            elif depth == 0 and char in "\n;":
                return q
            q += 1
        return q

    def in_const_declaration(self, offset: int) -> bool:
        """True when ``offset`` is inside a compiler-guaranteed constant's
        initializer: ``const q = `...` + other.Name + `...` `` is constant
        whatever file ``other.Name`` lives in."""
        return any(start <= offset < end for start, end in self.const_ranges)

    def collect_constants(self) -> None:
        self.const_ranges: list[tuple[int, int]] = []
        for pattern in self.syntax.const_decls:
            for m in pattern.finditer(self.code):
                self.consts.add(m.group(1))
                equals = self.code.find("=", m.end() - 1)
                if equals >= 0 and "\n" not in self.code[m.end() - 1 : equals]:
                    self.const_ranges.append((equals, self._rhs_end(equals + 1)))
        if self.syntax.const_blocks:
            self.consts.update(_go_const_block_names(self.code))
            self.const_ranges.extend(_go_const_blocks(self.code))
        bindings = [
            (m.group(1), m.end())
            for pattern in self.syntax.immutable_decls
            for m in pattern.finditer(self.code)
        ]
        for _ in range(_MAX_FIXPOINT_ROUNDS):
            grew = False
            for name, rhs in bindings:
                if name in self.consts:
                    continue
                end, constant = self.chain(rhs)
                tail = self._skip_forward(end)
                if constant and (tail >= len(self.code) or self.code[tail] in ";,)}\n"):
                    self.consts.add(name)
                    grew = True
            if not grew:
                return


def _go_const_blocks(code_text: str) -> list[tuple[int, int]]:
    ranges = []
    for match in _GO_CONST_BLOCK.finditer(code_text):
        depth, index = 1, match.end()
        while index < len(code_text) and depth:
            depth += {"(": 1, ")": -1}.get(code_text[index], 0)
            index += 1
        ranges.append((match.end(), index))
    return ranges


def _go_const_block_names(code_text: str) -> set[str]:
    names: set[str] = set()
    for match in _GO_CONST_BLOCK.finditer(code_text):
        depth, index = 1, match.end()
        while index < len(code_text) and depth:
            depth += {"(": 1, ")": -1}.get(code_text[index], 0)
            index += 1
        body = code_text[match.end() : index - 1]
        names.update(m.group(1) for m in _GO_BLOCK_NAME.finditer(body))
    return names


def dynamic_sql_offsets(
    source: str,
    code_text: str,
    syntax: SqlSyntax,
) -> list[tuple[int, str]]:
    """Return ``(offset, reason)`` for every dynamically built SQL literal."""
    hits: list[tuple[int, str]] = []
    seen_lines: set[int] = set()
    expr: _Expr | None = None
    for start, end in literal_spans(source, code_text):
        delimiter = source[start]
        # ``strip`` handles triple-quoted text blocks (Java/Kotlin ``\"\"\"``)
        # as well as single delimiters.
        content = source[start:end].strip(delimiter)
        if not is_sql_statement(content):
            continue
        prefix = source[max(0, start - 2) : start]
        reason = None
        if syntax.interpolates(delimiter, prefix, content):
            reason = "string interpolation"
        elif syntax.concat_right.match(code_text[end:]) or (
            _CONCAT_LEFT.search(code_text[:start])
        ):
            reason = "string concatenation"
        elif has_format_placeholder(content) and (
            (syntax.format_call is not None and syntax.format_call.search(code_text[:start]))
            or (syntax.format_method is not None and syntax.format_method.match(code_text[end:]))
        ):
            reason = "string formatting"
        if reason is None:
            continue
        if reason != "string interpolation":
            if expr is None:
                expr = _Expr(source, code_text, syntax)
                expr.collect_constants()
            if _built_from_constants(expr, start, end, reason):
                continue
        line = source.count("\n", 0, start) + 1
        if line in seen_lines:  # one finding per statement line
            continue
        seen_lines.add(line)
        hits.append((start, reason))
    return hits


def _built_from_constants(expr: _Expr, start: int, end: int, reason: str) -> bool:
    """Constant propagation: is every value spliced into the literal constant?"""
    if expr.in_const_declaration(start):
        return True
    if reason == "string concatenation":
        # A wrapped or method-called literal (``std::string("…") + id``,
        # ``"…".to_string() + &id``, ``x + ("…")``) is outside what the
        # operand reader models: keep the finding.
        if expr.syntax.concat_right.match(expr.code[end:]) and expr.code[
            expr._skip_forward(end) : expr._skip_forward(end) + 1
        ] != "+":
            return False
        if _CONCAT_LEFT.search(expr.code[:start]) and expr.code[
            expr._skip_back(start) - 1 : expr._skip_back(start)
        ] != "+":
            return False
        _, right = expr.chain(start)  # the literal itself is the first operand
        return right and expr.left_constant(start)
    # string formatting: ``fmt.Sprintf("...%s", a, b)`` or ``"...".format(a)``
    pattern = expr.syntax.format_method
    method = pattern.match(expr.code[end:]) if pattern is not None else None  # ``^``-anchored
    if method is None:
        safe = _numeric_positions(expr.source[start:end]) if expr.syntax.printf_verbs else None
        return expr.args_constant(end, safe or frozenset())
    q, constant = expr.chain(end + method.end())  # first argument has no comma
    if not constant:
        return False
    q = expr._skip_forward(q)
    return expr.code[q : q + 1] == ")" or expr.args_constant(q)


def _numeric_positions(literal: str) -> frozenset[int] | None:
    """Argument positions consumed by numeric printf verbs, in order.

    ``None`` when the literal uses explicit argument indexes (``%[2]d``) or
    ``*`` widths, which this positional reading cannot follow.
    """
    positions = set()
    index = 0
    for match in _PRINTF_VERB.finditer(literal):
        if match.group(0) == "%%":
            continue
        if match.group(1) or "*" in match.group(0):
            return None
        if match.group(2) in _NUMERIC_VERBS:
            positions.add(index)
        index += 1
    return frozenset(positions)


def dynamic_sql_findings(
    rule_id: str,
    parsed: ParsedFile,
    syntax: SqlSyntax,
) -> Iterable[Finding]:
    """Build the shared finding for each dynamically built SQL literal."""
    code_text = parsed.facts.code_text
    source = parsed.source.content
    if len(code_text) != len(source):  # adapter contract broken: fail closed
        return
    for offset, reason in dynamic_sql_offsets(source, code_text, syntax):
        line, column = line_column(code_text, offset)
        yield Finding(
            rule_id=rule_id,
            category="correctness",
            severity="warning",
            confidence="medium",
            message=f"SQL statement is assembled with {reason}.",
            location=Location(
                path=parsed.source.display_path,
                line=line,
                column=column,
                identity_path=parsed.source.identity_path,
            ),
            remediation=(
                "Pass runtime values as driver parameters (bind variables); "
                "allowlist identifiers such as table or column names."
            ),
        )


# ---- per-language syntaxes -------------------------------------------------

def _kotlin_interpolates(delimiter: str, prefix: str, content: str) -> bool:
    return delimiter == '"' and re.search(r"(?<!\\)\$\{?[A-Za-z_]", content) is not None


def _typescript_interpolates(delimiter: str, prefix: str, content: str) -> bool:
    return delimiter == "`" and "${" in content


def _csharp_interpolates(delimiter: str, prefix: str, content: str) -> bool:
    # ``$"..."``, ``$@"..."`` and ``@$"..."`` all interpolate; a plain
    # verbatim ``@"..."`` does not. ``{{`` is an escaped brace, so require a
    # brace that opens a real hole.
    return "$" in prefix and re.search(r"(?<!\{)\{[A-Za-z_]", content) is not None


KOTLIN_SQL = SqlSyntax(
    interpolates=_kotlin_interpolates,
    format_call=_format_call("String.format"),
    format_method=re.compile(r"^\s*\.format\s*\("),
    const_decls=(re.compile(r"\bconst\s+val\s+([A-Za-z_]\w*)"),),
    immutable_decls=(re.compile(r"\bval\s+([A-Za-z_]\w*)\s*(?::[^=\n]*)?=(?!=)"),),
    caps_are_constants=True,
)
JAVA_SQL = SqlSyntax(
    interpolates=NO_INTERPOLATION,
    format_call=_format_call("String.format", "MessageFormat.format"),
    format_method=re.compile(r"^\s*\.formatted\s*\("),
    immutable_decls=(re.compile(r"\bfinal\b[^=;(){}]*?\b([A-Za-z_]\w*)\s*=(?!=)"),),
    caps_are_constants=True,
    sanitizers=frozenset({"Integer.toString", "Long.toString"}),
    printf_verbs=True,
)
TYPESCRIPT_SQL = SqlSyntax(
    interpolates=_typescript_interpolates,
    format_call=_format_call("util.format", "format", "sprintf"),
    immutable_decls=(
        re.compile(r"\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]*)?=(?!=)"),
    ),
)
CSHARP_SQL = SqlSyntax(
    interpolates=_csharp_interpolates,
    format_call=_format_call("string.Format", "String.Format"),
    const_decls=(re.compile(r"\bconst\s+[\w.<>\[\]?]+\s+([A-Za-z_]\w*)\s*="),),
    immutable_decls=(re.compile(r"\breadonly\b[^=;(){}]*?\b([A-Za-z_]\w*)\s*=(?!=)"),),
)
GO_SQL = SqlSyntax(
    interpolates=NO_INTERPOLATION,
    format_call=_format_call("fmt.Sprintf", "fmt.Sprint", "fmt.Sprintln"),
    const_decls=(re.compile(r"\bconst\s+([A-Za-z_]\w*)\b"),),
    const_blocks=True,
    sanitizers=frozenset(
        {
            "strconv.Itoa",
            "strconv.FormatInt",
            "strconv.FormatUint",
            "strconv.FormatFloat",
            "strconv.FormatBool",
        }
    ),
    printf_verbs=True,
)
RUST_SQL = SqlSyntax(
    interpolates=NO_INTERPOLATION,  # ``format!("{id}")`` is a formatting call below
    format_call=_format_call("format!", "write!", "writeln!", "print!", "println!"),
    concat_right=re.compile(
        r"^\s*(?:\.(?:to_string|to_owned|into)\(\))?\s*\+\s*(?=[&A-Za-z_(\[])"
    ),
    const_decls=(re.compile(r"\b(?:const|static)\s+([A-Za-z_]\w*)\s*:"),),
)
C_SQL = SqlSyntax(
    interpolates=NO_INTERPOLATION,
    format_call=_format_call(
        "snprintf", "sprintf", "asprintf", "std::format", "fmt::format", "fmt::sprintf"
    ),
    printf_verbs=True,
    const_decls=(
        re.compile(r"\bconstexpr\b[^=;(){}]*?\b([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*="),
    ),
    immutable_decls=(
        re.compile(r"#\s*define\s+([A-Za-z_]\w*)[ \t]+"),
        re.compile(r"\bconst\b[^=;(){}]*?\b([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*=(?!=)"),
    ),
)
