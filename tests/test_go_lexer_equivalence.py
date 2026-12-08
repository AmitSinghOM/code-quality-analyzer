"""The regex-driven Go lexer must match the 3.5 character state machine."""

import random

import pytest

from cqa_analyzer.languages.go import (
    _strip_comments_and_strings,
    _strip_comments_and_strings_reference,
)

CASES = [
    "",
    "package p // c\nfunc f() {}\n",
    'x := "a // not a comment" + `raw\n/* not */` /* real\ncomment */ y\n',
    "r := '\\''; s := \"esc \\\" q\"; t := \"line\\\ncontinued\"\n",
    "unterminated := \"abc",
    "/* open comment",
    "`open raw",
    'ends with backslash "\\',
]


@pytest.mark.parametrize("source", CASES)
@pytest.mark.parametrize("blank_strings", [True, False])
def test_known_cases_match_the_reference(source, blank_strings):
    assert _strip_comments_and_strings(
        source, blank_strings=blank_strings
    ) == _strip_comments_and_strings_reference(source, blank_strings=blank_strings)


def test_random_sources_match_the_reference():
    rng = random.Random(20261208)  # noqa: S311 - deterministic fuzz input
    alphabet = "ab/*\"'`\\\n x"
    for _ in range(20_000):
        source = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 16)))
        for blank_strings in (True, False):
            assert _strip_comments_and_strings(
                source, blank_strings=blank_strings
            ) == _strip_comments_and_strings_reference(source, blank_strings=blank_strings), source
