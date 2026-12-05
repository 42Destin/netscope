"""Version parsing and range matching.

The knowledge base decides "is this release affected?" from these answers, so a
wrong comparison either hides a real vulnerability or accuses a patched host.
"""

import pytest

from netscope import version


@pytest.mark.parametrize("text,expected", [
    ("1.0.1f", (1, 0, 1, "f")),
    ("1.0.1g", (1, 0, 1, "g")),
    ("2.4.49", (2, 4, 49)),
    ("3.0", (3,)),
    ("3.0.0", (3,)),
    ("v1", (1,)),
    ("4.7p1 Debian 8ubuntu1", (4, 7, "p", 1)),
    ("5.0.51a-3ubuntu5", (5, 0, 51, "a")),
    ("OpenSSL/1.0.2k", (1, 0, 2, "k")),
    ("", ()),
    ("unknown", ()),
])
def test_tokens(text, expected):
    assert version.tokens(text) == expected


def test_tokens_ignores_distribution_suffix():
    # "8ubuntu1" is Debian's build, not part of OpenSSH's version.
    assert version.tokens("4.7p1 Debian 8ubuntu1") == (4, 7, "p", 1)


@pytest.mark.parametrize("a,b,expected", [
    ("1.0.1f", "1.0.1g", -1),
    ("1.0.1g", "1.0.1f", 1),
    ("1.0.1", "1.0.1f", -1),
    ("3.0", "3.0.0", 0),
    ("4.9", "4.10", -1),
    ("2.4.49", "2.4.49", 0),
    ("8.2p1", "7.7", 1),
    ("1.0.2k", "1.0.1f", 1),
])
def test_compare(a, b, expected):
    assert version.compare(a, b) == expected


@pytest.mark.parametrize("ver,spec,expected", [
    # range boundaries
    ("1.0.1", "1.0.1 - 1.0.1f", True),
    ("1.0.1f", "1.0.1 - 1.0.1f", True),
    ("1.0.1g", "1.0.1 - 1.0.1f", False),
    ("1.0.2k", "1.0.1 - 1.0.1f", False),
    ("3.0.26", "3.0.0 - 3.0.25", False),
    ("4.91", "4.87 - 4.91", True),
    ("4.92", "4.87 - 4.91", False),
    # short spelling of a padded release
    ("3.0", "3.0.0 - 3.0.25", True),
    ("1.4", "1.3.9 - 1.4.0", True),
    # operators, longest operator first
    ("5.4.1", "<=5.4.1", True),
    ("5.4.10", "<=5.4.1", False),
    ("7.0", ">= 7.0", True),
    ("8.0", "< 8.0.0", False),
    ("7.9", "< 8.0.0", True),
    ("2.4.49", "==2.4.49", True),
    ("2.4.50", "==2.4.49", False),
    ("2.4.50", "!=2.4.49", True),
    # wildcard and bare versions
    ("anything", "*", True),
    ("", "*", True),
    ("9.9.9", "2.3.4", False),
    ("2.3.4", "2.3.4", True),
    # no version at all never satisfies a concrete spec
    ("", "==2.3.4", False),
    ("unknown", "==2.3.4", False),
])
def test_matches(ver, spec, expected):
    assert version.matches(ver, spec) is expected


def test_matches_does_not_raise_on_junk():
    assert version.matches("2.4.49", "") is False
    assert version.matches("2.4.49", " - ") in (True, False)
