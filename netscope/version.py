"""Version parsing and comparison for the CVE knowledge base.

nmap reports versions in many shapes: ``2.4.49``, ``1.0.1f``, ``4.7p1 Debian
8ubuntu1``, ``v1``, ``5.0.51a-3ubuntu5``.  Comparing only the runs of digits
throws away the letter revisions some projects use as part of the release
(OpenSSL's ``1.0.1g`` is the *fixed* release after ``1.0.1f``), and comparing
raw tuples of digits makes a short spelling sort below a longer one (``3.0``
against a ``3.0.0 - 3.0.25`` range).  So the leading version token is split
into alternating number and letter runs and compared component by component,
with trailing zero components treated as padding.

Only the leading token is read: in ``4.7p1 Debian 8ubuntu1`` the ``8`` belongs
to the distribution build, not to OpenSSH's version.
"""

import re

_LEADING = re.compile(r"[vV]?(\d+(?:\.\d+)*[A-Za-z]?\d*)")
_ANY = re.compile(r"\d+(?:\.\d+)*[A-Za-z]?\d*")
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def tokens(text):
    """Split a version string into comparable components.

    Returns a tuple of ints and lower-case strings, e.g. ``1.0.1f`` becomes
    ``(1, 0, 1, "f")``.  Text with no recognisable number yields ``()``.
    """
    raw = str(text or "").strip()
    if not raw:
        return ()
    m = _LEADING.match(raw)
    run = m.group(1) if m else None
    if run is None:
        m = _ANY.search(raw)
        run = m.group(0) if m else ""
    if not run:
        return ()
    parts = []
    for piece in _TOKEN.findall(run):
        if piece.isdigit():
            parts.append(int(piece))
        else:
            parts.append(piece.lower())
    # "3.0" and "3.0.0" name the same release: drop trailing zero components.
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts) if parts else (0,)


def compare(a, b):
    """Return -1, 0 or 1 comparing two version strings.

    A letter run sorts above the bare number it follows, so ``1.0.1f`` is
    greater than ``1.0.1`` and ``1.0.1g`` greater than ``1.0.1f``.  Missing
    components count as zero, which makes ``3.0`` equal to ``3.0.0``.
    """
    ta, tb = tokens(a), tokens(b)
    for i in range(max(len(ta), len(tb))):
        pa = ta[i] if i < len(ta) else 0
        pb = tb[i] if i < len(tb) else 0
        if isinstance(pa, int) and isinstance(pb, int):
            if pa != pb:
                return -1 if pa < pb else 1
        elif isinstance(pa, str) and isinstance(pb, str):
            if pa != pb:
                return -1 if pa < pb else 1
        elif isinstance(pa, int):
            return -1
        else:
            return 1
    return 0


_OPS = {
    "<=": lambda c: c <= 0,
    ">=": lambda c: c >= 0,
    "==": lambda c: c == 0,
    "!=": lambda c: c != 0,
    "<": lambda c: c < 0,
    ">": lambda c: c > 0,
}


def matches(version, spec):
    """True when *version* satisfies the knowledge-base *spec*.

    *spec* is ``*``, an exact version, a single operator (``<=5.4.1``,
    ``==2.4.49``, ``<7.7``) or an inclusive range (``3.0.0 - 3.0.25``).
    A missing or unparseable version never matches a concrete spec.
    """
    spec = str(spec or "").strip()
    if spec == "*":
        return True
    if not tokens(version) or not version:
        return False
    if " - " in spec:
        low, high = (part.strip() for part in spec.split(" - ", 1))
        return compare(version, low) >= 0 and compare(version, high) <= 0
    for op, check in _OPS.items():
        if spec.startswith(op):
            target = spec[len(op):].strip()
            if not tokens(target):
                return False
            return check(compare(version, target))
    if not tokens(spec):
        return False
    return compare(version, spec) == 0
