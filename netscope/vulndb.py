import json
import re
from importlib import resources

from .model import Finding


def _vtuple(v):
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts) if parts else (0,)


def _match(ver, spec):
    spec = spec.strip()
    if spec == "*":
        return True
    if not ver:
        return False
    cur = _vtuple(ver)
    if " - " in spec:
        lo, hi = spec.split(" - ", 1)
        return _vtuple(lo) <= cur <= _vtuple(hi)
    for op in ("<=", ">=", "==", "<", ">"):
        if spec.startswith(op):
            t = _vtuple(spec[len(op):])
            return {"==": cur == t, "<": cur < t, "<=": cur <= t, ">": cur > t, ">=": cur >= t}[op]
    return cur == _vtuple(spec)


def load_db():
    with resources.files("netscope.data").joinpath("vulns.json").open(encoding="utf-8") as f:
        return json.load(f)


def _haystack(service):
    bits = [service.name, service.product] + list(service.cpe)
    return " ".join(b for b in bits if b).lower()


def correlate(host, service, db):
    found = []
    hay = _haystack(service)
    for e in db:
        if e["product"].lower() not in hay:
            continue
        spec = e.get("versions", "*")
        if not _match(service.version, spec):
            continue
        conf = "likely" if spec != "*" and service.version else "possible"
        found.append(Finding(
            host=host.ip,
            port=service.port,
            proto=service.proto,
            service=service.banner(),
            title=e["name"],
            cve=e.get("cve", ""),
            cvss=float(e.get("cvss", 0.0)),
            access=e.get("access", ""),
            confidence=conf,
            kev=bool(e.get("kev", False)),
            exploit={"public": e.get("public", False), "msf": e.get("msf", ""), "edb": e.get("edb", "")},
            howto=e.get("howto", ""),
            refs=e.get("refs", []),
            nse=e.get("nse", ""),
            manual=e.get("manual", ""),
        ))
    return found
