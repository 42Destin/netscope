import json
from importlib import resources

from . import version
from .model import Finding


def load_db():
    with resources.files("netscope.data").joinpath("vulns.json").open(encoding="utf-8") as f:
        return json.load(f)


def _cpe_parts(cpe):
    """Split one CPE string into (searchable text, version), or None.

    Handles both the CPE 2.2 URI form nmap emits (``cpe:/a:openssl:openssl:1.0.1f``)
    and the CPE 2.3 formatted string (``cpe:2.3:a:openssl:openssl:1.0.1f:...``).
    """
    raw = str(cpe or "").strip()
    if raw.startswith("cpe:/"):
        fields = raw.split(":")
        if len(fields) < 4:
            return None
        vendor, product = fields[2], fields[3]
        ver = fields[4] if len(fields) > 4 else ""
    elif raw.startswith("cpe:2.3:"):
        fields = raw.split(":")
        if len(fields) < 6:
            return None
        vendor, product, ver = fields[3], fields[4], fields[5]
    else:
        return None
    product = product.replace("_", " ").replace("\\", "")
    ver = ver.replace("\\", "")
    text = " ".join(part for part in (vendor, product) if part and part != "*").lower()
    if not text:
        return None
    return text, ("" if ver in ("", "*", "-") else ver)


def candidates(service):
    """(searchable text, version) pairs a knowledge-base entry may match.

    The service banner and every CPE are separate candidates, because they can
    describe different components: an HTTP service can carry an ``openssl``
    CPE, and the OpenSSL version belongs to that CPE, not to the banner.  A
    CPE-only version used to be compared against the banner's version, which
    silently dropped exactly the library CVEs the scan reported.
    """
    out = [(" ".join(b for b in (service.name, service.product) if b).lower(), service.version)]
    for cpe in service.cpe:
        parsed = _cpe_parts(cpe)
        if parsed:
            out.append(parsed)
    return [(text, ver) for text, ver in out if text]


def correlate(host, service, db):
    found = []
    seen = set()
    cands = candidates(service)
    for e in db:
        needle = e["product"].lower()
        spec = e.get("versions", "*")
        hit = None
        for text, ver in cands:
            if needle in text and version.matches(ver, spec):
                hit = ver
                break
        if hit is None:
            continue
        key = (e.get("cve", ""), e["name"])
        if key in seen:
            continue
        seen.add(key)
        conf = "likely" if spec != "*" and hit else "possible"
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
        ))
    return found
