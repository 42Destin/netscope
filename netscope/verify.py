import subprocess

from . import scan


def _classify(output):
    low = output.lower()
    if "state: vulnerable" in low or "likely vulnerable" in low:
        return "VULNERABLE"
    if "state: not vulnerable" in low or "not vulnerable" in low:
        return "not vulnerable"
    if "state: likely vulnerable" in low:
        return "VULNERABLE"
    return "unknown"


def check(finding, nmap="nmap"):
    args = [nmap, "-Pn", "-p", str(finding.port), "--script", finding.nse, finding.host]
    proc = subprocess.run(args, capture_output=True, text=True)
    return _classify(proc.stdout)


def verify(findings, nmap="nmap", on_progress=None):
    if not scan.available(nmap):
        raise RuntimeError(f"{nmap} not found; nmap is required to verify findings")
    todo = []
    seen = set()
    for f in findings:
        key = (f.host, f.port, f.nse)
        if f.nse and key not in seen:
            seen.add(key)
            todo.append(f)
    results = []
    for i, f in enumerate(todo, 1):
        if on_progress:
            on_progress(i, len(todo), f)
        verdict = check(f, nmap)
        if verdict == "VULNERABLE":
            f.confidence = "confirmed"
        elif verdict == "not vulnerable":
            f.confidence = "not vulnerable"
        results.append((f, verdict))
    return results
