import os
import re
import shutil
import subprocess
import tempfile

PROFILES = {
    "fast": ["-sV", "-T4", "--top-ports", "1000", "-Pn"],
    "top": ["-sV", "-T4", "--top-ports", "100", "-Pn"],
    "full": ["-sV", "-p-", "-T4", "-Pn"],
    "stealth": ["-sS", "-sV", "-T2", "--max-retries", "1", "--scan-delay", "300ms", "-Pn"],
}


def available(nmap):
    return shutil.which(nmap) is not None


def command(targets, profile="fast", ports=None, nmap="nmap", xml_out="-"):
    args = [nmap] + list(PROFILES.get(profile, PROFILES["fast"]))
    if ports:
        if "--top-ports" in args:
            i = args.index("--top-ports")
            del args[i:i + 2]
        if "-p-" in args:
            args.remove("-p-")
        args += ["-p", ports]
    args += ["-oX", xml_out] + list(targets)
    return args


def run(targets, profile="fast", ports=None, nmap="nmap"):
    if not available(nmap):
        raise RuntimeError(f"{nmap} not found; install nmap or scan then pass the result with --import")
    args = command(targets, profile, ports, nmap)
    proc = subprocess.run(args, capture_output=True, text=True)
    if not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or "nmap produced no output")
    return proc.stdout


_PCT = re.compile(r"([A-Za-z][\w /]*?) Timing: About ([\d.]+)% done")
_STAT = re.compile(r"Stats: (\S+) elapsed; \d+ hosts completed \((\d+) up\)(?:, \d+ undergoing (.+?))?$")


def run_live(targets, profile="fast", ports=None, nmap="nmap", on_progress=None):
    if not available(nmap):
        raise RuntimeError(f"{nmap} not found; install nmap or scan then pass the result with --import")
    fd, path = tempfile.mkstemp(prefix="netscope-", suffix=".xml")
    os.close(fd)
    try:
        args = command(targets, profile, ports, nmap, path) + ["--stats-every", "2s"]
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        for line in proc.stderr:
            if not on_progress:
                continue
            m = _PCT.search(line)
            if m:
                on_progress(float(m.group(2)), m.group(1).strip())
                continue
            s = _STAT.search(line.strip())
            if s:
                phase = s.group(3) or "scanning"
                on_progress(None, f"{phase} ({s.group(1)} elapsed)")
        proc.wait()
        with open(path, encoding="utf-8") as f:
            xml = f.read()
        if not xml.strip():
            raise RuntimeError("nmap produced no output")
        return xml
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def discover(target, nmap="nmap"):
    if not available(nmap):
        raise RuntimeError(f"{nmap} not found; install nmap to sweep for live hosts")
    proc = subprocess.run([nmap, "-sn", "-oX", "-", target], capture_output=True, text=True)
    if not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or "nmap produced no output")
    return proc.stdout


def local_networks():
    nets = []
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"],
                             capture_output=True, text=True).stdout
    except OSError:
        return nets
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 4:
            nets.append((parts[1], parts[3]))
    return nets
