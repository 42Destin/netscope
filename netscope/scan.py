import ipaddress
import os
import pty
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


def _emit(line, on_progress):
    m = _PCT.search(line)
    if m:
        on_progress(float(m.group(2)), m.group(1).strip())
        return
    s = _STAT.search(line.strip())
    if s:
        on_progress(None, f"{s.group(3) or 'scanning'} ({s.group(1)} elapsed)")


def run_live(targets, profile="fast", ports=None, nmap="nmap", on_progress=None):
    if not available(nmap):
        raise RuntimeError(f"{nmap} not found; install nmap or scan then pass the result with --import")
    fd, path = tempfile.mkstemp(prefix="netscope-", suffix=".xml")
    os.close(fd)
    argv = command(targets, profile, ports, nmap, path) + ["--stats-every", "1s"]
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)
        except OSError:
            os._exit(127)
    buf = ""
    try:
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk.decode("utf-8", "replace").replace("\r", "\n")
            lines = buf.split("\n")
            buf = lines.pop()
            if on_progress:
                for ln in lines:
                    _emit(ln, on_progress)
    finally:
        os.close(master)
        os.waitpid(pid, 0)
    try:
        with open(path, encoding="utf-8") as f:
            xml = f.read()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if not xml.strip():
        raise RuntimeError("nmap produced no output")
    return xml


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


def default_network():
    try:
        out = subprocess.run(["ip", "-o", "-4", "route", "show", "default"],
                             capture_output=True, text=True).stdout
    except OSError:
        return None
    m = re.search(r"\bdev (\S+)", out)
    dev = m.group(1) if m else None
    for iface, cidr in local_networks():
        if iface == dev:
            try:
                return str(ipaddress.ip_interface(cidr).network)
            except ValueError:
                return None
    return None
