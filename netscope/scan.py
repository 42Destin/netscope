import shutil
import subprocess

PROFILES = {
    "fast": ["-sV", "-T4", "--top-ports", "1000", "-Pn"],
    "top": ["-sV", "-T4", "--top-ports", "100", "-Pn"],
    "full": ["-sV", "-p-", "-T4", "-Pn"],
    "stealth": ["-sS", "-sV", "-T2", "--max-retries", "1", "--scan-delay", "300ms", "-Pn"],
}


def available(nmap):
    return shutil.which(nmap) is not None


def command(targets, profile="fast", ports=None, nmap="nmap"):
    args = [nmap] + list(PROFILES.get(profile, PROFILES["fast"]))
    if ports:
        if "--top-ports" in args:
            i = args.index("--top-ports")
            del args[i:i + 2]
        if "-p-" in args:
            args.remove("-p-")
        args += ["-p", ports]
    args += ["-oX", "-"] + list(targets)
    return args


def run(targets, profile="fast", ports=None, nmap="nmap"):
    if not available(nmap):
        raise RuntimeError(f"{nmap} not found; install nmap or scan then pass the result with --import")
    args = command(targets, profile, ports, nmap)
    proc = subprocess.run(args, capture_output=True, text=True)
    if not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or "nmap produced no output")
    return proc.stdout
