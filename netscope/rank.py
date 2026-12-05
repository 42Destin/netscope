from .model import Finding

CLEARTEXT = {
    "telnet": ("Telnet exposed (cleartext credentials)", 7.5,
               "Credentials and session data travel unencrypted. Sniff the segment (tcpdump/wireshark) to confirm, and recommend disabling in favour of SSH.", ""),
    "ftp": ("FTP exposed (cleartext, check anonymous)", 5.0,
            "FTP sends credentials in clear. Test anonymous login (anonymous:anonymous) and capture traffic to confirm exposure.", "ftp-anon"),
    "http": ("HTTP served without TLS", 3.5,
             "Traffic is unencrypted. Enumerate paths with ffuf/gobuster and look for admin panels or default credentials.", ""),
    "rlogin": ("rlogin exposed", 7.0,
               "Legacy trust-based remote login, frequently abusable. Should be disabled.", ""),
    "rsh": ("rsh exposed", 7.0,
            "Legacy remote shell with weak host-based trust. Should be disabled.", ""),
    "vnc": ("VNC exposed", 6.5,
            "Remote desktop. Test for missing or weak authentication and known VNC auth bypasses.", ""),
    "ms-wbt-server": ("RDP exposed", 5.5,
                      "Check for Network Level Authentication, weak credentials and BlueKeep (CVE-2019-0708) on old Windows.", ""),
    "microsoft-ds": ("SMB exposed", 5.5,
                     "Enumerate shares (smbclient -L //<ip>), check for SMBv1 and MS17-010 / EternalBlue.", "smb-vuln-ms17-010"),
    "netbios-ssn": ("SMB/NetBIOS exposed", 5.0,
                    "Enumerate with enum4linux and smbclient; check null sessions and SMBv1.", "smb-vuln-ms17-010"),
    "redis": ("Redis exposed", 7.0,
              "If unauthenticated, Redis config writes lead to RCE. Confirm with redis-cli -h <ip> ping, then check CONFIG GET dir.", ""),
    "mongodb": ("MongoDB exposed", 6.5,
                "Often unauthenticated. Connect with mongosh and list databases to confirm data exposure.", ""),
    "memcached": ("Memcached exposed", 5.5,
                  "Abusable for reflection/amplification and cache disclosure. Confirm with memcached stats over the exposed port.", ""),
}


def exposure(host, service):
    key = service.name.lower()
    if key not in CLEARTEXT:
        return []
    title, cvss, howto, nse = CLEARTEXT[key]
    return [Finding(
        host=host.ip, port=service.port, proto=service.proto, service=service.banner(),
        title=title, cve="", cvss=cvss, access="remote", confidence="exposure", kev=False,
        exploit={"public": False, "msf": "", "edb": ""}, howto=howto, refs=[], nse=nse,
    )]


def score(f):
    s = f.cvss * 7.0
    if f.exploit.get("public"):
        s += 12
    if f.exploit.get("msf"):
        s += 6
    if f.kev:
        s += 10
    if "unauth" in f.access:
        s += 6
    if "remote" in f.access:
        s += 4
    if f.confidence == "possible":
        s *= 0.7
    elif f.confidence == "exposure":
        s *= 0.8
    return int(min(100, round(s)))


def severity(value):
    if value >= 85:
        return "critical"
    if value >= 65:
        return "high"
    if value >= 40:
        return "medium"
    return "low"


def enrich(findings):
    for f in findings:
        f.score = score(f)
        f.severity = severity(f.score)
    findings.sort(key=lambda f: (f.score, f.cvss), reverse=True)
    return findings
