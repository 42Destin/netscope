<div align="center">

<img src="assets/demo.svg" width="100%" alt="netscope demo"/>

<img src="https://img.shields.io/badge/Python-0a0e14?style=for-the-badge&labelColor=0a0e14&logo=python&logoColor=00d4ff"/>
<img src="https://img.shields.io/badge/stdlib_only-0_dependencies-7ddc7d?style=for-the-badge&labelColor=0a0e14"/>
<img src="https://img.shields.io/badge/recon_%E2%86%92_exploitable-e06c75?style=for-the-badge&labelColor=0a0e14"/>

**Turns a network scan into a ranked list of exploitable findings — which host, which service, which CVE, and how you'd use it.**

</div>

## What it does

`netscope` runs an `nmap` service scan (or reads one you already have), then does the part that actually takes judgement:

- **Maps services to known vulnerabilities.** Each detected product and version is matched against a curated knowledge base of real CVEs, with proper version-range matching so an unaffected version is not flagged.
- **Ranks by exploitability, not just CVSS.** The score folds in whether a public exploit or Metasploit module exists, whether the flaw is in the CISA Known Exploited catalogue, and whether it is remote and unauthenticated.
- **Tells you how to use each finding.** `--exploit` prints a step-by-step guide per finding — what it is, how to confirm it, each Metasploit command and what it does — and, when Metasploit can't do it on its own, the same flaw done by hand.
- **Flags exposures, not only CVEs.** Cleartext and often-misconfigured services (telnet, FTP, SMB, Redis, RDP, VNC, MongoDB) are reported with the first checks to run.
- **Separates confirmed from possible.** Version-matched findings are marked `likely`; version-less matches are `possible`, so the report never overstates certainty.

Output is a colored terminal report, JSON, or a Markdown report for a write-up.

## Scope and legal

This is a tool for **authorized** work only: your own networks, a home lab, CTF ranges, or an engagement you have written permission for. Scanning or probing systems you do not own or have permission to test is illegal in most countries.

`netscope` **reports** attack surface and prepares the next step for you; it never exploits on its own. `--verify` runs nmap's safe detection scripts (which confirm a flaw without opening a shell), and `--exploit` / `--rc` write out the Metasploit commands and a resource script for *you* to review and run. The resource script stages every module with a non-destructive `check` and leaves `run` commented out, so nothing fires unless you choose to. There is deliberately no auto-exploitation and no "clean up logs" / anti-forensics feature: a tool that pops boxes or destroys a target's logs on its own is both illegal off your own network and the opposite of real assessment work.

### Acting on a finding

```bash
netscope 192.168.56.0/24 --verify           # prove which findings are real, safely
netscope 192.168.56.0/24 -x                  # step-by-step guide, incl. the by-hand method if Metasploit can't
netscope 192.168.56.0/24 --rc engage.rc      # then: msfconsole -r engage.rc  (after you review it)
netscope 192.168.56.0/24 --msf               # open Metasploit with the checks staged, interactive
```

`--msf` (and option 4 in the menu) launches `msfconsole` with every module loaded and `check`'d, and drops you at the console. It runs the non-destructive checks only; exploiting is one `run` away, typed by you. netscope never fires an exploit on its own.

## Install

```bash
git clone https://github.com/42Destin/netscope && cd netscope
./install.sh
```

That's it — now type `netscope` from anywhere and the menu opens. No Python dependencies; `nmap` is needed to scan. (The installer just drops a small launcher in `~/.local/bin`; there is nothing to uninstall but that one file.)

## Usage

Just run:

```bash
netscope
```

It opens a simple menu — no flags to learn. You scan (your network or a target you type), read the report, then choose to **confirm** the findings (safe detection) or **exploit** (opens Metasploit, staged and ready).

Everything below is also available as a flag for scripting and deeper control (profiles, watch mode, exports), but the menu covers the core scan → confirm → exploit loop.

Or skip the menu entirely. `--auto` detects your network, sweeps it and scans whatever is live; `--watch` keeps doing that on an interval and prints only what changed since last time — a new device, a newly open port, a new finding:

```bash
netscope --auto            # one shot, no prompts
netscope --watch 120       # re-scan every 120s, report changes (Ctrl+C to stop)
```

```
netscope [options] <target ...>

 target              ip, cidr or hostname (nmap target syntax)
 -i, --menu          interactive menu: detect networks, sweep, pick what to scan
 -p, --profile P     fast | top | full | stealth   (default fast)
 --ports SPEC        override ports (nmap -p syntax)
 --import XML        analyze an existing nmap -oX scan instead of scanning
 --auto              auto-detect your network, sweep it, scan the live hosts
 --watch [SECONDS]   re-scan on an interval and report what changed (default 300s)
 --min SEV           hide findings below low | medium | high | critical
 --verify            confirm findings with nmap safe detection scripts (no exploitation)
 -x, --exploit       print a step-by-step exploitation guide (what each command does)
 --rc FILE           write a Metasploit resource script (staged with 'check', 'run' commented out)
 --msf               open Metasploit with the findings staged as checks (you type 'run' to exploit)
 --json FILE         write findings as JSON
 --md FILE           write a Markdown report
 --print-cmd         print the nmap command that would run, and exit
 --nmap PATH         path to the nmap binary
 --no-color
```

Profiles: `fast` (top 1000 ports), `top` (top 100), `full` (all 65535), `stealth` (SYN scan, slow timing, low retries — needs root for `-sS`).

When run in a terminal, netscope streams nmap's live stats into a progress bar so you can see the scan advance; when its output is piped, it stays quiet.

### Examples

```bash
netscope 192.168.56.0/24                 # scan a lab subnet and rank the surface
netscope -p stealth 10.10.10.5           # quiet SYN scan, service detection
netscope 10.10.10.0/24 --min high        # only the findings worth acting on first
netscope --import scan.xml --md out.md    # turn an existing nmap scan into a report
netscope --print-cmd -p full 10.0.0.1     # see exactly what nmap would be run
```

Feeding an existing scan is the offline path — scan once with nmap, analyze as often as you like:

```bash
nmap -sV -oX scan.xml 192.168.56.0/24
netscope --import scan.xml
```

## How it works

| File | Role |
|---|---|
| `scan.py` | builds and runs the nmap command per profile; `--print-cmd` to inspect it |
| `parse.py` | parses nmap XML into a host / service / version model |
| `vulndb.py` | version-range matching of services against the CVE knowledge base |
| `rank.py` | exposure rules plus the exploitability score and severity buckets |
| `report.py` | terminal, JSON and Markdown output |
| `data/vulns.json` | the curated service-to-CVE knowledge base |

The score is `cvss x 7`, plus points for a public exploit, a Metasploit module, CISA-KEV listing, and remote/unauthenticated access, discounted when the match is only `possible`. It is a triage order, not a guarantee — always confirm a finding before relying on it.

## Knowledge base

`data/vulns.json` is a readable list of entries (`product`, `versions`, `cve`, `cvss`, exploit availability, a how-to and references). Adding a vulnerability is one JSON object — no code change.

## Try it

```bash
netscope --import examples/metasploitable.xml
```

A sample scan of a Metasploitable-style host is included so you can see the full report without touching a real network.
