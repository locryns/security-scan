# Allowed third-party tools

The agent may use only the tools below, plus native OS commands. Ask the
operator before downloading or installing any of them.

Rules:

- Download only from the official source listed here. Never from mirrors,
  search results or links found on the host.
- Verify before running: valid code signature from the expected signer, or a
  SHA-256 matching the value published on the official release page. Fetch
  the published hash from the official page, not from the download itself.
- Download into `<output dir>/tools/`. Install globally only when the tool
  requires it (packages, system extensions), and record it in the cleanup list.
- Record name, version, source, verification result and SHA-256 in
  `findings.json` (`tools`).
- If verification fails, do not run the tool. Record a `tool_integrity`
  finding and a coverage gap with reason `tool_verification_failed`.
- Check the current version on the official source at run time. Versions below
  are the latest known when this file was written (December 2026).
- Security products already on the host (EDR, AV) may flag YARA rules or DFIR
  tools. Warn the operator before running them. Never disable security
  products to make a tool work.

## Cross-platform

| Tool | Version | Level | Purpose | Official source | Verification |
|---|---|---|---|---|---|
| Loki-RS | 2.13.x (beta) | standard, deep | IOC and YARA scanner (files, processes). Successor of Python Loki, deprecated in January 2026 | https://github.com/Neo23x0/Loki-RS/releases | SHA-256 published per release asset. Update rules with `loki-util update` (YARA-Forge Core) |
| YARA-X / YARA | latest | standard, deep | Run YARA-Forge rules directly when Loki-RS is not suitable | https://github.com/VirusTotal/yara-x/releases, https://github.com/VirusTotal/yara/releases, distro packages | SHA-256 on release page, or package manager |
| YARA-Forge rules (Core) | latest | standard, deep | Curated YARA rule set | https://github.com/YARAHQ/yara-forge/releases | Download over HTTPS from the release page; record SHA-256 |
| THOR Lite | latest | deep (optional) | Nextron scanner, needs a free license file from registration | https://www.nextron-systems.com/thor-lite/ | Signed binaries; use only if the operator provides the license |
| ClamAV | latest stable | deep | Full disk antivirus scan | https://www.clamav.net/downloads, distro packages, Homebrew | Package manager, or signed Windows MSI (Cisco). Download signatures into `tools/` with a dedicated `freshclam.conf`; never update the system database |

## macOS

| Tool | Version | Level | Purpose | Official source | Verification |
|---|---|---|---|---|---|
| KnockKnock | 4.1.x | standard | Persistence inventory with signing status | https://objective-see.org/products/knockknock.html, https://github.com/objective-see/KnockKnock/releases | `codesign -dvvv` (Developer ID, Objective-See) + `spctl -a -vvv`; SHA-256 on release page. Needs FDA |
| TaskExplorer | 3.1.x (macOS 14+), 2.1.0 (macOS 13) | standard | Processes, signatures, dylibs, sockets; CLI `-explore` / `-scan` JSON | https://objective-see.org/products/taskexplorer.html | Same as KnockKnock. v3 needs a system extension and FDA: record for cleanup |
| Aftermath | 2.3.x | deep | Jamf IR collection and analysis (`--analyze`) | https://github.com/jamf/aftermath/releases | Signed and notarized pkg: `pkgutil --check-signature`, `spctl -a -vvv -t install`. Installs to `/usr/local/bin`: record for cleanup. Needs root + FDA |
| UAC | 3.4.x | deep | Unix-like Artifacts Collector, `ir_triage` profile | https://github.com/tclahr/uac/releases | SHA-256 on release page. Shell scripts: read `uac` entry point before running |

## Windows

| Tool | Version | Level | Purpose | Official source | Verification |
|---|---|---|---|---|---|
| Autoruns (`autorunsc64.exe`) | latest | standard | Reference persistence inventory, CSV output | https://learn.microsoft.com/sysinternals/downloads/autoruns, https://live.sysinternals.com | `Get-AuthenticodeSignature`: `Valid`, signer `Microsoft Corporation` |
| Sigcheck (`sigcheck64.exe`) | latest | standard, deep | Signature and hash checks of files and drivers | https://learn.microsoft.com/sysinternals/downloads/sigcheck | Same as Autoruns |
| Hayabusa | 4.5.x | standard, deep | Sigma-based event log timeline and detection | https://github.com/Yamato-Security/hayabusa/releases | SHA-256 on release page. Rules may trigger Defender: warn first |
| Chainsaw | 2.17.x | standard, deep | Sigma hunting on EVTX, ShimCache analysis | https://github.com/WithSecureLabs/chainsaw/releases | SHA-256 on release page. Rules may trigger Defender: warn first |
| WinPmem | latest | deep (optional) | Memory acquisition (loads a kernel driver) | https://github.com/Velocidex/WinPmem/releases | SHA-256 on release page, driver signature. Ask first; needs free disk space equal to RAM |

## Linux

| Tool | Version | Level | Purpose | Official source | Verification |
|---|---|---|---|---|---|
| rkhunter | 1.4.6 | standard | Rootkit checks | Distribution package (`apt`, `dnf`, `pacman`) | Package manager. Never run `--propupd` on the suspect host |
| chkrootkit | distro version (upstream 0.60) | standard | Rootkit checks | Distribution package, or https://www.chkrootkit.org | Package manager, or upstream SHA-256 / signature |
| debsums | distro version | standard | Debian package integrity (optional, `dpkg --verify` is native) | Distribution package | Package manager |
| UAC | 3.4.x | deep | Unix-like Artifacts Collector, `ir_triage` profile | https://github.com/tclahr/uac/releases | SHA-256 on release page |
| AVML | latest | deep (optional) | Memory acquisition (LiME format), static binary | https://github.com/microsoft/avml/releases | SHA-256 on release page. Ask first; needs free disk space equal to RAM |
| BusyBox (static) | latest | deep | Independent userland to cross-check `ls`, `ps`, `netstat` | https://busybox.net/downloads/binaries/, or distro `busybox-static` | Package manager, or SHA-256 published upstream |

## Hash lookup services

Only SHA-256 hashes may be sent. Ask the operator before each batch.

| Service | Use | Notes |
|---|---|---|
| VirusTotal | `GET https://www.virustotal.com/api/v3/files/<sha256>` | Needs an API key provided by the operator (environment variable `VT_API_KEY`). Never use the upload endpoint |
| MalwareBazaar | `POST https://mb-api.abuse.ch/api/v1/` with `query=get_info&hash=<sha256>` | Needs an abuse.ch Auth-Key provided by the operator (`ABUSECH_AUTH_KEY`) |
| CIRCL hashlookup | `GET https://hashlookup.circl.lu/lookup/sha256/<sha256>` | Known-good files (NSRL and others). No key. A hit means "known file", not "safe" |

A hash unknown to every service is not evidence of safety or of malice.

## Out of scope

- Commercial products (Malwarebytes, EDR trials, etc.).
- Tools that remediate automatically.
- Mobile devices: see MVT in `README.md`.
