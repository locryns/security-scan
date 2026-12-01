# security-scan

Agent prompt for OpenAI Codex with Daybreak Blue access. The agent runs on a
machine and checks whether rootkits, malware, spyware, stalkerware or other
unwanted tools were installed without the owner's knowledge.

The agent is read-only. It collects evidence, analyzes it, and writes a report.
It proposes remediation but never executes it.

Use it only on machines you own or are authorized to investigate.

## Contents

| File | Role |
|---|---|
| `START.md` | Machine preparation and launch prompt |
| `AGENTS.md` | Common protocol: hard rules, phases, severity, verdict, report format. Codex loads it automatically |
| `playbooks/macos.md` | macOS checks, standard and deep levels |
| `playbooks/windows.md` | Windows checks, standard and deep levels |
| `playbooks/linux.md` | Linux checks, standard and deep levels |
| `tools.md` | Allowed third-party tools, official sources, verification method |
| `schema/findings.schema.json` | JSON Schema of `findings.json` |

## Supported systems

- macOS 13 Ventura and later, Apple Silicon and Intel.
- Windows 10 22H2 and Windows 11, x64 and ARM64.
- Linux with systemd: Debian / Ubuntu, Fedora / RHEL and derivatives, Arch.

Mobile devices are out of scope. For iOS and Android stalkerware or spyware,
use the Mobile Verification Toolkit (MVT, https://github.com/mvt-project/mvt).

## Requirements

- Daybreak Blue access on the OpenAI account (Trusted Access for Cyber).
  Individual access requires a FIDO2 hardware security key.
- Codex app or CLI on the machine to scan:
  - ChatGPT sign-in: Codex app 26.908.40834 or later;
  - API key: Codex 26.1013.0 or later.
- Git, to clone this repository.

## Codex configuration

1. Model: **GPT-6 Sol**. Under Daybreak Blue, GPT-6 Sol, GPT-6 Luna, GPT-5.6
   Sol and GPT-5.5 have reduced refusals for defensive work. GPT-6.1, GPT-6.2
   and Astra keep standard safeguards under Blue (they need Daybreak Red), so
   do not use them for this prompt.
2. Turn the **Daybreak** toggle ON in the Advanced model picker. It is off by
   default. Do not use the deprecated `gpt-daybreak-blue-latest` alias.
3. Approvals: `on-request`. The agent asks before `sudo` / elevation, network
   access and tool downloads.
4. Sandbox: `workspace-write`, with the output directory writable:
   `~/security-scan-reports` (or `%USERPROFILE%\security-scan-reports`).
5. Network: allow it only when the agent asks, for tool downloads and hash
   lookups.

Example `~/.codex/config.toml` profile (adapt key names to your Codex
version):

```toml
[profiles.security-scan]
model = "gpt-6-sol"
approval_policy = "on-request"
sandbox_mode = "workspace-write"

[profiles.security-scan.sandbox_workspace_write]
writable_roots = ["~/security-scan-reports"]
network_access = false
```

Through the Responses API, the equivalent setting is
`access_programs.cyber = "daybreak_blue"`.

## Usage

```sh
git clone git@github.com:locryns/security-scan.git
cd security-scan
codex --profile security-scan "Lance le scan."
```

The agent then:

1. detects the OS;
2. asks for the level (`standard` by default, or `deep`) and any specific
   suspicion;
3. loads the matching playbook;
4. collects, runs the approved tools, analyzes, and looks up hashes if allowed;
5. writes the report and proposes a cleanup of the tools it added.

On macOS, grant Full Disk Access to the terminal or Codex app when the agent
asks. Several checks (TCC, Mail, Safari data, KnockKnock) fail without it.

## Levels

| Level | Duration | Coverage |
|---|---|---|
| `standard` | about 20 to 40 min | Persistence, processes, network, binary signatures, accounts, privacy permissions, browser extensions, MDM profiles, certificates, logs, YARA on hot paths |
| `deep` | hours | Standard, plus full antivirus scan, full YARA scan, rootkit cross-checks, artifact collection (Aftermath / UAC), optional memory acquisition, timeline |

## Output

Reports are written outside this repository:

```
~/security-scan-reports/<hostname>-<YYYYMMDDTHHMMSSZ>/
├── report.md          # report in French
├── findings.json      # follows schema/findings.schema.json
├── commands.log
├── artifacts/
│   └── SHA256SUMS
└── tools/
```

Reports contain sensitive data (accounts, paths, keys, history). Never commit
them. `.gitignore` blocks common report names as a safety net.

Verdict values: `clean`, `suspicious`, `compromised`. A `clean` verdict means
no evidence was found. It does not prove the machine is clean.

## Limits

- A scan run on a compromised host can be deceived. A kernel rootkit or
  bootkit can hide files, processes, connections and modules from every tool
  on that host.
- After a `high` or `critical` finding, prefer an offline analysis (trusted
  boot media or disk image analyzed on another machine) or a reinstall from
  trusted media.
- Firmware implants are out of scope.
- The agent depends on the model following `AGENTS.md`. Review
  `commands.log` and approve each elevation and download consciously.
- Tool versions in `tools.md` date from December 2026. The agent checks the
  current version on the official source at run time.
