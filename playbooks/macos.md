# macOS playbook

Supported: macOS 13 Ventura and later, Apple Silicon and Intel.

Save every output under `artifacts/<section>/`. Commands marked `[root]` need
`sudo`. Commands marked `[FDA]` need Full Disk Access for the terminal running
Codex (System Settings > Privacy & Security > Full Disk Access). Ask the
operator before the first `sudo` and before requesting FDA.

## Standard level

### 1. Context and security posture

```sh
sw_vers; uname -a; hostname; uptime
sysctl -n machdep.cpu.brand_string hw.model
csrutil status                       # SIP must be enabled
spctl --status                       # Gatekeeper must be enabled
fdesetup status                      # FileVault
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
system_profiler SPSoftwareDataType SPHardwareDataType
last -20 ; last reboot | head
softwareupdate --history | tail -20
```

Flag as `high`: SIP disabled or Gatekeeper disabled without an operator
explanation.

On Apple Silicon, `bputil -d` `[root]` shows the boot security policy. Flag
"Permissive Security" or third-party kernel extensions allowed if the operator
did not enable them.

### 2. Accounts

```sh
dscl . list /Users UniqueID | awk '$2 >= 500 || $2 == 0'
dscl . read /Groups/admin GroupMembership
dscacheutil -q user | grep -A3 -B3 -E 'uid: (0|5[0-9]{2})'
ls -la /Users
sudo ls -la /var/root/.ssh 2>/dev/null           # [root]
for u in /Users/*; do ls -la "$u/.ssh" 2>/dev/null; cat "$u/.ssh/authorized_keys" 2>/dev/null; done
systemsetup -getremotelogin                      # [root]
launchctl print-disabled system | grep -i -E 'ssh|screensharing|ARD'
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -query 2>/dev/null || true
```

Flag: hidden users (`IsHidden`), unknown admin accounts, enabled Remote Login
or Screen Sharing / Remote Management the operator did not enable, unknown SSH
keys.

### 3. Persistence

Native enumeration:

```sh
ls -la@ /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents
ls -la /System/Library/LaunchDaemons | wc -l      # baseline only, SSV-protected
sfltool dumpbtm                                   # [root] Background Task Management: login items, agents, daemons
crontab -l; sudo crontab -l; ls -la /usr/lib/cron/tabs /etc/periodic/* 2>/dev/null
cat /etc/launchd.conf 2>/dev/null
ls -la /Library/StartupItems 2>/dev/null
ls -la /Library/Security/SecurityAgentPlugins     # authorization plugins
security authorizationdb read system.login.console 2>/dev/null
ls -la /Library/Spotlight ~/Library/Spotlight /Library/QuickLook ~/Library/QuickLook 2>/dev/null
ls -la /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly
cat /etc/rc.common /etc/rc.local /etc/emond.d/rules/* 2>/dev/null
defaults read com.apple.loginwindow LoginHook 2>/dev/null; sudo defaults read com.apple.loginwindow LogoutHook 2>/dev/null
ls -la ~/.zshrc ~/.zprofile ~/.zshenv ~/.bash_profile ~/.bashrc /etc/zshrc /etc/profile 2>/dev/null
```

For each LaunchAgent / LaunchDaemon plist outside `/System`:

```sh
plutil -p <plist>                                  # Program / ProgramArguments, RunAtLoad, KeepAlive
codesign -dvvv --verbose=4 <binary> 2>&1
codesign --verify --deep --strict <binary> 2>&1
spctl -a -vvv -t exec <binary> 2>&1                # notarization assessment
shasum -a 256 <binary>
xattr -l <binary>                                  # com.apple.quarantine origin
stat -f '%SB %Sm %N' <binary>                      # birth and modification times
```

Third-party (ask first, see `tools.md`): **KnockKnock** for a full
persistence inventory with signing status, and optional VirusTotal hash
lookups only after operator approval.

Flag: random or impersonating labels (`com.apple.*` outside `/System`),
binaries in `/tmp`, `/Users/Shared`, `~/Library/Application Support` hidden
folders, dot-directories, unsigned or ad-hoc signed persistent binaries,
scripts run via `osascript`, `curl | sh`, `python -c`, base64 blobs.

### 4. Kernel and system extensions

```sh
systemextensionsctl list
kmutil showloaded --list-only 2>/dev/null | grep -v com.apple
kextstat 2>/dev/null | grep -v com.apple            # Intel / older systems
ls -la /Library/Extensions /Library/SystemExtensions 2>/dev/null
```

Flag any non-Apple kext or system extension the operator does not recognize
(endpoint security, network extension, driver).

### 5. Processes

```sh
ps auxww -o pid,ppid,user,lstart,command
lsof -nP +c0 2>/dev/null | head -5000              # [root] for full view
```

For each non-Apple process: path, signature (`codesign -dv`), parent,
start time. Flag processes whose binary is deleted, lives in temporary or
hidden locations, is unsigned, or masquerades as a system name.

Third-party (ask first): **TaskExplorer** (macOS 14+: v3.x, needs a system
extension and FDA; macOS 13: v2.1.0) gives signing status, loaded dylibs and
network sockets per process.

### 6. Network

```sh
lsof -nP -iTCP -sTCP:LISTEN; lsof -nP -iUDP        # [root] for all users
lsof -nP -iTCP -sTCP:ESTABLISHED
netstat -anv -p tcp | head -200
scutil --dns; scutil --proxy
networksetup -listallnetworkservices
networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r s; do
  echo "== $s"; networksetup -getwebproxy "$s"; networksetup -getsecurewebproxy "$s"
  networksetup -getsocksfirewallproxy "$s"; networksetup -getautoproxyurl "$s"; networksetup -getdnsservers "$s"
done
cat /etc/hosts
ls -la /etc/resolver 2>/dev/null
pfctl -s rules 2>/dev/null                          # [root]
```

Flag: unknown listeners, connections to raw IPs on unusual ports from
non-browser processes, PAC / proxy settings, DNS overrides, `/etc/hosts`
entries redirecting security or update domains.

### 7. MDM, configuration profiles and certificates

```sh
profiles status -type enrollment
sudo profiles show -type configuration -output stdout-xml   # [root]
profiles list -all 2>/dev/null
security find-certificate -a -p /Library/Keychains/System.keychain | openssl x509 -noout -subject -issuer 2>/dev/null
security dump-trust-settings -d 2>&1; security dump-trust-settings 2>&1
```

Flag: MDM enrollment or profiles the operator did not install (classic
stalkerware vector), profiles that install root certificates, VPN, proxy,
content filter or restrict privacy settings; user- or admin-trusted root
certificates the operator does not recognize.

### 8. Privacy permissions (TCC)

`[FDA]` required.

```sh
sqlite3 -readonly "/Library/Application Support/com.apple.TCC/TCC.db" \
  "select service, client, client_type, auth_value, auth_reason, last_modified from access order by service;"
sqlite3 -readonly "$HOME/Library/Application Support/com.apple.TCC/TCC.db" \
  "select service, client, client_type, auth_value, auth_reason, last_modified from access order by service;"
```

Copy the databases to `artifacts/` first, then query the copies.

Flag grants (`auth_value = 2`) for `kTCCServiceAccessibility`,
`kTCCServiceScreenCapture`, `kTCCServiceListenEvent`,
`kTCCServicePostEvent`, `kTCCServiceSystemPolicyAllFiles`,
`kTCCServiceCamera`, `kTCCServiceMicrophone`, `kTCCServiceAppleEvents`,
`kTCCServiceEndpointSecurityClient` to clients the operator does not
recognize. These are the main stalkerware / keylogger signals on macOS.

### 9. Applications and binaries

```sh
system_profiler SPApplicationsDataType -json > artifacts/apps/applications.json
find /Applications ~/Applications -maxdepth 2 -name '*.app' -newermt "$(date -v-90d +%Y-%m-%d)"
mdfind 'kMDItemContentTypeTree == "com.apple.application-bundle"' | grep -v -E '^/(System|Applications)/'
find /Users/Shared /tmp /private/var/tmp ~/Library -type f -perm -111 -newermt "$(date -v-90d +%Y-%m-%d)" 2>/dev/null | head -500
find / -xdev -name '.*' -type f -perm -111 2>/dev/null | grep -v -E '^/(System|Library/Apple)' | head -200   # [root]
sqlite3 -readonly ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 \
  "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch'), LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString from LSQuarantineEvent order by 1 desc limit 300;"
```

Check signature and notarization of every app outside the Mac App Store and
known vendors. Flag known remote access tools and spyware brands, and
"cleaner", "optimizer" or "PDF converter" apps that persist.

### 10. Browsers

For each installed browser (Safari, Chrome, Edge, Brave, Firefox, Arc):

- extensions: `~/Library/Application Support/Google/Chrome/*/Extensions/*/*/manifest.json`
  (same layout for Edge / Brave / Arc), `~/Library/Application Support/Firefox/Profiles/*/extensions.json`,
  Safari: `pluginkit -mAvvv -p com.apple.Safari.web-extension` and
  `~/Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions/Extensions.plist`;
- managed policies: `/Library/Managed Preferences/`, `defaults read com.google.Chrome 2>/dev/null`;
- homepage / search engine hijacks in `Preferences` / `Secure Preferences`.

Flag extensions with `<all_urls>`, `webRequest`, `cookies`, `nativeMessaging`
or `debugger` permissions that the operator did not install, and any
force-installed extension via policy.

### 11. Logs (last 7 days by default, or around the suspected date)

```sh
log show --last 7d --style syslog --predicate 'process == "sudo" OR process == "sshd" OR subsystem == "com.apple.securityd"' > artifacts/logs/auth.txt
log show --last 7d --predicate 'subsystem == "com.apple.TCC" AND eventMessage CONTAINS "Granting"' > artifacts/logs/tcc_grants.txt
log show --last 7d --predicate 'process == "XProtect" OR subsystem == "com.apple.XProtectFramework"' > artifacts/logs/xprotect.txt
log show --last 7d --predicate 'process == "mdmclient" OR subsystem == "com.apple.ManagedClient"' > artifacts/logs/mdm.txt
ls -la /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports
```

Flag XProtect detections, unexpected TCC grants, sudo by unknown users, SSH
logins, unexpected MDM activity.

### 12. XProtect status

```sh
system_profiler SPInstallHistoryDataType | grep -A4 -i xprotect | tail -20
xprotect version 2>/dev/null; xprotect check 2>/dev/null   # macOS 15+
```

Flag outdated XProtect definitions as `low`.

### 13. YARA on hot paths

With operator approval, run **Loki-RS** with `--no-procs` (process scanning is
best-effort on macOS) or **YARA** with the YARA-Forge Core rule set on:
`/Users/*/Library/LaunchAgents`, `/Library/LaunchAgents`,
`/Library/LaunchDaemons`, `/Users/Shared`, `/tmp`, `/private/var/tmp`,
`~/Downloads`, `~/Library/Application Support`, binaries referenced by
persistence entries.

## Deep level

Everything in standard, plus:

1. **Collection with Aftermath** (Jamf, signed pkg, `[root]` + `[FDA]`):
   collect, then `aftermath --analyze <archive>`. Store the archive in
   `artifacts/aftermath/`. Note: the pkg installs to `/usr/local/bin`; record
   it in the cleanup list.
2. **Alternative collection with UAC** (`./uac -p ir_triage <output dir>`
   `[root]`) if Aftermath is not wanted.
3. **Full antivirus scan** with ClamAV (`clamscan -r -i --log=...` on `/Users`,
   `/Applications`, `/Library`, `/private/var`, `/tmp`), using a database
   downloaded into `tools/`, not the system database. Expect hours.
4. **Full Loki-RS / YARA scan** of `/` with `--no-procs`.
5. **Rootkit-oriented checks**:
   - compare `ps` with `launchctl list` and TaskExplorer process list;
   - compare `ls` output with `find` and with `mdfind` on persistence folders;
   - compare `lsof` sockets with `netstat`;
   - verify the sealed system volume: `diskutil apfs list` shows
     `Snapshot Sealed: Yes` for the system volume;
   - `csrutil authenticated-root status` must be enabled.
   Any discrepancy is `high`.
6. **Timeline**: file creation times (`stat -f '%SB'`) of all non-Apple
   persistence targets, apps and quarantine events, merged and sorted, saved
   to `artifacts/timeline.csv`. Highlight the operator's suspected date.
7. **Memory**: live memory acquisition on modern macOS is not practical
   without disabling SIP. Do not disable SIP. Record memory forensics as a
   coverage gap with reason `not_applicable` and explain why.

Always show the rootkit limit from `AGENTS.md` for this level.
