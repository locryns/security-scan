# Windows playbook

Supported: Windows 10 22H2 and Windows 11, x64 and ARM64.

Use PowerShell 5.1 or 7. Save every output under `artifacts\<section>\`.
Commands marked `[admin]` need an elevated PowerShell. Ask the operator before
the first elevation. Prefer `Export-Csv` / `ConvertTo-Json` for raw outputs.

Set the output variable once:

```powershell
$Out = "$env:USERPROFILE\security-scan-reports\$env:COMPUTERNAME-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
New-Item -ItemType Directory -Force "$Out\artifacts","$Out\tools" | Out-Null
```

## Standard level

### 1. Context and security posture

```powershell
Get-ComputerInfo | Select-Object OsName,OsVersion,OsBuildNumber,OsArchitecture,CsName,OsLastBootUpTime
Get-MpComputerStatus                                    # Defender state, signature age, tamper protection
Get-MpPreference | Select-Object Exclusion*,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,PUAProtection
Get-MpThreatDetection; Get-MpThreat                     # past detections
Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct
Confirm-SecureBootUEFI                                  # [admin]
Get-BitLockerVolume                                     # [admin]
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction
Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15
```

Flag as `high`: Defender real-time protection disabled without another AV,
Defender exclusions on user-writable paths or on `*.exe`, tamper protection
off, UAC disabled. Defender exclusions are a common malware persistence aid.

### 2. Accounts

```powershell
Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordLastSet,Description
Get-LocalGroupMember Administrators
Get-LocalGroupMember 'Remote Desktop Users' -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' | Select-Object fDenyTSConnections
Get-Service sshd,TermService,WinRM -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType
Get-ChildItem C:\ProgramData\ssh\administrators_authorized_keys,$env:USERPROFILE\.ssh -ErrorAction SilentlyContinue
cmdkey /list
dsregcmd /status                                         # Entra / domain join state
```

Flag: unknown local or admin accounts, accounts hidden via `SpecialAccounts`,
RDP / OpenSSH / WinRM enabled without operator knowledge, unknown SSH keys.

### 3. Persistence

Native enumeration:

```powershell
# Run keys and common autostart locations
$runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
  'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager',
  'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
foreach ($k in $runKeys) { "== $k"; Get-ItemProperty $k -ErrorAction SilentlyContinue }
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" -Force
Get-ScheduledTask | Where-Object State -ne 'Disabled' | ForEach-Object {
  [pscustomobject]@{Path=$_.TaskPath+$_.TaskName; Author=$_.Author; Actions=($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '}
} | Export-Csv "$Out\artifacts\scheduled_tasks.csv" -NoTypeInformation
Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName | Export-Csv "$Out\artifacts\services.csv" -NoTypeInformation
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter          # [admin] WMI persistence
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' | Select-Object 'Authentication Packages','Security Packages','Notification Packages'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' -ErrorAction SilentlyContinue
Get-Content $PROFILE.AllUsersAllHosts,$PROFILE.CurrentUserAllHosts,$PROFILE -ErrorAction SilentlyContinue
```

For each persistent binary:

```powershell
Get-AuthenticodeSignature <path> | Select-Object Status,SignerCertificate
Get-FileHash -Algorithm SHA256 <path>
Get-Item <path> | Select-Object CreationTimeUtc,LastWriteTimeUtc
Get-Item <path> -Stream * | Where-Object Stream -ne ':$DATA'     # Zone.Identifier, ADS
```

Third-party (ask first, see `tools.md`): **Autoruns** (`autorunsc64.exe
-accepteula -a * -c -h -s -m -nobanner`, add `-v -vt` only after VirusTotal
approval; `-m` hides Microsoft entries) is the reference persistence
inventory. Save the CSV to `artifacts\autoruns.csv`.

Flag: binaries in `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData`,
`C:\Users\Public`; unsigned persistent binaries; `powershell -enc`,
`mshta`, `rundll32` with odd DLLs, `regsvr32 /i:http`, `wscript`/`cscript`
on scripts in user folders; IFEO `Debugger` values; Winlogon `Shell` or
`Userinit` modified; unknown LSA packages; any WMI event consumer.

### 4. Drivers

```powershell
Get-CimInstance Win32_SystemDriver | Select-Object Name,State,StartMode,PathName | Export-Csv "$Out\artifacts\drivers.csv" -NoTypeInformation
driverquery /v /fo csv > "$Out\artifacts\driverquery.csv"
```

Third-party: **Sigcheck** (`sigcheck64.exe -accepteula -u -e -s -c
C:\Windows\System32\drivers`) lists unsigned drivers. Flag unsigned drivers
and drivers outside `System32\drivers`. Cross-check vulnerable drivers against
the Microsoft vulnerable driver blocklist state
(`HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config`, `VulnerableDriverBlocklistEnable`).

### 5. Processes

```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate |
  Export-Csv "$Out\artifacts\processes.csv" -NoTypeInformation
```

For each non-Microsoft process: signature, path, parent. Flag unsigned
processes in user-writable paths, `svchost.exe` outside `System32` or with a
wrong parent (not `services.exe`), `lsass.exe` duplicates, names imitating
system binaries (`scvhost`, `lsas`), LOLBins with network or encoded
arguments.

Third-party (ask first): **Process Explorer** for interactive review is not
needed; prefer **Sigcheck** on process images and **Autoruns**.

### 6. Network

```powershell
Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,
  @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}} |
  Export-Csv "$Out\artifacts\tcp.csv" -NoTypeInformation
Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess
Get-DnsClientCache
Get-Content C:\Windows\System32\drivers\etc\hosts
netsh winhttp show proxy
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL
Get-DnsClientServerAddress
Get-NetFirewallRule -Enabled True -Direction Inbound | Where-Object Action -eq Allow | Select-Object DisplayName,Profile,Program
netsh interface portproxy show all
```

Flag: unknown listeners, outbound connections from unsigned or user-path
processes, proxy / PAC settings, DNS overrides, `portproxy` rules, inbound
allow rules for unknown programs.

### 7. Certificates, policies and management

```powershell
Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root | Select-Object Subject,Issuer,Thumbprint,NotBefore
Get-ChildItem Cert:\LocalMachine\AuthRoot | Measure-Object
gpresult /r                                              # [admin] for computer scope
Get-ChildItem 'HKLM:\SOFTWARE\Policies' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 300 Name
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue   # MDM enrollments
```

Flag: root certificates added recently or by unknown issuers (TLS
interception), MDM enrollments or policies the operator does not know.

### 8. Privacy permissions

```powershell
Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam','HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone' -Recurse |
  Get-ItemProperty | Select-Object PSChildName,Value,LastUsedTimeStart,LastUsedTimeStop
```

Convert `LastUsedTime*` FILETIME values to UTC. Flag camera or microphone use
by unknown applications, especially non-packaged apps under `NonPackaged`.

### 9. Installed software and binaries

```powershell
Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Select-Object DisplayName,Publisher,InstallDate,InstallLocation | Sort-Object InstallDate -Descending | Export-Csv "$Out\artifacts\installed.csv" -NoTypeInformation
Get-AppxPackage -AllUsers | Select-Object Name,Publisher,InstallLocation   # [admin] for -AllUsers
$since = (Get-Date).AddDays(-90)
Get-ChildItem $env:TEMP,$env:APPDATA,$env:LOCALAPPDATA,C:\ProgramData,C:\Users\Public -Recurse -Force -Include *.exe,*.dll,*.ps1,*.vbs,*.js,*.hta,*.bat,*.scr -ErrorAction SilentlyContinue |
  Where-Object LastWriteTime -gt $since | Select-Object FullName,Length,CreationTimeUtc,LastWriteTimeUtc | Export-Csv "$Out\artifacts\recent_executables.csv" -NoTypeInformation
```

Flag known remote access tools and stalkerware brands the operator does not
recognize, "cleaner" / "driver updater" / PDF tools that persist, and
executables in user-writable paths that persist or listen.

### 10. Browsers

For Chrome, Edge, Brave (`%LOCALAPPDATA%\<vendor>\User Data\*\Extensions\*\*\manifest.json`)
and Firefox (`%APPDATA%\Mozilla\Firefox\Profiles\*\extensions.json`):

- list extensions with name, id, version and permissions;
- policies: `HKLM:\SOFTWARE\Policies\Google\Chrome`, `...\Microsoft\Edge`,
  `...\BraveSoftware\Brave`, `...\Mozilla\Firefox`
  (`ExtensionInstallForcelist` especially);
- shortcuts (`.lnk`) of browsers with appended URLs or arguments.

Flag extensions with `<all_urls>`, `webRequest`, `cookies`, `nativeMessaging`
or `debugger` that the operator did not install, and any force-installed
extension.

### 11. Event logs (last 7 days by default, or around the suspected date)

```powershell
$start = (Get-Date).AddDays(-7)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4648,4672,4720,4722,4732,4738,1102; StartTime=$start} -ErrorAction SilentlyContinue   # [admin]
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045,7040,104; StartTime=$start}          # service installs, log cleared
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,140,141; StartTime=$start} -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$start} -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,5001,5007,5013; StartTime=$start} -ErrorAction SilentlyContinue
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; StartTime=$start} -ErrorAction SilentlyContinue
```

Flag: log cleared (1102, 104), new services (7045) with odd paths, new users
or admin group changes, Defender configuration changes (5007) or protection
disabled (5001), suspicious script blocks (4104), RDP logons from unknown
addresses.

Third-party (ask first): **Hayabusa** (`hayabusa dfir-timeline -t csv -l -w
-o "$Out\artifacts\hayabusa.csv"` `[admin]`, or `-d` on copied logs; check
`hayabusa help` first because subcommands changed across versions) and/or **Chainsaw**
(`chainsaw hunt <evtx dir> -s sigma/ --mapping mappings/sigma-event-logs-all.yml`)
for Sigma-based detection. Defender may flag the rule files; tell the
operator before running.

### 12. Defender quick scan (read-only)

Do not start a Defender scan with remediation. `Start-MpScan` remediates
according to the configured default actions, so do not run it. Report past
detections from `Get-MpThreatDetection` instead, and propose a scan in the
remediation section.

### 13. YARA on hot paths

With operator approval, run **Loki-RS** (`loki --no-procs` for files, then
with process scanning `[admin]`) or **YARA** with YARA-Forge Core on:
`%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData`, `C:\Users\Public`,
`Downloads`, binaries referenced by persistence entries.

## Deep level

Everything in standard, plus:

1. **Full Loki-RS scan** including process memory `[admin]`, or **THOR Lite**
   if the operator has a license file.
2. **Full Hayabusa timeline** on all event logs, plus `logon-summary`.
3. **Autoruns with VirusTotal hash lookups** (`-v -vt`), only after operator
   approval for network lookups.
4. **Sigcheck** on `C:\Windows\System32` and user-writable trees:
   `sigcheck64 -accepteula -u -e -s -c -h <dir>` (unsigned files only).
5. **Rootkit-oriented checks**:
   - compare `Get-Process` with `Get-CimInstance Win32_Process` and with
     `tasklist /v`;
   - compare `Get-NetTCPConnection` with `netstat -ano`;
   - compare `Get-ChildItem -Force` with `cmd /c dir /a` on persistence
     folders;
   - check Secure Boot, Code Integrity and HVCI state;
   - `Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational'`
     for blocked or unsigned driver loads.
   Any discrepancy is `high`.
6. **Memory acquisition** (optional, ask first, needs disk space equal to
   RAM): acquisition tools load a kernel driver. Use only a tool listed in
   `tools.md`. Do not analyze the dump on the host; record its path and hash
   and recommend offline analysis with Volatility 3.
7. **Timeline**: Prefetch (`C:\Windows\Prefetch`, `[admin]`), Amcache
   (`C:\Windows\appcompat\Programs\Amcache.hve`, copy only), ShimCache via
   Chainsaw `analyse shimcache`, merged with event logs.

Always show the rootkit limit from `AGENTS.md` for this level.
