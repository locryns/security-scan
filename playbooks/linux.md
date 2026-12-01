# Linux playbook

Supported: systemd distributions. Debian / Ubuntu, Fedora / RHEL and
derivatives, Arch. x86_64 and ARM64.

Save every output under `artifacts/<section>/`. Commands marked `[root]` need
`sudo`. Ask the operator before the first `sudo`.

Set the output variable once, and reuse it in every later command:

```sh
OUT="$HOME/security-scan-reports/$(hostname -s)-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT/artifacts" "$OUT/tools"
```

Detect the family once and use the matching commands:

```sh
. /etc/os-release; echo "$ID $ID_LIKE $VERSION_ID"
command -v dpkg rpm pacman
```

## Standard level

### 1. Context and security posture

```sh
uname -a; hostnamectl; uptime; cat /etc/os-release
last -x -n 30; journalctl --list-boots | tail -10
cat /proc/sys/kernel/tainted                     # 0 = clean; decode bits below
getenforce 2>/dev/null; sestatus 2>/dev/null     # SELinux
aa-status 2>/dev/null                            # AppArmor [root]
mokutil --sb-state 2>/dev/null                   # Secure Boot
sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope kernel.modules_disabled
systemctl is-active firewalld ufw nftables 2>/dev/null
```

Decode `tainted`: bit 0 (P, proprietary module), bit 12 (O, out-of-tree
module), bit 13 (E, unsigned module). Unsigned or out-of-tree modules the
operator cannot explain (not NVIDIA, VirtualBox, ZFS, DKMS drivers) are
`medium` at least.

### 2. Accounts and authentication

```sh
awk -F: '$3 == 0 || $3 >= 1000 {print}' /etc/passwd
awk -F: '$2 !~ /^[!*]/ && $2 != "" {print $1}' /etc/shadow      # [root] accounts with a password
getent group sudo wheel adm
sudo cat /etc/sudoers; sudo ls -la /etc/sudoers.d; sudo cat /etc/sudoers.d/* 2>/dev/null
for h in /root /home/*; do sudo ls -la "$h/.ssh" 2>/dev/null; sudo cat "$h/.ssh/authorized_keys" 2>/dev/null; done
sudo sshd -T 2>/dev/null | grep -E 'permitrootlogin|passwordauthentication|authorizedkeysfile|port '
ls -la /etc/pam.d; grep -R -n -v '^#' /etc/pam.d | grep -E 'pam_exec|\.so' | grep -v -E 'pam_(unix|deny|permit|env|limits|systemd|loginuid|keyinit|selinux|namespace|motd|mail|lastlog|faillock|nologin|securetty|succeed_if|pwquality|gnome_keyring|kwallet5?|umask|access|cap|faildelay|shells|fprintd|sss|winbind|time|group|mkhomedir|rootok|xauth|wheel|localuser|issue|tally2|cracklib|pwhistory)'
lastlog | grep -v 'Never'; sudo lastb -n 30 2>/dev/null
```

Flag: extra UID 0 accounts, unknown sudoers entries (`NOPASSWD` especially),
unknown SSH keys, `AuthorizedKeysFile` pointing to unusual paths, PAM modules
outside the distribution set or `pam_exec` calls (credential theft backdoors).

### 3. Persistence

```sh
systemctl list-unit-files --state=enabled --no-pager
systemctl list-timers --all --no-pager
systemctl --user list-unit-files --state=enabled --no-pager
ls -la /etc/systemd/system /etc/systemd/user /usr/lib/systemd/system ~/.config/systemd/user 2>/dev/null
find /etc/systemd /usr/lib/systemd /lib/systemd ~/.config/systemd -name '*.service' -newermt "$(date -d '-90 days' +%F)" 2>/dev/null
sudo ls -la /etc/cron* /var/spool/cron /var/spool/cron/crontabs 2>/dev/null; cat /etc/crontab
for u in $(cut -d: -f1 /etc/passwd); do sudo crontab -l -u "$u" 2>/dev/null | sed "s/^/$u: /"; done
ls -la /etc/init.d /etc/rc.local 2>/dev/null; cat /etc/rc.local 2>/dev/null
ls -la /etc/profile.d; cat /etc/profile /etc/bash.bashrc /etc/environment 2>/dev/null
for h in /root /home/*; do sudo ls -la "$h"/.bashrc "$h"/.profile "$h"/.bash_profile "$h"/.zshrc "$h"/.config/autostart 2>/dev/null; done
ls -la /etc/xdg/autostart
cat /etc/ld.so.preload 2>/dev/null; echo "LD_PRELOAD=$LD_PRELOAD"
ls -la /etc/ld.so.conf.d; cat /etc/ld.so.conf.d/*
ls -la /etc/udev/rules.d /usr/lib/udev/rules.d | head -100
grep -R -l -E 'RUN\+?=' /etc/udev/rules.d 2>/dev/null
ls -la /etc/update-motd.d 2>/dev/null
ls -la /etc/apt/apt.conf.d 2>/dev/null; grep -R -n -E 'Pre-Invoke|Post-Invoke' /etc/apt/apt.conf.d 2>/dev/null
ls -la /usr/share/libalpm/hooks /etc/pacman.d/hooks 2>/dev/null
ls -la /usr/lib/NetworkManager/dispatcher.d /etc/NetworkManager/dispatcher.d 2>/dev/null
atq 2>/dev/null
```

For each persistent executable:

```sh
sha256sum <file>; stat <file>; file <file>
dpkg -S <file> 2>/dev/null || rpm -qf <file> 2>/dev/null || pacman -Qo <file> 2>/dev/null
```

Flag: a file not owned by any package in a system location, any
`/etc/ld.so.preload` content (strong rootkit indicator unless explained),
units or cron jobs running from `/tmp`, `/dev/shm`, `/var/tmp`, hidden
directories, `curl | sh`, `wget -O- | bash`, base64 blobs, reverse shell
patterns (`/dev/tcp/`, `nc -e`, `socat exec:`), udev `RUN` rules, package
manager hooks the operator did not add.

### 4. Kernel modules

```sh
lsmod
cat /proc/modules
for m in $(lsmod | awk 'NR>1{print $1}'); do modinfo -F filename "$m" 2>/dev/null | sed "s/^/$m /"; done
for m in $(lsmod | awk 'NR>1{print $1}'); do echo "$m $(modinfo -F signer "$m" 2>/dev/null)"; done
ls -la /etc/modules-load.d /etc/modprobe.d; cat /etc/modules 2>/dev/null
sudo dmesg | grep -i -E 'taint|module verification failed|unsigned|out-of-tree'
```

Flag: modules without a file on disk, unsigned modules, modules loaded from
outside `/lib/modules/$(uname -r)`, entries in `/proc/modules` missing from
`lsmod` or the reverse.

### 5. Processes

```sh
ps -eo pid,ppid,user,lstart,etime,cmd --forest
sudo ls -la /proc/*/exe 2>/dev/null | grep -E 'deleted|/tmp/|/dev/shm/|/var/tmp/|memfd:'
sudo ls -l /proc/*/fd 2>/dev/null | grep -E 'memfd:|deleted' | head -100
for p in /proc/[0-9]*; do pid=${p#/proc/}; ps -p "$pid" >/dev/null 2>&1 || echo "hidden? $pid"; done
sudo grep -l -E 'LD_PRELOAD' /proc/*/environ 2>/dev/null
```

Flag: processes whose binary is deleted or runs from memory (`memfd:`),
from temporary paths, kernel-thread lookalikes (`[kworker]` with a real
binary path), cryptominer names or high CPU from unknown binaries, PIDs in
`/proc` but not in `ps` (rootkit), `LD_PRELOAD` in process environments.

### 6. Network

```sh
sudo ss -tulpn
sudo ss -tanp state established
ip addr; ip route; ip neigh
cat /etc/resolv.conf; resolvectl status 2>/dev/null
cat /etc/hosts
sudo nft list ruleset 2>/dev/null; sudo iptables-save 2>/dev/null
env | grep -i proxy; cat /etc/environment | grep -i proxy
ls /sys/class/net
```

Flag: unknown listeners, raw sockets, outbound connections to raw IPs on
unusual ports from non-browser processes, unexpected tunnel interfaces
(`tun`, `wg`) or tunnel binaries (ngrok, cloudflared, frp, chisel), DNS or
proxy overrides, `/etc/hosts` redirects of update or security domains,
firewall rules opening ports the operator did not open.

### 7. Package integrity

```sh
# Debian / Ubuntu
sudo debsums -c 2>/dev/null || sudo dpkg --verify
# Fedora / RHEL
sudo rpm -Va 2>/dev/null
# Arch
sudo pacman -Qkk 2>/dev/null | grep -v ' 0 altered'
```

`debsums` is optional; `dpkg --verify` is native. Ignore configuration files
the operator edited. Flag modified binaries in `/bin`, `/sbin`, `/usr/bin`,
`/usr/sbin`, `/lib*`, especially `ls`, `ps`, `netstat`, `ss`, `top`, `find`,
`login`, `sshd`, `sudo`, `libc`, `libpam` (classic userland rootkit targets):
`high`.

Note: a compromised package database can lie too; integrity checks are only
strong when run from trusted media.

### 8. Files and binaries

```sh
sudo find /tmp /var/tmp /dev/shm /run/user -type f -perm -111 2>/dev/null
sudo find / -xdev \( -path /proc -o -path /sys \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null
sudo find / -xdev -name '.*' -type f -perm -111 2>/dev/null | grep -v -E '^/(proc|sys)/' | head -200
sudo find / -xdev -type f -newermt "$(date -d '-30 days' +%F)" \( -path '/usr/*' -o -path '/etc/*' -o -path '/lib*' -o -path '/bin/*' -o -path '/sbin/*' \) 2>/dev/null | head -500
sudo getcap -r / 2>/dev/null
ls -la /opt /usr/local/bin /usr/local/sbin
```

Flag: SUID/SGID binaries not owned by a package, file capabilities like
`cap_setuid` or `cap_sys_admin` on unusual binaries, executables in temporary
directories, recent changes in system directories outside package updates.

### 9. Installed software

```sh
# Debian / Ubuntu
grep -h ' install ' /var/log/dpkg.log* 2>/dev/null | sort | tail -100
# Fedora / RHEL
sudo dnf history list 2>/dev/null | head -50
# Arch
grep -E '\[ALPM\] installed' /var/log/pacman.log | tail -100
snap list 2>/dev/null; flatpak list 2>/dev/null
ls -la /etc/apt/sources.list.d /etc/yum.repos.d 2>/dev/null
pip list 2>/dev/null | head -100; npm -g ls --depth=0 2>/dev/null
```

Flag: remote access tools, unknown repositories or PPAs, recently installed
packages the operator does not recognize.

### 10. Browsers

For Chrome / Chromium / Brave / Edge
(`~/.config/<browser>/*/Extensions/*/*/manifest.json`) and Firefox
(`~/.mozilla/firefox/*/extensions.json`, Snap and Flatpak paths under
`~/snap` and `~/.var/app`):

- list extensions with permissions;
- policies: `/etc/opt/chrome/policies`, `/etc/chromium/policies`,
  `/etc/firefox/policies`, `/usr/lib/firefox/distribution/policies.json`.

Flag extensions with `<all_urls>`, `webRequest`, `cookies`, `nativeMessaging`
or `debugger` that the operator did not install, and force-installed
extensions.

### 11. Logs (last 7 days by default, or around the suspected date)

```sh
sudo journalctl --since '-7 days' -u ssh -u sshd --no-pager
sudo journalctl --since '-7 days' _COMM=sudo --no-pager
sudo journalctl --since '-7 days' -k --no-pager | grep -i -E 'module|taint|segfault|audit'
sudo grep -h -E 'Accepted|Failed|session opened' /var/log/auth.log* /var/log/secure* 2>/dev/null | tail -300
sudo ausearch -m USER_LOGIN,ADD_USER,USER_CHAUTH -ts week-ago 2>/dev/null
ls -la /var/log; sudo find /var/log -type f -size 0 -newermt "$(date -d '-30 days' +%F)"
```

Flag: SSH logins from unknown addresses or with unknown keys, sudo by unknown
users, truncated or missing logs, gaps in the journal (log tampering).

### 12. Rootkit scanners

With operator approval, run from distribution packages (see `tools.md`):

```sh
sudo rkhunter --check --sk --rwo --nocolors --logfile "$OUT/artifacts/rkhunter.log"
sudo chkrootkit -q > "$OUT/artifacts/chkrootkit.txt"
```

Never run `rkhunter --propupd` on the suspect host: it would whitelist the
current, possibly compromised, state. rkhunter warnings on file properties
are therefore expected without a baseline; analyze them, do not report them
blindly. Both tools produce false positives; confirm each hit manually.

### 13. YARA on hot paths

With operator approval, run **Loki-RS** (process scan `[root]`) or **YARA**
with YARA-Forge Core on: `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`,
`/opt`, `/usr/local`, `/etc/systemd`, `/etc/cron*`, binaries referenced by
persistence entries.

## Deep level

Everything in standard, plus:

1. **Collection with UAC**: `sudo ./uac -p ir_triage "$OUT/artifacts/uac"`.
2. **Full antivirus scan** with ClamAV using a database downloaded into
   `tools/` (`clamscan -r -i --database=<tools db> --log=... /`, excluding
   `/proc`, `/sys`, `/dev`). Expect hours.
3. **Full Loki-RS scan** of `/` including processes.
4. **Rootkit-oriented checks**:
   - compare `ps` with `/proc` (done in standard), and `ls /proc` with
     `find /proc -maxdepth 1`;
   - compare `ss` with `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`;
   - compare `lsmod` with `/proc/modules` and `/sys/module`;
   - check `/proc/kallsyms` for symbols from unknown modules `[root]`;
   - compare package integrity results with a statically linked tool or a
     busybox downloaded into `tools/`.
   Any discrepancy is `high`.
5. **Memory acquisition** (optional, ask first, needs disk space equal to
   RAM): **AVML** writes a LiME-format dump to the output directory. Do not
   analyze it on the host; record its path and SHA-256 and recommend offline
   analysis with Volatility 3.
6. **Timeline**: `stat` birth / change times of persistence targets, package
   history, auth logs and journal, merged into `artifacts/timeline.csv`.
   Highlight the operator's suspected date.

Always show the rootkit limit from `AGENTS.md` for this level.
