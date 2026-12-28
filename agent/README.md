# hebrides-agent: device patch-audit agent

A small Go program that reports a device's **OS version, installed software
and pending updates** (and, for Threat Watch, the .NET, Java, IIS, HTTP.sys
and CPU facts below), plus **security settings, disk space and open ports** on
Windows and Linux, to HebridesCyber, so the dashboard can show which
devices miss the Cyber Essentials rule that high and critical security updates
are installed within 14 days. (Gap analysis item P1-5.)

What it does **not** do:

- It never scans the network, opens listening ports, or talks to anything but
  the one HebridesCyber origin it's enrolled against (plus the OS's own update
  service, which `softwareupdate` and Windows Update query exactly as the OS
  does on its own schedule).
- It never installs, changes or removes anything. Every command it runs is a
  read-only query (`collect/` lists them; a test fails if a network tool shows
  up in a collector).
- It doesn't run `apt update` or `dnf makecache`: it reads what the package
  lists already know. A machine whose lists are never refreshed reports fewer
  pending updates than it has, and the dashboard can't tell.

`hebrides-agent inventory` prints exactly what would be sent, and sends
nothing.

## Commands

```
hebrides-agent enrol --token hcd_… [--server https://www.hebridescyber.co.uk]
hebrides-agent report        # collect and send once
hebrides-agent inventory     # print the JSON, send nothing
hebrides-agent version
```

`--config <path>` overrides the config file, which defaults to:

| OS | Path |
|---|---|
| Windows | `%ProgramData%\HebridesCyber\agent.json` |
| macOS | `/Library/Application Support/HebridesCyber/agent.json` |
| Linux | `/etc/hebrides-agent/agent.json` |

The file holds the server origin, the device token and the one before it (see
"Token renewal"), written `0600`. Run
`enrol` and `report` as Administrator/root: the uninstall keys under HKLM,
`softwareupdate` and the config path all need it.

Exit codes: `0` sent, `1` failed (network, server error, bad config), `2` usage
error, `3` the server rejected the token (revoked, expired, replaced or unknown: issue a new one).

## Supported systems

Built with Go 1.27, so it runs on Windows 10 / Server 2016 and later, and macOS 13
(Ventura) and later. CI builds with the newest Go patch release, because Go's
security fixes reach the agent only when it's rebuilt. Move `go.mod` to a newer Go
before the current one loses support (about a year after its release).

## Where the data comes from

| OS | OS version | Software | Pending updates |
|---|---|---|---|
| Windows | `Win32_OperatingSystem` + `HKLM\…\CurrentVersion` (build + UBR) | the three registry *Uninstall* keys (HKLM, WOW6432Node, HKCU) | Windows Update Agent search (`IsInstalled=0`); `Get-HotFix` for installed updates |
| macOS | `sw_vers` | `system_profiler SPApplicationsDataType`, plus `pkgutil` receipts that aren't Apple's | `softwareupdate --list` |
| Linux | `/etc/os-release`, `uname -r` | `dpkg-query` (with the source package) or `rpm -qa` | `apt-get -s dist-upgrade` (security pocket = security update) or `dnf check-update` + `dnf updateinfo --security` |

A source that fails is reported in `errors` and leaves `software_checked` /
`pending_updates_checked` false, and the server shows the device as "not
enough evidence", never as up to date.

Windows Update searches can be slow: one took 20 minutes on a Windows 11 test
machine while another search was running. Each command has a 30-minute limit;
a timeout is recorded as "pending updates unknown".

### Security settings, health and open ports (Windows and Linux)

| Block | What it answers | Windows | Linux |
|---|---|---|---|
| `settings` | disk encryption, firewall, antivirus and its definitions, automatic updates, screen lock, remote sign-in, guest account, and how many administrators | BitLocker, `Get-NetFirewallProfile`, Security Center, Defender, registry policies | `lsblk`, ufw / firewalld / nft / iptables, known antivirus services, unattended-upgrades or dnf-automatic, `sshd -T`, `/etc/group` |
| `health` | how full each disk is, when the machine last started, whether a restart is waiting | `Win32_LogicalDisk`, `Win32_OperatingSystem`, the pending-restart keys | `df`, `/proc/stat`, `/run/reboot-required` or `needs-restarting` |
| `ports` | TCP ports open to other machines and the program behind each | `Get-NetTCPConnection` | `/proc/net/tcp`, `/proc/net/tcp6` |

`on` always means protected. A setting that can't be read, or can't be judged
for certain, is `unknown`, never `off`. Account names are never sent, only how
many administrators there are, and nor are the addresses ports listen on. Open
ports are read from the operating system's own list: nothing is connected to.

Left out on purpose: logs, minute-by-minute processor and memory figures, and
any way for the server to run a command. The agent reports; it can't be told
to do anything.

### Threat Watch facts (payload version 2)

`facts` answers the questions Threat Watch's rules ask about a machine. Each
block has its own `checked`: a collector that fails leaves it `false`, and the
dashboard shows "Couldn't check" for the threats that depend on it.

| Block | Windows | macOS and Linux |
|---|---|---|
| `dotnet` | .NET Framework release (`NDP\v4\Full` Release, `NDP\v3.5`), .NET updates (Windows Update history titles naming .NET, and the `Microsoft\Updates` keys), .NET runtimes from `Program Files\dotnet\shared` | none (`checked: true`), .NET runtimes from the `dotnet/shared` folders |
| `java` | the `release` file of every JDK/JRE in JAVA_HOME, PATH, the registry (JavaSoft and vendor keys), Program Files and people's profiles (JetBrains tools, `.jdks`, Gradle, VS Code and others), bundled `jre`/`jbr` copies included | the same, from `/usr/lib/jvm`, `/opt`, `/Library/Java/JavaVirtualMachines`, app bundles and home folders |
| `iis` | whether the `W3SVC` service exists, version from `InetStp` | none (`checked: true`) |
| `http_sys` | `System32\drivers\http.sys` file version | none (`checked: true`) |
| `cpu` | CPUID: a fixed list of 18 instruction-set features the OS has enabled, and whether a hypervisor runs the machine as a guest | the same on x86-64; ARM reports none, VM unknown |

These are read-only queries (registry values, file versions, `release` files);
`java` and `dotnet` are never started. The server still accepts version 1
payloads, which have no `facts`.

A Java path inside someone's home folder is sent with the folder name replaced
by `*` (`C:\Users\*\.jdks\temurin-17`), so it carries no account name. Java
unpacked in any other folder isn't found, and a run without Administrator or
root can't see other people's folders.

## Running it daily

The Linux packages set this up (`INSTALL.md`). Otherwise, run `report` once a day
from the OS scheduler. Templates are in `packaging/`; the systemd service expects
the binary in `/usr/bin`:

- Linux: `packaging/linux/hebrides-agent.service` + `.timer` (systemd).
- macOS: `packaging/macos/uk.co.hebridescyber.agent.plist` (launchd).
- Windows: `packaging/windows/install.ps1` sets this up (Task Scheduler, as SYSTEM), and `uninstall.ps1` removes it.

## Releases

`.github/workflows/agent-release.yml` publishes a signed release when a tag
`agent-vX.Y.Z` is pushed, and does a dry run on every pull request that touches
the agent. `INSTALL.md` is for customers: checking a download, installing,
upgrading, removing. `SIGNING.md` is for the owner: cutting a release, and the
credentials that switch on Windows and macOS.

## Protocol

`POST https://www.hebridescyber.co.uk/api/agent/inventory`, `Authorization:
Bearer hcd_…`, JSON body as in `internal/inventory/inventory.go`. The server's
zod schema (`hebridescyber-app/src/lib/deviceAgent/inventorySchema.ts`) uses
the same limits; the agent trims to them before sending (5,000 software items,
1,000 pending updates, 2 MB body) and sets `truncated`. The agent refuses
plain `http` (except `localhost` with `--allow-insecure-localhost`) and never
follows a redirect, so the token can't be carried to another host.

Server answers: `200` with `{device_id, patch_status, summary}`, and `new_token`
when it renewed the token; `401` token
rejected (permanent); `403` the account's plan doesn't include it; `400`/`413`
payload refused (permanent); `429`/`5xx` retried with backoff, honouring
`Retry-After`.

### Token renewal

The agent sends `Agent-Token-Renewal: 1`, and the answer carries the token for
the next report. The agent saves it with the old one behind it
(`previous_token`). The server keeps the old one working until the new one is
first used, so a lost answer or a failed save costs nothing: the next report uses
the old one and gets another. If the server refuses the saved token, the agent
tries the previous one once. That covers two runs at the same moment.

A replaced token works for one more hour, then is refused. If it's used after
that, the account owner is warned, because only a copy still has it. A token with
no accepted report for 30 days expires. Only the server's clock counts. An agent
that doesn't send the header keeps the token it has.

## Developing

```bash
cd agent
go vet ./...
go test ./...
./build.sh 0.1.0          # unsigned binaries for 6 targets into dist/
```

Collectors are pure parsers over command output; their fixtures are in
`internal/collect/testdata/`. `TestGoldenInventories` writes the full payload
for each OS to `testdata/inventory-*.golden.json`, and the server's schema test
validates those same files, so a field changed on one side fails a test on the
other. Regenerate with `UPDATE_GOLDEN=1 go test ./internal/collect/` and check
the schema.

The module has no third-party dependencies.
