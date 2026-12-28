package collect

// Security settings, machine health and open ports: whether the machine's
// protections are switched on, whether it has room for updates or is waiting
// for a restart, and which programs accept connections from other machines.
//
// Everything is read from the machine itself. Open ports come from the
// operating system's own table of listening sockets: nothing is connected to.
// Settings are sent as on, off, unknown or not_applicable. Anything that can't
// be read, or can't be judged for certain, is unknown, never off. No account
// names are sent, only how many administrators there are.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrew-barvas/hebrides-cyber/agent/internal/inventory"
)

const (
	on      = inventory.SettingOn
	off     = inventory.SettingOff
	unknown = inventory.SettingUnknown
	notHere = inventory.SettingNotApplicable
)

func collectPosture(ctx context.Context, env Env, inv *inventory.Inventory) {
	switch env.GOOS {
	case "windows":
		collectWindowsPosture(ctx, env, inv)
	case "linux":
		collectLinuxPosture(ctx, env, inv)
	}
}

func setting(id, state, detail string) inventory.Setting {
	return inventory.Setting{ID: id, State: state, Detail: detail}
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

// ---- Windows -------------------------------------------------------------------------

// PSSettings reads the protections Windows reports about itself. Each part is
// tried alone, so one that isn't there (no BitLocker on some editions, no
// Security Center on servers) leaves only its own answer unknown.
const PSSettings = psPrelude + `function T($b){try{& $b}catch{$null}};$o=[ordered]@{};` +
	`$o.server=T{(Get-CimInstance Win32_OperatingSystem).ProductType -ne 1};` +
	`$o.bitlocker=T{$v=@(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume|Where-Object{$_.DriveLetter -eq $env:SystemDrive});if($v.Count){[int]$v[0].ProtectionStatus}};` +
	`$o.firewall=T{@(Get-NetFirewallProfile -PolicyStore ActiveStore|ForEach-Object{[pscustomobject]@{name=[string]$_.Name;on=([string]$_.Enabled -eq 'True')}})};` +
	`$o.other_firewall=T{@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct|Where-Object{([int]$_.productState -band 0xF000) -eq 0x1000}|ForEach-Object{[string]$_.displayName})};` +
	`$o.antivirus=T{@(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct|ForEach-Object{[pscustomobject]@{name=[string]$_.displayName;state=[int]$_.productState}})};` +
	`$o.defender=T{$d=Get-MpComputerStatus;[pscustomobject]@{on=[bool]($d.AntivirusEnabled -and $d.RealTimeProtectionEnabled);age=[int64]$d.AntivirusSignatureAge}};` +
	`$o.lock_seconds=T{[int64](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').InactivityTimeoutSecs};` +
	`$o.update_service=T{[string](Get-CimInstance Win32_Service -Filter "Name='wuauserv'").StartMode};` +
	`$o.update_policy=T{$p='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU';if(Test-Path $p){$k=Get-ItemProperty $p;[pscustomobject]@{off=[int]$k.NoAutoUpdate;option=[int]$k.AUOptions}}};` +
	`$o.rdp_blocked=T{[int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections};` +
	`$o.rdp_nla=T{[int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication};` +
	`$o.guest=T{$g=@(Get-LocalUser|Where-Object{$_.SID.Value -like '*-501'});if($g.Count){[bool]$g[0].Enabled}};` +
	`$o.admins=T{@(Get-LocalGroupMember -SID 'S-1-5-32-544').Count};` +
	`[pscustomobject]$o|ConvertTo-Json -Compress -Depth 3`

// PSHealth reads disk space, the last start and whether a restart is waiting.
const PSHealth = psPrelude + `$os=Get-CimInstance Win32_OperatingSystem;` +
	`$r=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired');` +
	`[pscustomobject]@{started=$os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ');restart=[bool]$r;disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'|Where-Object{$_.Size -gt 0}|ForEach-Object{[pscustomobject]@{name=[string]$_.DeviceID;total=[int64]$_.Size;free=[int64]$_.FreeSpace}})}|ConvertTo-Json -Compress -Depth 3`

// PSPorts lists listening sockets and the program that owns each.
const PSPorts = psPrelude + `$n=@{};Get-Process|ForEach-Object{$n[[int]$_.Id]=$_.ProcessName};` +
	`$t=@(Get-NetTCPConnection -State Listen|ForEach-Object{[pscustomobject]@{protocol='tcp';address=[string]$_.LocalAddress;port=[int]$_.LocalPort;program=[string]$n[[int]$_.OwningProcess]}});` +
	`ConvertTo-Json -Compress -InputObject $t`

// psList is a list from a PowerShell function, which hands back a list of one
// as the item by itself.
type psList[T any] []T

func (l *psList[T]) UnmarshalJSON(data []byte) error {
	var many []T
	if json.Unmarshal(data, &many) == nil {
		*l = many
		return nil
	}
	var one T
	if err := json.Unmarshal(data, &one); err != nil {
		return err
	}
	*l = psList[T]{one}
	return nil
}

type psFirewall struct {
	Name string `json:"name"`
	On   bool   `json:"on"`
}

type psAntivirus struct {
	Name  string `json:"name"`
	State int    `json:"state"`
}

type psSettings struct {
	Server        *bool               `json:"server"`
	BitLocker     *int                `json:"bitlocker"`
	Firewall      psList[psFirewall]  `json:"firewall"`
	OtherFirewall psList[string]      `json:"other_firewall"`
	Antivirus     psList[psAntivirus] `json:"antivirus"`
	Defender      *struct {
		On  bool  `json:"on"`
		Age int64 `json:"age"`
	} `json:"defender"`
	LockSeconds   *int64  `json:"lock_seconds"`
	UpdateService *string `json:"update_service"`
	UpdatePolicy  *struct {
		Off    int `json:"off"`
		Option int `json:"option"`
	} `json:"update_policy"`
	RDPBlocked *int  `json:"rdp_blocked"`
	RDPNLA     *int  `json:"rdp_nla"`
	Guest      *bool `json:"guest"`
	Admins     *int  `json:"admins"`
}

// maxSignatureAge is how old antivirus definitions may be, in days.
const maxSignatureAge = 7

// ParseWindowsSettings reads PSSettings output.
func ParseWindowsSettings(out []byte) (inventory.SettingsReport, error) {
	var p psSettings
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(stripBOM(out)))), &p); err != nil {
		return inventory.SettingsReport{}, err
	}
	antivirus, current := windowsAntivirus(p)
	return inventory.SettingsReport{
		Checked: true,
		Admins:  p.Admins,
		Items: []inventory.Setting{
			windowsEncryption(p),
			windowsFirewall(p),
			antivirus,
			current,
			windowsAutoUpdates(p),
			windowsScreenLock(p),
			windowsRemoteLogin(p),
			windowsGuest(p),
		},
	}, nil
}

func windowsEncryption(p psSettings) inventory.Setting {
	const id = "disk_encryption"
	switch {
	case p.BitLocker == nil || *p.BitLocker == 2:
		return setting(id, unknown, "")
	case *p.BitLocker == 1:
		return setting(id, on, "BitLocker protects the system drive")
	default:
		return setting(id, off, "BitLocker isn't protecting the system drive")
	}
}

func windowsFirewall(p psSettings) inventory.Setting {
	const id = "firewall"
	if len(p.Firewall) == 0 {
		return setting(id, unknown, "")
	}
	var offOn []string
	for _, f := range p.Firewall {
		if !f.On {
			offOn = append(offOn, strings.ToLower(f.Name))
		}
	}
	if len(offOn) > 0 {
		// Another maker's firewall switches this one off and takes its place.
		if len(p.OtherFirewall) > 0 {
			return setting(id, on, p.OtherFirewall[0])
		}
		return setting(id, off, "Windows Firewall is off for these networks: "+strings.Join(offOn, ", "))
	}
	return setting(id, on, "Windows Firewall is on for every network")
}

func windowsAntivirus(p psSettings) (inventory.Setting, inventory.Setting) {
	const id, currentID = "antivirus", "antivirus_current"
	// productState: 0x1000 in the middle byte means running, 0x10 in the low
	// byte means its definitions are out of date.
	for _, a := range p.Antivirus {
		if a.State&0xF000 == 0x1000 {
			if a.State&0xF0 == 0 {
				return setting(id, on, a.Name), setting(currentID, on, a.Name)
			}
			return setting(id, on, a.Name), setting(currentID, off, a.Name+" says its definitions are out of date")
		}
	}
	if p.Defender != nil && p.Defender.On {
		const name = "Microsoft Defender"
		if p.Defender.Age >= 0 && p.Defender.Age <= maxSignatureAge {
			return setting(id, on, name), setting(currentID, on, name)
		}
		return setting(id, on, name), setting(currentID, off, name+" definitions are more than "+plural(maxSignatureAge, "day")+" old")
	}
	if len(p.Antivirus) > 0 {
		return setting(id, off, p.Antivirus[0].Name+" is installed but not running"), setting(currentID, unknown, "")
	}
	// Servers don't say which other makers' antivirus they run.
	if p.Defender != nil && p.Server != nil && !*p.Server {
		return setting(id, off, "No antivirus is running"), setting(currentID, unknown, "")
	}
	return setting(id, unknown, ""), setting(currentID, unknown, "")
}

func windowsAutoUpdates(p psSettings) inventory.Setting {
	const id = "auto_updates"
	if p.UpdateService != nil && *p.UpdateService == "Disabled" {
		return setting(id, off, "The Windows Update service is disabled")
	}
	if u := p.UpdatePolicy; u != nil {
		if u.Off == 1 {
			return setting(id, off, "A policy turns automatic updates off")
		}
		if u.Option == 2 || u.Option == 3 {
			return setting(id, off, "A policy makes updates wait for someone to install them")
		}
		if u.Option == 4 {
			return setting(id, on, "A policy installs updates automatically")
		}
	}
	// Windows 10 and 11 install updates by themselves; servers vary.
	if p.Server != nil && !*p.Server && p.UpdateService != nil && *p.UpdateService != "" {
		return setting(id, on, "Windows installs updates by itself")
	}
	return setting(id, unknown, "")
}

func windowsScreenLock(p psSettings) inventory.Setting {
	const id = "screen_lock"
	if p.LockSeconds != nil && *p.LockSeconds > 0 {
		return setting(id, on, "Locks after "+plural(int((*p.LockSeconds+59)/60), "minute"))
	}
	// Otherwise it's each person's own setting, which this account can't see.
	return setting(id, unknown, "No rule for the whole machine, so it depends on each person's own setting")
}

func windowsRemoteLogin(p psSettings) inventory.Setting {
	const id = "remote_login"
	switch {
	case p.RDPBlocked == nil:
		return setting(id, unknown, "")
	case *p.RDPBlocked == 1:
		return setting(id, on, "Remote Desktop is turned off")
	case p.RDPNLA == nil:
		return setting(id, unknown, "")
	case *p.RDPNLA == 1:
		return setting(id, on, "Remote Desktop asks for a sign-in before it connects")
	default:
		return setting(id, off, "Remote Desktop connects before asking for a sign-in")
	}
}

func windowsGuest(p psSettings) inventory.Setting {
	const id = "guest_account"
	switch {
	case p.Guest == nil:
		return setting(id, unknown, "")
	case *p.Guest:
		return setting(id, off, "The Guest account can sign in")
	default:
		return setting(id, on, "The Guest account is disabled")
	}
}

type psHealth struct {
	Started string `json:"started"`
	Restart bool   `json:"restart"`
	Disks   []struct {
		Name  string `json:"name"`
		Total int64  `json:"total"`
		Free  int64  `json:"free"`
	} `json:"disks"`
}

// ParseWindowsHealth reads PSHealth output.
func ParseWindowsHealth(out []byte) (inventory.HealthReport, error) {
	var p psHealth
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(stripBOM(out)))), &p); err != nil {
		return inventory.HealthReport{}, err
	}
	h := inventory.HealthReport{Checked: true, StartedAt: p.Started, RestartNeeded: &p.Restart}
	for _, d := range p.Disks {
		if d.Total > 0 && d.Free >= 0 && d.Free <= d.Total {
			h.Disks = append(h.Disks, disk(d.Name, d.Total, d.Total-d.Free))
		}
	}
	return h, nil
}

// disk rounds the share used up, as df does, so a full disk never reads 99%.
func disk(name string, total, used int64) inventory.Disk {
	return inventory.Disk{Name: name, TotalMB: total / (1 << 20), UsedPercent: int((used*100 + total - 1) / total)}
}

// ParseWindowsPorts reads PSPorts output.
func ParseWindowsPorts(out []byte) (inventory.PortsReport, error) {
	list, err := decodeArray[inventory.Port](stripBOM(out))
	if err != nil {
		return inventory.PortsReport{}, err
	}
	return portsReport(list), nil
}

func collectWindowsPosture(ctx context.Context, env Env, inv *inventory.Inventory) {
	windowsPart(ctx, env, inv, "security settings", PSSettings, ParseWindowsSettings, &inv.Settings)
	windowsPart(ctx, env, inv, "machine health", PSHealth, ParseWindowsHealth, &inv.Health)
	windowsPart(ctx, env, inv, "open ports", PSPorts, ParseWindowsPorts, &inv.Ports)
}

func windowsPart[T any](ctx context.Context, env Env, inv *inventory.Inventory, what, script string, parse func([]byte) (T, error), into *T) {
	out, err := powershell(ctx, env, script)
	if err == nil {
		var got T
		if got, err = parse(out); err == nil {
			*into = got
			return
		}
	}
	addErr(inv, what, err)
}

// ---- Open ports (every OS) -------------------------------------------------------------

// portsReport keeps what other machines could reach: a program that listens
// only to its own machine isn't open to anyone. One row per port and program.
func portsReport(list []inventory.Port) inventory.PortsReport {
	seen := map[string]bool{}
	open := []inventory.Port{}
	for _, p := range list {
		address, _, _ := strings.Cut(p.Address, "%")
		ip, err := netip.ParseAddr(address)
		if err != nil || ip.Unmap().IsLoopback() || p.Port < 1 || p.Port > 65535 {
			continue
		}
		p.Address = "" // which of its own addresses doesn't matter, and says more than we need
		key := p.Protocol + "/" + strconv.Itoa(p.Port) + "/" + p.Program
		if !seen[key] {
			seen[key] = true
			open = append(open, p)
		}
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].Port != open[j].Port {
			return open[i].Port < open[j].Port
		}
		return open[i].Program < open[j].Program
	})
	return inventory.PortsReport{Checked: true, Open: open}
}

// ---- Linux -----------------------------------------------------------------------------

func collectLinuxPosture(ctx context.Context, env Env, inv *inventory.Inventory) {
	inv.Settings = inventory.SettingsReport{
		Checked: true,
		Admins:  linuxAdmins(env),
		Items: []inventory.Setting{
			linuxEncryption(ctx, env),
			linuxFirewall(ctx, env),
			linuxAntivirus(ctx, env),
			setting("antivirus_current", notHere, ""),
			linuxAutoUpdates(ctx, env, inv),
			linuxScreenLock(ctx, env),
			linuxRemoteLogin(ctx, env),
			setting("guest_account", notHere, ""),
		},
	}
	collectLinuxHealth(ctx, env, inv)
	collectLinuxPorts(env, inv)
}

func unitActive(ctx context.Context, env Env, unit string) bool {
	res, err := env.Run(ctx, "systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(string(res.Stdout)) == "active"
}

func unitEnabled(ctx context.Context, env Env, unit string) bool {
	res, err := env.Run(ctx, "systemctl", "is-enabled", unit)
	return err == nil && strings.TrimSpace(string(res.Stdout)) == "enabled"
}

type blockDevice struct {
	Type string `json:"type"`
	// Mountpoint is null for a device that isn't mounted.
	Mountpoint *string       `json:"mountpoint"`
	Children   []blockDevice `json:"children"`
}

// RootEncrypted says whether / sits on an encrypted (dm-crypt) device, from
// lsblk's tree. found is false when no device in it holds /.
func RootEncrypted(out []byte) (encrypted, found bool, err error) {
	var tree struct {
		Devices []blockDevice `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &tree); err != nil {
		return false, false, err
	}
	var walk func(d blockDevice, crypt bool)
	walk = func(d blockDevice, crypt bool) {
		crypt = crypt || d.Type == "crypt"
		if d.Mountpoint != nil && *d.Mountpoint == "/" {
			found, encrypted = true, crypt
		}
		for _, c := range d.Children {
			walk(c, crypt)
		}
	}
	for _, d := range tree.Devices {
		walk(d, false)
	}
	return encrypted, found, nil
}

func linuxEncryption(ctx context.Context, env Env) inventory.Setting {
	const id = "disk_encryption"
	out, err := runOK(ctx, env, "lsblk", "--json", "-o", "TYPE,MOUNTPOINT")
	if err != nil {
		return setting(id, unknown, "")
	}
	encrypted, found, err := RootEncrypted(out)
	switch {
	case err != nil || !found:
		return setting(id, unknown, "")
	case encrypted:
		return setting(id, on, "The system disk is encrypted")
	default:
		return setting(id, off, "Linux isn't encrypting the system disk. A hosting provider may encrypt it underneath, which can't be seen from here")
	}
}

var (
	// nft and iptables: something that refuses incoming traffic by default.
	nftInputDrop = regexp.MustCompile(`hook input[^}]*?policy drop`)
	nftInput     = regexp.MustCompile(`hook input`)
	ufwOn        = regexp.MustCompile(`(?mi)^\s*ENABLED\s*=\s*yes\s*$`)
)

func linuxFirewall(ctx context.Context, env Env) inventory.Setting {
	const id = "firewall"
	if data, err := env.ReadFile("/etc/ufw/ufw.conf"); err == nil && ufwOn.Match(data) {
		return setting(id, on, "ufw is on")
	}
	if unitActive(ctx, env, "firewalld") {
		return setting(id, on, "firewalld is on")
	}
	if out, err := runOK(ctx, env, "nft", "list", "ruleset"); err == nil {
		switch {
		case nftInputDrop.Match(out):
			return setting(id, on, "nftables refuses incoming connections unless a rule allows them")
		case nftInput.Match(out):
			// Rules that may well refuse things: not ours to judge.
			return setting(id, unknown, "nftables has rules of its own, which weren't judged")
		}
	}
	out, err := runOK(ctx, env, "iptables", "-S", "INPUT")
	if err != nil {
		return setting(id, unknown, "")
	}
	rules := strings.Fields(strings.ReplaceAll(string(out), "\n", " ; "))
	joined := strings.Join(rules, " ")
	switch {
	case strings.Contains(joined, "-P INPUT DROP") || strings.Contains(joined, "-P INPUT REJECT"):
		return setting(id, on, "iptables refuses incoming connections unless a rule allows them")
	case strings.Contains(joined, "-A INPUT"):
		return setting(id, unknown, "iptables has rules of its own, which weren't judged")
	default:
		return setting(id, off, "No firewall is on. A hosting provider's own firewall can't be seen from here")
	}
}

// linuxAntivirusUnits are the services well-known products run as.
var linuxAntivirusUnits = []struct{ unit, name string }{
	{"clamav-daemon", "ClamAV"},
	{"clamd@scan", "ClamAV"},
	{"mdatp", "Microsoft Defender"},
	{"falcon-sensor", "CrowdStrike Falcon"},
	{"sentinelone", "SentinelOne"},
	{"sophos-spl", "Sophos"},
	{"eea", "ESET"},
	{"ds_agent", "Trend Micro"},
}

func linuxAntivirus(ctx context.Context, env Env) inventory.Setting {
	for _, a := range linuxAntivirusUnits {
		if unitActive(ctx, env, a.unit) {
			return setting("antivirus", on, a.name)
		}
	}
	return setting("antivirus", unknown, "None of the products we know is running")
}

var aptUnattended = regexp.MustCompile(`APT::Periodic::Unattended-Upgrade\s+"([^"]*)"`)

func linuxAutoUpdates(ctx context.Context, env Env, inv *inventory.Inventory) inventory.Setting {
	const id = "auto_updates"
	switch {
	case hasSource(inv.Software, "dpkg"):
		out, err := runOK(ctx, env, "apt-config", "dump", "APT::Periodic::Unattended-Upgrade")
		if err != nil {
			return setting(id, unknown, "")
		}
		m := aptUnattended.FindSubmatch(out)
		if m == nil || string(m[1]) == "0" || string(m[1]) == "" {
			return setting(id, off, "Automatic security updates (unattended-upgrades) aren't switched on")
		}
		if !hasPackage(inv.Software, "unattended-upgrades") {
			return setting(id, off, "Automatic updates are asked for, but unattended-upgrades isn't installed")
		}
		return setting(id, on, "unattended-upgrades is on")
	case hasSource(inv.Software, "rpm"):
		if unitEnabled(ctx, env, "dnf-automatic-install.timer") {
			return setting(id, on, "dnf-automatic installs updates")
		}
		for _, u := range []string{"dnf-automatic.timer", "dnf5-automatic.timer"} {
			if !unitEnabled(ctx, env, u) {
				continue
			}
			if data, err := env.ReadFile("/etc/dnf/automatic.conf"); err == nil && dnfApplies.Match(data) {
				return setting(id, on, "dnf-automatic installs updates")
			}
			return setting(id, off, "dnf-automatic looks for updates but doesn't install them")
		}
		return setting(id, off, "Automatic updates (dnf-automatic) aren't switched on")
	default:
		return setting(id, unknown, "")
	}
}

var dnfApplies = regexp.MustCompile(`(?mi)^\s*apply_updates\s*=\s*(yes|true|1)\s*$`)

func hasPackage(sw []inventory.Software, name string) bool {
	for _, s := range sw {
		if s.Name == name {
			return true
		}
	}
	return false
}

func linuxScreenLock(ctx context.Context, env Env) inventory.Setting {
	out, err := runOK(ctx, env, "systemctl", "get-default")
	if err == nil && strings.TrimSpace(string(out)) == "multi-user.target" {
		return setting("screen_lock", notHere, "This machine has no desktop")
	}
	return setting("screen_lock", unknown, "")
}

func linuxRemoteLogin(ctx context.Context, env Env) inventory.Setting {
	const id = "remote_login"
	res, err := env.Run(ctx, "sshd", "-T")
	if err != nil {
		// Not on root's PATH everywhere.
		res, err = env.Run(ctx, "/usr/sbin/sshd", "-T")
	}
	if err != nil {
		if len(glob(env, "/usr/sbin/sshd")) > 0 {
			return setting(id, unknown, "")
		}
		return setting(id, notHere, "SSH isn't installed")
	}
	kv := map[string]string{}
	for _, l := range lines(res.Stdout) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		kv[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(v))
	}
	if res.ExitCode != 0 || kv["passwordauthentication"] == "" || kv["permitrootlogin"] == "" {
		return setting(id, unknown, "")
	}
	passwords := kv["passwordauthentication"] == "yes"
	switch {
	case passwords && kv["permitrootlogin"] == "yes":
		return setting(id, off, "SSH lets root sign in with a password")
	case passwords:
		return setting(id, off, "SSH accepts passwords, which can be guessed. Keys can't be")
	default:
		return setting(id, on, "SSH accepts keys, not passwords")
	}
}

// linuxAdmins counts root and everyone in the sudo, wheel or admin groups.
func linuxAdmins(env Env) *int {
	groups, err := env.ReadFile("/etc/group")
	if err != nil {
		return nil
	}
	people := map[string]bool{"root": true}
	for _, l := range lines(groups) {
		f := strings.Split(l, ":")
		if len(f) != 4 || (f[0] != "sudo" && f[0] != "wheel" && f[0] != "admin") {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				people[m] = true
			}
		}
	}
	n := len(people)
	return &n
}

func collectLinuxHealth(ctx context.Context, env Env, inv *inventory.Inventory) {
	out, err := runOK(ctx, env, "df", "-P", "-k", "-l")
	if err != nil {
		addErr(inv, "machine health", err)
		return
	}
	h := inventory.HealthReport{Checked: true, Disks: ParseDf(out)}
	if data, err := env.ReadFile("/proc/stat"); err == nil {
		h.StartedAt = bootTime(data)
	}
	h.RestartNeeded = linuxRestart(ctx, env, inv)
	inv.Health = h
}

// ParseDf reads df -P -k -l: real disks only, each once however many places
// it's mounted.
func ParseDf(out []byte) []inventory.Disk {
	disks := []inventory.Disk{}
	seen := map[string]bool{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 6 || !strings.HasPrefix(f[0], "/dev/") || strings.HasPrefix(f[0], "/dev/loop") || seen[f[0]] {
			continue
		}
		total, err1 := strconv.ParseInt(f[1], 10, 64)
		used, err2 := strconv.ParseInt(f[2], 10, 64)
		free, err3 := strconv.ParseInt(f[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || used+free <= 0 {
			continue
		}
		name := strings.Join(f[5:], " ")
		// Containers have single files from the host's disk mounted here.
		if strings.HasPrefix(name, "/etc/") {
			continue
		}
		seen[f[0]] = true
		// As df does: out of what people can use, without root's reserve.
		d := disk(name, (used+free)*1024, used*1024)
		d.TotalMB = total / 1024
		disks = append(disks, d)
	}
	return disks
}

func bootTime(stat []byte) string {
	for _, l := range lines(stat) {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			if s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && s > 0 {
				return time.Unix(s, 0).UTC().Format(time.RFC3339)
			}
		}
	}
	return ""
}

// linuxRestart is nil when the machine doesn't say.
func linuxRestart(ctx context.Context, env Env, inv *inventory.Inventory) *bool {
	yes, no := true, false
	if hasSource(inv.Software, "dpkg") {
		for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
			if _, err := env.ReadFile(p); err == nil {
				return &yes
			}
		}
		// Only this package leaves the note, so without it silence says nothing.
		if hasPackage(inv.Software, "update-notifier-common") || hasPackage(inv.Software, "unattended-upgrades") {
			return &no
		}
		return nil
	}
	res, err := env.Run(ctx, "needs-restarting", "-r")
	switch {
	case err != nil:
		return nil
	case res.ExitCode == 0:
		return &no
	case res.ExitCode == 1 && len(strings.TrimSpace(string(res.Stdout))) > 0:
		return &yes
	default:
		return nil
	}
}

type socket struct {
	address string
	port    int
	inode   string
}

const tcpListen = "0A"

// ParseProcNetTCP reads /proc/net/tcp or tcp6: the listening sockets.
func ParseProcNetTCP(data []byte) []socket {
	var out []socket
	for _, l := range lines(data) {
		f := strings.Fields(l)
		if len(f) < 10 || f[3] != tcpListen {
			continue
		}
		host, portHex, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(portHex, 16, 16)
		address, okAddr := procAddress(host)
		if !ok || err != nil || !okAddr {
			continue
		}
		out = append(out, socket{address: address, port: int(port), inode: f[9]})
	}
	return out
}

// procAddress decodes the kernel's form: 32-bit words in the CPU's own byte
// order, which is little-endian on every architecture the agent is built for.
func procAddress(s string) (string, bool) {
	raw, err := hex.DecodeString(s)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	ip, ok := netip.AddrFromSlice(raw)
	return ip.String(), ok
}

func collectLinuxPorts(env Env, inv *inventory.Inventory) {
	v4, err := env.ReadFile("/proc/net/tcp")
	if err != nil {
		addErr(inv, "open ports", err)
		return
	}
	sockets := ParseProcNetTCP(v4)
	v6, err := env.ReadFile("/proc/net/tcp6")
	if err == nil {
		sockets = append(sockets, ParseProcNetTCP(v6)...)
	} else if len(glob(env, "/proc/sys/net/ipv6")) > 0 {
		addErr(inv, "open ports", errors.Join(errors.New("IPv6 sockets"), err))
		return
	}
	programs := socketPrograms(env, sockets)
	list := make([]inventory.Port, 0, len(sockets))
	for _, s := range sockets {
		list = append(list, inventory.Port{Protocol: "tcp", Port: s.port, Address: s.address, Program: programs[s.inode]})
	}
	inv.Ports = portsReport(list)
}

// socketPrograms finds which program holds each socket, from the open files of
// every process. Without root only this user's own can be seen.
func socketPrograms(env Env, sockets []socket) map[string]string {
	wanted := map[string]bool{}
	for _, s := range sockets {
		wanted["socket:["+s.inode+"]"] = true
	}
	out := map[string]string{}
	if env.Readlink == nil || len(wanted) == 0 {
		return out
	}
	names := map[string]string{}
	for _, fd := range glob(env, "/proc/[0-9]*/fd/*") {
		target, err := env.Readlink(fd)
		if err != nil || !wanted[target] {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
		pid := strings.Split(fd, "/")[2]
		name, ok := names[pid]
		if !ok {
			comm, _ := env.ReadFile("/proc/" + pid + "/comm")
			name = strings.TrimSpace(string(comm))
			names[pid] = name
		}
		// Several processes can share one: the first in name order, so it's the
		// same in every report.
		if name != "" && (out[inode] == "" || name < out[inode]) {
			out[inode] = name
		}
	}
	return out
}
