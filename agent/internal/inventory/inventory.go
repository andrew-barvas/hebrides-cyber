// Package inventory is the wire format the agent sends to
// POST /api/agent/inventory. The server's zod schema
// (hebridescyber-app/src/lib/deviceAgent/inventorySchema.ts) is the other
// half of this contract: change both together, and bump SchemaVersion for
// anything that isn't purely additive.
package inventory

import "unicode/utf8"

// SchemaVersion is the payload version the server checks first. Version 2
// added Facts (Threat Watch's device facts); the server still accepts 1.
const SchemaVersion = 2

// Limits mirror the server's. The agent trims to them before sending so an
// unusually large machine still reports (with Truncated set) instead of
// being refused with a 413 or 400.
const (
	MaxSoftware       = 5000
	MaxPendingUpdates = 1000
	MaxHotfixes       = 1000
	MaxErrors         = 20
	MaxShortString    = 100 // versions, ids, dates, arch
	MaxNameString     = 200 // names, titles, publishers
	MaxErrorString    = 300
	MaxPathString     = 400 // install folders
	// Threat Watch facts (version 2).
	MaxDotnetReleases = 20
	MaxDotnetUpdates  = 500
	MaxDotnetRuntimes = 100
	MaxJavaRuntimes   = 100
	MaxCPUFeatures    = 64
	// Security settings, health and open ports.
	MaxSettings = 20
	MaxDisks    = 50
	MaxPorts    = 200
	// MaxBodyBytes is the server's request body limit.
	MaxBodyBytes = 2 * 1024 * 1024
)

// OS describes the operating system.
type OS struct {
	// Family is "windows", "macos" or "linux".
	Family string `json:"family"`
	// Name is the human name: "Microsoft Windows 11 Pro", "macOS", "Ubuntu".
	Name string `json:"name"`
	// Version is the comparable version: "10.0.22631.3447", "14.4.1", "22.04".
	Version string `json:"version"`
	// Build is the vendor build: Windows CurrentBuild, macOS BuildVersion.
	Build string `json:"build,omitempty"`
	// Release is the marketing release: Windows "23H2", Ubuntu "22.04.4 LTS (Jammy Jellyfish)".
	Release string `json:"release,omitempty"`
	Kernel  string `json:"kernel,omitempty"`
	Arch    string `json:"arch"`
	// DistroID / DistroVersionID are os-release ID and VERSION_ID (Linux only).
	DistroID        string `json:"distro_id,omitempty"`
	DistroVersionID string `json:"distro_version_id,omitempty"`
}

// Software is one installed package or application.
type Software struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher,omitempty"`
	// Source is where it was read from: registry, dpkg, rpm, pkgutil, app.
	Source string `json:"source"`
	// InstalledAt is YYYY-MM-DD when the source records it.
	InstalledAt string `json:"installed_at,omitempty"`
	Arch        string `json:"arch,omitempty"`
	// SourceName/SourceVersion are the distro source package (dpkg, rpm), which
	// is what OSV's Debian, Ubuntu and Red Hat advisories are keyed on.
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// PendingUpdate is an update the OS's own update source says is available
// and not installed.
type PendingUpdate struct {
	// ID is stable across reports: KB number, package name, softwareupdate label.
	ID      string `json:"id"`
	Title   string `json:"title"`
	Version string `json:"version,omitempty"`
	// Severity is the vendor's rating, lower-cased, when it gives one:
	// critical, important, moderate, low.
	Severity string `json:"severity,omitempty"`
	// Security is true when the vendor classes it as a security update.
	Security bool `json:"security"`
	// ReleasedAt is YYYY-MM-DD when the source gives a release date.
	ReleasedAt string `json:"released_at,omitempty"`
	Source     string `json:"source"`
}

// Hotfix is an installed Windows update (Get-HotFix).
type Hotfix struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on,omitempty"`
	Description string `json:"description,omitempty"`
}

// Inventory is the whole report.
type Inventory struct {
	SchemaVersion int    `json:"schema_version"`
	AgentVersion  string `json:"agent_version"`
	// CollectedAt is RFC 3339 UTC.
	CollectedAt string     `json:"collected_at"`
	Hostname    string     `json:"hostname"`
	OS          OS         `json:"os"`
	Software    []Software `json:"software"`
	// SoftwareChecked is false when no software source could be read, so the
	// server never treats an empty list as "nothing installed".
	SoftwareChecked bool            `json:"software_checked"`
	PendingUpdates  []PendingUpdate `json:"pending_updates"`
	// PendingUpdatesChecked is false when the update source failed or isn't
	// supported: the server then reports the device as "unknown", never as
	// up to date.
	PendingUpdatesChecked bool     `json:"pending_updates_checked"`
	Hotfixes              []Hotfix `json:"hotfixes"`
	// Facts are the Threat Watch collectors' answers (schema version 2).
	Facts Facts `json:"facts"`
	// Settings, Health and Ports each say whether they could be read. An older
	// server drops them, so they don't need a new schema version.
	Settings SettingsReport `json:"settings"`
	Health   HealthReport   `json:"health"`
	Ports    PortsReport    `json:"ports"`
	// Truncated is true when a list was cut to its limit.
	Truncated bool `json:"truncated"`
	// Errors are short per-collector failure notes.
	Errors []string `json:"errors"`
}

// How a protection stands. On always means the machine is protected: a guest
// account that is disabled is "on".
const (
	SettingOn            = "on"
	SettingOff           = "off"
	SettingUnknown       = "unknown"
	SettingNotApplicable = "not_applicable"
)

// Setting is one protection. The server knows the IDs (posture.ts) and what to
// do about each.
type Setting struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Detail is one short line saying what was found. Never an account name.
	Detail string `json:"detail,omitempty"`
}

// SettingsReport is the machine's protections.
type SettingsReport struct {
	Checked bool      `json:"checked"`
	Items   []Setting `json:"items"`
	// Admins is how many accounts can administer the machine, or null.
	Admins *int `json:"admins"`
}

// Disk is one local disk.
type Disk struct {
	// Name is the drive letter or where it's mounted: "C:", "/".
	Name        string `json:"name"`
	TotalMB     int64  `json:"total_mb"`
	UsedPercent int    `json:"used_percent"`
}

// HealthReport is what decides whether updates can finish installing.
type HealthReport struct {
	Checked bool `json:"checked"`
	// StartedAt is when the machine last started, RFC 3339 UTC.
	StartedAt string `json:"started_at,omitempty"`
	// RestartNeeded is null when the machine doesn't say.
	RestartNeeded *bool  `json:"restart_needed"`
	Disks         []Disk `json:"disks"`
}

// Port is a TCP port open to other machines, as far as the machine itself is
// concerned: a firewall may still refuse them.
type Port struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Program  string `json:"program,omitempty"`
	// Address is read to tell local-only ports apart, and never sent.
	Address string `json:"address,omitempty"`
}

// PortsReport is every port open to other machines.
type PortsReport struct {
	Checked bool   `json:"checked"`
	Open    []Port `json:"open"`
}

// Facts are the device facts Threat Watch's rules read (docs/THREAT-WATCH.md
// §3.3). Each block says separately whether it could be read: a block with
// Checked false gives "Couldn't check" for the threats that depend on it,
// never "Not seen".
type Facts struct {
	Dotnet  DotnetFacts  `json:"dotnet"`
	Java    JavaFacts    `json:"java"`
	HTTPSys HTTPSysFacts `json:"http_sys"`
	IIS     IISFacts     `json:"iis"`
	CPU     CPUFacts     `json:"cpu"`
}

// DotnetFacts are the installed .NET Framework releases, the .NET updates
// installed, and the .NET (Core) runtimes found in the install folders.
type DotnetFacts struct {
	Checked bool `json:"checked"`
	// Releases are .NET Framework releases: "3.5", "4.8.1".
	Releases []string `json:"releases"`
	// Updates are installed .NET Framework updates, as KB numbers.
	Updates  []string        `json:"updates"`
	Runtimes []DotnetRuntime `json:"runtimes"`
}

// DotnetRuntime is one shared runtime folder, as dotnet --list-runtimes
// would list it (read from disk; nothing is run).
type DotnetRuntime struct {
	// Name is the framework: Microsoft.NETCore.App, Microsoft.AspNetCore.App.
	Name    string `json:"name"`
	Version string `json:"version"`
}

// JavaFacts are the Java runtimes found on disk, bundled ones included.
type JavaFacts struct {
	Checked  bool          `json:"checked"`
	Runtimes []JavaRuntime `json:"runtimes"`
}

// JavaRuntime is read from a JDK or JRE's release file. Java is never run.
type JavaRuntime struct {
	// Version is JAVA_VERSION: "17.0.9", "21", "1.8.0_392".
	Version string `json:"version"`
	// Vendor is IMPLEMENTOR: "Eclipse Adoptium", "Oracle Corporation".
	Vendor string `json:"vendor,omitempty"`
	// Build is JAVA_RUNTIME_VERSION: "17.0.9+9".
	Build string `json:"build,omitempty"`
	// Path is the runtime's folder.
	Path string `json:"path"`
}

// HTTPSysFacts is the HTTP.sys driver's file version (Windows only).
type HTTPSysFacts struct {
	Checked bool `json:"checked"`
	// Version is "10.0.20348.2340", or "" where there is no HTTP.sys.
	Version string `json:"version"`
}

// IISFacts says whether the IIS web server (W3SVC) is installed.
type IISFacts struct {
	Checked   bool   `json:"checked"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
}

// CPUFacts are the instruction-set features the CPU reports and the OS
// enables, from a fixed list (cpu.go), and whether the machine is a guest of
// a hypervisor.
type CPUFacts struct {
	Checked  bool     `json:"checked"`
	Features []string `json:"features"`
	// VirtualMachine is null when it can't be told (not an x86-64 CPU).
	VirtualMachine *bool `json:"virtual_machine"`
	// Hypervisor is the hypervisor's CPUID vendor: "KVMKVMKVM", "Microsoft Hv".
	Hypervisor string `json:"hypervisor,omitempty"`
}

// Clip cuts s to at most n bytes on a rune boundary.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Normalise trims every list and string to the server's limits, and makes
// nil lists empty so they serialise as [] rather than null.
func (inv *Inventory) Normalise() {
	inv.Hostname = Clip(inv.Hostname, MaxNameString)
	inv.AgentVersion = Clip(inv.AgentVersion, MaxShortString)
	o := &inv.OS
	o.Family = Clip(o.Family, MaxShortString)
	o.Name = Clip(o.Name, MaxNameString)
	o.Version = Clip(o.Version, MaxShortString)
	o.Build = Clip(o.Build, MaxShortString)
	o.Release = Clip(o.Release, MaxNameString)
	o.Kernel = Clip(o.Kernel, MaxShortString)
	o.Arch = Clip(o.Arch, MaxShortString)
	o.DistroID = Clip(o.DistroID, MaxShortString)
	o.DistroVersionID = Clip(o.DistroVersionID, MaxShortString)

	if len(inv.Software) > MaxSoftware {
		inv.Software = inv.Software[:MaxSoftware]
		inv.Truncated = true
	}
	for i := range inv.Software {
		s := &inv.Software[i]
		s.Name = Clip(s.Name, MaxNameString)
		s.Version = Clip(s.Version, MaxShortString)
		s.Publisher = Clip(s.Publisher, MaxNameString)
		s.Source = Clip(s.Source, MaxShortString)
		s.InstalledAt = Clip(s.InstalledAt, MaxShortString)
		s.Arch = Clip(s.Arch, MaxShortString)
		s.SourceName = Clip(s.SourceName, MaxNameString)
		s.SourceVersion = Clip(s.SourceVersion, MaxShortString)
	}
	if len(inv.PendingUpdates) > MaxPendingUpdates {
		inv.PendingUpdates = inv.PendingUpdates[:MaxPendingUpdates]
		inv.Truncated = true
	}
	for i := range inv.PendingUpdates {
		p := &inv.PendingUpdates[i]
		p.ID = Clip(p.ID, MaxNameString)
		p.Title = Clip(p.Title, MaxNameString)
		p.Version = Clip(p.Version, MaxShortString)
		p.Severity = Clip(p.Severity, MaxShortString)
		p.ReleasedAt = Clip(p.ReleasedAt, MaxShortString)
		p.Source = Clip(p.Source, MaxShortString)
	}
	if len(inv.Hotfixes) > MaxHotfixes {
		inv.Hotfixes = inv.Hotfixes[:MaxHotfixes]
		inv.Truncated = true
	}
	for i := range inv.Hotfixes {
		h := &inv.Hotfixes[i]
		h.ID = Clip(h.ID, MaxShortString)
		h.InstalledOn = Clip(h.InstalledOn, MaxShortString)
		h.Description = Clip(h.Description, MaxNameString)
	}
	if len(inv.Errors) > MaxErrors {
		inv.Errors = inv.Errors[:MaxErrors]
	}
	for i := range inv.Errors {
		inv.Errors[i] = Clip(inv.Errors[i], MaxErrorString)
	}
	inv.Facts.normalise(inv)
	inv.normalisePosture()
	if inv.Software == nil {
		inv.Software = []Software{}
	}
	if inv.PendingUpdates == nil {
		inv.PendingUpdates = []PendingUpdate{}
	}
	if inv.Hotfixes == nil {
		inv.Hotfixes = []Hotfix{}
	}
	if inv.Errors == nil {
		inv.Errors = []string{}
	}
}

func clipList(list []string, max, each int, inv *Inventory) []string {
	if len(list) > max {
		list = list[:max]
		inv.Truncated = true
	}
	for i := range list {
		list[i] = Clip(list[i], each)
	}
	if list == nil {
		list = []string{}
	}
	return list
}

func (f *Facts) normalise(inv *Inventory) {
	d := &f.Dotnet
	d.Releases = clipList(d.Releases, MaxDotnetReleases, MaxShortString, inv)
	d.Updates = clipList(d.Updates, MaxDotnetUpdates, MaxShortString, inv)
	if len(d.Runtimes) > MaxDotnetRuntimes {
		d.Runtimes = d.Runtimes[:MaxDotnetRuntimes]
		inv.Truncated = true
	}
	for i := range d.Runtimes {
		d.Runtimes[i].Name = Clip(d.Runtimes[i].Name, MaxNameString)
		d.Runtimes[i].Version = Clip(d.Runtimes[i].Version, MaxShortString)
	}
	if d.Runtimes == nil {
		d.Runtimes = []DotnetRuntime{}
	}

	j := &f.Java
	if len(j.Runtimes) > MaxJavaRuntimes {
		j.Runtimes = j.Runtimes[:MaxJavaRuntimes]
		inv.Truncated = true
	}
	for i := range j.Runtimes {
		r := &j.Runtimes[i]
		r.Version = Clip(r.Version, MaxShortString)
		r.Vendor = Clip(r.Vendor, MaxNameString)
		r.Build = Clip(r.Build, MaxShortString)
		r.Path = Clip(r.Path, MaxPathString)
	}
	if j.Runtimes == nil {
		j.Runtimes = []JavaRuntime{}
	}

	f.HTTPSys.Version = Clip(f.HTTPSys.Version, MaxShortString)
	f.IIS.Version = Clip(f.IIS.Version, MaxShortString)
	f.CPU.Features = clipList(f.CPU.Features, MaxCPUFeatures, 32, inv)
	f.CPU.Hypervisor = Clip(f.CPU.Hypervisor, MaxShortString)
}

func clipSlice[T any](list []T, max int, inv *Inventory) []T {
	if len(list) > max {
		inv.Truncated = true
		return list[:max]
	}
	if list == nil {
		return []T{}
	}
	return list
}

func (inv *Inventory) normalisePosture() {
	s := &inv.Settings
	s.Items = clipSlice(s.Items, MaxSettings, inv)
	for i := range s.Items {
		s.Items[i].Detail = Clip(s.Items[i].Detail, MaxNameString)
	}
	h := &inv.Health
	h.Disks = clipSlice(h.Disks, MaxDisks, inv)
	for i := range h.Disks {
		h.Disks[i].Name = Clip(h.Disks[i].Name, MaxNameString)
	}
	p := &inv.Ports
	p.Open = clipSlice(p.Open, MaxPorts, inv)
	for i := range p.Open {
		p.Open[i].Program = Clip(p.Open[i].Program, MaxShortString)
		p.Open[i].Address = ""
	}
}
