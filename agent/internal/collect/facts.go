package collect

// Threat Watch device facts (docs/THREAT-WATCH.md §3.3): the .NET Framework
// release and updates, .NET runtimes, Java runtimes, IIS, the HTTP.sys
// version and CPU features. Every collector only reads: registry values,
// file versions and the `release` file a JDK ships. Nothing is run but
// PowerShell's read-only cmdlets, and never `java` or `dotnet`.
//
// Each block reports Checked separately. A collector that fails leaves its
// block unchecked and records the error, so the server answers "Couldn't
// check" for the threats that depend on it, never "Not seen".

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/andrew-barvas/hebrides-cyber/agent/internal/inventory"
)

// collectFacts fills inv.Facts for a supported OS.
func collectFacts(ctx context.Context, env Env, inv *inventory.Inventory) {
	f := &inv.Facts
	if env.GOOS == "windows" {
		collectDotnetFramework(ctx, env, inv)
		collectIIS(ctx, env, inv)
		collectHTTPSys(ctx, env, inv)
	} else {
		// The .NET Framework, IIS and HTTP.sys are parts of Windows: on macOS
		// and Linux there are none, and that is a definite answer.
		f.Dotnet.Checked = true
		f.IIS.Checked = true
		f.HTTPSys.Checked = true
	}
	f.Dotnet.Runtimes = DotnetRuntimes(env)
	collectJava(ctx, env, inv)
	collectCPU(env, inv)
}

// ---- Paths (built for env.GOOS, so tests run on any OS) ------------------------

func pathSep(goos string) string {
	if goos == "windows" {
		return `\`
	}
	return "/"
}

func joinPath(goos string, parts ...string) string {
	sep := pathSep(goos)
	out := strings.TrimRight(parts[0], `/\`)
	for _, p := range parts[1:] {
		out += sep + strings.Trim(p, `/\`)
	}
	return out
}

// splitDir returns the folder holding p and p's last element.
func splitDir(goos, p string) (string, string) {
	p = strings.TrimRight(p, `/\`)
	cut := strings.LastIndex(p, "/")
	if goos == "windows" {
		cut = strings.LastIndexAny(p, `/\`)
	}
	if cut < 0 {
		return "", p
	}
	return p[:cut], p[cut+1:]
}

func getenv(env Env, key string) string {
	if env.Getenv == nil {
		return ""
	}
	return strings.TrimSpace(env.Getenv(key))
}

func glob(env Env, pattern string) []string {
	if env.Glob == nil {
		return nil
	}
	// Glob only fails on a malformed pattern; ours are fixed.
	m, _ := env.Glob(pattern)
	return m
}

// programFiles is every distinct Program Files folder.
func programFiles(env Env) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range []string{"ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"} {
		v := strings.TrimRight(getenv(env, k), `\`)
		if v != "" && !seen[strings.ToLower(v)] {
			seen[strings.ToLower(v)] = true
			out = append(out, v)
		}
	}
	return out
}

// ---- .NET Framework (Windows) ------------------------------------------------------

// PSDotnetFramework reads the .NET Framework 4.x release key and whether 3.5
// is installed, and lists the .NET updates installed: the Windows Update
// history titles that name .NET, and the legacy per-update registry keys.
const PSDotnetFramework = psPrelude + `$o=[ordered]@{release=0;v35=$false;history=@();history_error='';registry_kbs=@()};` +
	`$k=Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue;if($k -and $k.Release){$o.release=[int]$k.Release};` +
	`$k=Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue;if($k -and $k.Install -eq 1){$o.v35=$true};` +
	`$o.registry_kbs=@(foreach($r in 'HKLM:\SOFTWARE\Microsoft\Updates','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Updates'){if(Test-Path -LiteralPath $r){Get-ChildItem -LiteralPath $r -Recurse -ErrorAction SilentlyContinue|Where-Object{$_.PSChildName -match '^KB\d+' -and $_.Name -match '\.NET'}|ForEach-Object{[string]$_.PSChildName}}});` +
	`try{$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$n=$s.GetTotalHistoryCount();if($n -gt 0){$o.history=@($s.QueryHistory(0,$n)|Where-Object{($_.ResultCode -eq 2 -or $_.ResultCode -eq 3) -and $_.Title -match '\.NET'}|ForEach-Object{[string]$_.Title})}}catch{$o.history_error=[string]$_.Exception.Message};` +
	`[pscustomobject]$o|ConvertTo-Json -Compress -Depth 3`

type psDotnet struct {
	Release      int      `json:"release"`
	V35          bool     `json:"v35"`
	History      []string `json:"history"`
	HistoryError string   `json:"history_error"`
	RegistryKBs  []string `json:"registry_kbs"`
}

// dotnetReleases maps the v4 Full Release value to the release it is at
// least (Microsoft's "Determine which .NET Framework versions are
// installed" table).
var dotnetReleases = []struct {
	min     int
	release string
}{
	{533320, "4.8.1"},
	{528040, "4.8"},
	{461808, "4.7.2"},
	{461308, "4.7.1"},
	{460798, "4.7"},
	{394802, "4.6.2"},
	{394254, "4.6.1"},
	{393295, "4.6"},
	{379893, "4.5.2"},
	{378675, "4.5.1"},
	{378389, "4.5"},
}

// DotnetRelease names the release for a v4 Full Release value, or "" for none.
func DotnetRelease(release int) string {
	for _, r := range dotnetReleases {
		if release >= r.min {
			return r.release
		}
	}
	return ""
}

var kbRE = regexp.MustCompile(`(?i)\bKB(\d{6,8})\b`)

// ParseDotnetFramework reads PSDotnetFramework output. The error is non-nil
// when the update history couldn't be read: the releases are still right,
// but the update list may be short, so the block isn't checked.
func ParseDotnetFramework(out []byte) (inventory.DotnetFacts, error) {
	var p psDotnet
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(stripBOM(out)))), &p); err != nil {
		return inventory.DotnetFacts{}, err
	}
	facts := inventory.DotnetFacts{Releases: []string{}, Updates: []string{}}
	if p.V35 {
		facts.Releases = append(facts.Releases, "3.5")
	}
	if r := DotnetRelease(p.Release); r != "" {
		facts.Releases = append(facts.Releases, r)
	}
	seen := map[string]bool{}
	for _, s := range append(append([]string{}, p.History...), p.RegistryKBs...) {
		for _, m := range kbRE.FindAllStringSubmatch(s, -1) {
			kb := "KB" + m[1]
			if !seen[kb] {
				seen[kb] = true
				facts.Updates = append(facts.Updates, kb)
			}
		}
	}
	sort.Strings(facts.Updates)
	if p.HistoryError != "" {
		return facts, fmt.Errorf("update history: %s", strings.TrimSpace(p.HistoryError))
	}
	facts.Checked = true
	return facts, nil
}

func collectDotnetFramework(ctx context.Context, env Env, inv *inventory.Inventory) {
	out, err := powershell(ctx, env, PSDotnetFramework)
	if err != nil {
		addErr(inv, ".NET Framework", err)
		return
	}
	facts, err := ParseDotnetFramework(out)
	if err != nil {
		addErr(inv, ".NET Framework", err)
	}
	inv.Facts.Dotnet.Checked = facts.Checked
	inv.Facts.Dotnet.Releases = facts.Releases
	inv.Facts.Dotnet.Updates = facts.Updates
}

// ---- .NET runtimes (every OS) -----------------------------------------------------------

// dotnetSharedRoots are the folders `dotnet --list-runtimes` reads.
func dotnetSharedRoots(env Env) []string {
	switch env.GOOS {
	case "windows":
		var out []string
		for _, pf := range programFiles(env) {
			out = append(out, joinPath("windows", pf, "dotnet", "shared"))
		}
		return out
	case "darwin":
		return []string{"/usr/local/share/dotnet/shared", "/usr/local/share/dotnet/x64/shared"}
	default:
		return []string{"/usr/share/dotnet/shared", "/usr/lib/dotnet/shared", "/usr/lib64/dotnet/shared", "/opt/dotnet/shared"}
	}
}

// DotnetRuntimes lists shared/<framework>/<version> folders.
func DotnetRuntimes(env Env) []inventory.DotnetRuntime {
	runtimes := []inventory.DotnetRuntime{}
	seen := map[string]bool{}
	for _, root := range dotnetSharedRoots(env) {
		for _, p := range glob(env, joinPath(env.GOOS, root, "*", "*")) {
			rest, version := splitDir(env.GOOS, p)
			_, name := splitDir(env.GOOS, rest)
			if version == "" || version[0] < '0' || version[0] > '9' || !strings.HasPrefix(name, "Microsoft.") {
				continue
			}
			key := name + "\x00" + version
			if !seen[key] {
				seen[key] = true
				runtimes = append(runtimes, inventory.DotnetRuntime{Name: name, Version: version})
			}
		}
	}
	sort.Slice(runtimes, func(i, j int) bool {
		if runtimes[i].Name != runtimes[j].Name {
			return runtimes[i].Name < runtimes[j].Name
		}
		return runtimes[i].Version < runtimes[j].Version
	})
	return runtimes
}

// ---- IIS and HTTP.sys (Windows) ---------------------------------------------------------

// PSIIS says whether the IIS web server service (W3SVC) is installed, and
// its version from the InetStp key.
const PSIIS = psPrelude + `$s=Get-Service -Name W3SVC -ErrorAction SilentlyContinue;$k=Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue;` +
	`[pscustomobject]@{installed=[bool]$s;major=$(if($k){[int]$k.MajorVersion}else{0});minor=$(if($k){[int]$k.MinorVersion}else{0})}|ConvertTo-Json -Compress`

type psIIS struct {
	Installed bool `json:"installed"`
	Major     int  `json:"major"`
	Minor     int  `json:"minor"`
}

// ParseIIS reads PSIIS output.
func ParseIIS(out []byte) (inventory.IISFacts, error) {
	var p psIIS
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(stripBOM(out)))), &p); err != nil {
		return inventory.IISFacts{}, err
	}
	facts := inventory.IISFacts{Checked: true, Installed: p.Installed}
	if p.Installed && p.Major > 0 {
		facts.Version = strconv.Itoa(p.Major) + "." + strconv.Itoa(p.Minor)
	}
	return facts, nil
}

func collectIIS(ctx context.Context, env Env, inv *inventory.Inventory) {
	out, err := powershell(ctx, env, PSIIS)
	if err == nil {
		var facts inventory.IISFacts
		if facts, err = ParseIIS(out); err == nil {
			inv.Facts.IIS = facts
			return
		}
	}
	addErr(inv, "IIS", err)
}

// PSHTTPSys reads the HTTP.sys driver's file version. Every supported Windows
// has the driver, so a missing file is an error (a 32-bit PowerShell would
// see SysWOW64 instead), never "no HTTP.sys".
const PSHTTPSys = psPrelude + `$v=(Get-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\http.sys')).VersionInfo;` +
	`'{0}.{1}.{2}.{3}' -f $v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart`

var fourPartVersion = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

// ParseHTTPSys reads PSHTTPSys output.
func ParseHTTPSys(out []byte) (string, error) {
	v := strings.TrimSpace(string(stripBOM(out)))
	if !fourPartVersion.MatchString(v) || v == "0.0.0.0" {
		return "", fmt.Errorf("unexpected HTTP.sys version %q", inventory.Clip(v, 40))
	}
	return v, nil
}

func collectHTTPSys(ctx context.Context, env Env, inv *inventory.Inventory) {
	out, err := powershell(ctx, env, PSHTTPSys)
	if err == nil {
		var v string
		if v, err = ParseHTTPSys(out); err == nil {
			inv.Facts.HTTPSys = inventory.HTTPSysFacts{Checked: true, Version: v}
			return
		}
	}
	addErr(inv, "HTTP.sys version", err)
}

// ---- Java runtimes (every OS) ---------------------------------------------------------

// PSJavaHomes lists the install folders Java vendors record in the registry.
const PSJavaHomes = psPrelude + `ConvertTo-Json -Compress -InputObject @(foreach($r in 'HKLM:\SOFTWARE\JavaSoft','HKLM:\SOFTWARE\WOW6432Node\JavaSoft','HKLM:\SOFTWARE\Eclipse Adoptium','HKLM:\SOFTWARE\Azul Systems','HKLM:\SOFTWARE\Microsoft\JDK','HKLM:\SOFTWARE\Amazon Corretto'){` +
	`if(Test-Path -LiteralPath $r){Get-ChildItem -LiteralPath $r -Recurse -ErrorAction SilentlyContinue|ForEach-Object{foreach($n in 'JavaHome','Path','InstallationPath'){$h=$_.GetValue($n);if($h){[string]$h}}}}})`

// usersDir is the folder that holds every person's home folder. The agent
// runs as SYSTEM or root, so its own home says nothing about theirs.
func usersDir(env Env) string {
	switch env.GOOS {
	case "windows":
		if parent, _ := splitDir("windows", getenv(env, "PUBLIC")); parent != "" {
			return parent
		}
		return `C:\Users`
	case "darwin":
		return "/Users"
	default:
		return "/home"
	}
}

// maskUser replaces the person's folder name in a path with "*". Account
// names are often people's names, and the version is what matters.
func maskUser(env Env, p string) string {
	root := usersDir(env) + pathSep(env.GOOS)
	if len(p) <= len(root) || !strings.EqualFold(p[:len(root)], root) {
		return p
	}
	rest := p[len(root):]
	cut := strings.IndexAny(rest, `/\`)
	if cut < 0 {
		return p
	}
	return root + "*" + rest[cut:]
}

// javaUserPatterns are where JDKs and JREs sit in people's home folders:
// per-user installs, the copies JetBrains tools and VS Code bring, and the
// ones Gradle, SDKMAN and Scoop download.
func javaUserPatterns(env Env) []string {
	homes := []string{joinPath(env.GOOS, usersDir(env), "*")}
	rests := []string{
		".jdks/*/release",
		".gradle/jdks/*/release",
		".sdkman/candidates/java/*/release",
		".vscode/extensions/*/jre/*/release",
	}
	switch env.GOOS {
	case "windows":
		rests = append(rests,
			"AppData/Local/Programs/*/release",
			"AppData/Local/Programs/*/*/release",
			"AppData/Local/Programs/*/jbr/release",
			"AppData/Local/Programs/*/jre/release",
			"AppData/Local/JetBrains/*/*/jbr/release",
			"AppData/Local/JetBrains/Toolbox/apps/*/jbr/release",
			"AppData/Local/JetBrains/Toolbox/apps/*/*/*/jbr/release",
			"AppData/Roaming/JetBrains/*/jbr*/release",
			"scoop/apps/*/*/release",
		)
	case "darwin":
		rests = append(rests,
			"Library/Java/JavaVirtualMachines/*/Contents/Home/release",
			".gradle/jdks/*/*/Contents/Home/release",
			"Applications/*.app/Contents/jbr/Contents/Home/release",
		)
	default:
		homes = append(homes, "/root")
		rests = append(rests,
			".local/share/JetBrains/Toolbox/apps/*/jbr/release",
			".local/share/JetBrains/Toolbox/apps/*/*/*/jbr/release",
		)
	}
	var out []string
	for _, h := range homes {
		for _, rest := range rests {
			out = append(out, joinPath(env.GOOS, append([]string{h}, strings.Split(rest, "/")...)...))
		}
	}
	return out
}

// javaReleasePatterns are where JDKs and JREs are installed for the whole
// machine, including the copies applications bundle (jre, jbr and runtime
// folders).
func javaReleasePatterns(env Env) []string {
	switch env.GOOS {
	case "windows":
		var out []string
		for _, pf := range programFiles(env) {
			for _, rest := range [][]string{{"*", "release"}, {"*", "*", "release"}, {"*", "jre", "release"}, {"*", "*", "jre", "release"}, {"*", "jbr", "release"}, {"*", "*", "jbr", "release"}} {
				out = append(out, joinPath("windows", append([]string{pf}, rest...)...))
			}
		}
		return out
	case "darwin":
		return []string{
			"/Library/Java/JavaVirtualMachines/*/Contents/Home/release",
			"/System/Library/Java/JavaVirtualMachines/*/Contents/Home/release",
			"/Applications/*.app/Contents/jbr/Contents/Home/release",
			"/Applications/*.app/Contents/jre/Contents/Home/release",
			"/Applications/*.app/Contents/runtime/Contents/Home/release",
			"/Applications/*.app/Contents/PlugIns/*/Contents/Home/release",
			"/opt/homebrew/opt/*/libexec/openjdk.jdk/Contents/Home/release",
			"/usr/local/opt/*/libexec/openjdk.jdk/Contents/Home/release",
		}
	default:
		return []string{
			"/usr/lib/jvm/*/release",
			"/usr/lib64/jvm/*/release",
			"/usr/java/*/release",
			"/usr/local/*/release",
			"/opt/*/release",
			"/opt/*/*/release",
			"/opt/*/jre/release",
			"/opt/*/*/jre/release",
		}
	}
}

// javaHomesFromEnv are JAVA_HOME and the parents of PATH's bin folders.
func javaHomesFromEnv(env Env) []string {
	var homes []string
	if h := getenv(env, "JAVA_HOME"); h != "" {
		homes = append(homes, h)
	}
	listSep := ":"
	if env.GOOS == "windows" {
		listSep = ";"
	}
	for _, entry := range strings.Split(getenv(env, "PATH"), listSep) {
		entry = strings.Trim(strings.TrimSpace(entry), `"`)
		parent, last := splitDir(env.GOOS, entry)
		if parent != "" && strings.EqualFold(last, "bin") {
			homes = append(homes, parent)
		}
	}
	return homes
}

// ParseJavaRelease reads a JDK or JRE `release` file (KEY="value" lines). A
// file without JAVA_VERSION isn't Java's.
func ParseJavaRelease(data []byte) (inventory.JavaRuntime, bool) {
	kv := ParseOSRelease(data)
	v := kv["JAVA_VERSION"]
	if v == "" {
		return inventory.JavaRuntime{}, false
	}
	return inventory.JavaRuntime{Version: v, Vendor: kv["IMPLEMENTOR"], Build: kv["JAVA_RUNTIME_VERSION"]}, true
}

// decodeStrings accepts a JSON array of strings, one string, or nothing.
func decodeStrings(out []byte) ([]string, error) {
	trimmed := strings.TrimSpace(string(stripBOM(out)))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var one string
		err := json.Unmarshal([]byte(trimmed), &one)
		return []string{one}, err
	}
	var many []string
	err := json.Unmarshal([]byte(trimmed), &many)
	return many, err
}

func collectJava(ctx context.Context, env Env, inv *inventory.Inventory) {
	checked := true
	homes := javaHomesFromEnv(env)
	if env.GOOS == "windows" {
		out, err := powershell(ctx, env, PSJavaHomes)
		var reg []string
		if err == nil {
			reg, err = decodeStrings(out)
		}
		if err != nil {
			// A runtime known only to the registry would be missed: unknown.
			addErr(inv, "Java runtimes (registry)", err)
			checked = false
		}
		homes = append(homes, reg...)
	}
	var files []string
	for _, h := range homes {
		files = append(files, joinPath(env.GOOS, h, "release"))
	}
	for _, p := range append(javaReleasePatterns(env), javaUserPatterns(env)...) {
		files = append(files, glob(env, p)...)
	}

	seen := map[string]bool{}
	runtimes := []inventory.JavaRuntime{}
	for _, f := range files {
		home, _ := splitDir(env.GOOS, f)
		key := home
		if env.GOOS != "linux" {
			key = strings.ToLower(home)
		}
		if home == "" || seen[key] {
			continue
		}
		seen[key] = true
		data, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		if rt, ok := ParseJavaRelease(data); ok {
			rt.Path = maskUser(env, home)
			runtimes = append(runtimes, rt)
		}
	}
	sort.SliceStable(runtimes, func(i, j int) bool { return runtimes[i].Path < runtimes[j].Path })
	inv.Facts.Java = inventory.JavaFacts{Checked: checked, Runtimes: runtimes}
}
