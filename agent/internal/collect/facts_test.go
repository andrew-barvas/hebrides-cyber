package collect

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDotnetRelease(t *testing.T) {
	cases := map[int]string{533320: "4.8.1", 533325: "4.8.1", 528372: "4.8", 461814: "4.7.2", 394806: "4.6.2", 378389: "4.5", 0: "", 1000: ""}
	for release, want := range cases {
		if got := DotnetRelease(release); got != want {
			t.Errorf("DotnetRelease(%d) = %q, want %q", release, got, want)
		}
	}
}

func TestParseDotnetFramework(t *testing.T) {
	facts, err := ParseDotnetFramework(fixture(t, "ps-dotnet.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !facts.Checked || strings.Join(facts.Releases, ",") != "3.5,4.8.1" {
		t.Errorf("releases wrong: %#v", facts)
	}
	// Deduplicated and sorted; the same KB twice in the history counts once.
	if strings.Join(facts.Updates, ",") != "KB5131234,KB5137282" {
		t.Errorf("updates wrong: %#v", facts.Updates)
	}
}

func TestParseDotnetFrameworkRegistryKBsAndNoFramework(t *testing.T) {
	facts, err := ParseDotnetFramework([]byte(`{"release":0,"v35":false,"history":[],"history_error":"","registry_kbs":["KB2898850","kb2972107"]}`))
	if err != nil || !facts.Checked || len(facts.Releases) != 0 || strings.Join(facts.Updates, ",") != "KB2898850,KB2972107" {
		t.Errorf("got %#v, %v", facts, err)
	}
}

func TestParseDotnetFrameworkHistoryFailureIsNotChecked(t *testing.T) {
	facts, err := ParseDotnetFramework([]byte(`{"release":528040,"v35":false,"history":[],"history_error":"Exception from HRESULT: 0x80240438","registry_kbs":[]}`))
	if err == nil || !strings.Contains(err.Error(), "0x80240438") {
		t.Fatalf("want the history error, got %v", err)
	}
	if facts.Checked {
		t.Error("an unread update history must not read as checked")
	}
	if strings.Join(facts.Releases, ",") != "4.8" {
		t.Errorf("the release is still known: %#v", facts.Releases)
	}
	if _, err := ParseDotnetFramework([]byte("not json")); err == nil {
		t.Error("bad output is an error")
	}
}

func TestParseIIS(t *testing.T) {
	facts, err := ParseIIS(fixture(t, "ps-iis.json"))
	if err != nil || !facts.Checked || !facts.Installed || facts.Version != "10.0" {
		t.Errorf("got %#v, %v", facts, err)
	}
	facts, err = ParseIIS([]byte(`{"installed":false,"major":0,"minor":0}`))
	if err != nil || !facts.Checked || facts.Installed || facts.Version != "" {
		t.Errorf("no IIS: got %#v, %v", facts, err)
	}
	if _, err := ParseIIS([]byte("")); err == nil {
		t.Error("empty output is an error")
	}
}

func TestParseHTTPSys(t *testing.T) {
	if v, err := ParseHTTPSys(fixture(t, "ps-httpsys.txt")); err != nil || v != "10.0.22621.3447" {
		t.Errorf("got %q, %v", v, err)
	}
	for _, bad := range []string{"", "0.0.0.0", "10.0", "Get-Item : Cannot find path"} {
		if _, err := ParseHTTPSys([]byte(bad)); err == nil {
			t.Errorf("%q must be an error, never an empty version", bad)
		}
	}
}

func TestParseJavaRelease(t *testing.T) {
	rt, ok := ParseJavaRelease(fixture(t, "java-release-adoptium.txt"))
	if !ok || rt.Version != "17.0.9" || rt.Vendor != "Eclipse Adoptium" || rt.Build != "17.0.9+9" {
		t.Errorf("got %#v", rt)
	}
	if _, ok := ParseJavaRelease([]byte("NAME=\"something else\"\n")); ok {
		t.Error("a release file without JAVA_VERSION isn't Java's")
	}
}

func TestCollectJavaLinux(t *testing.T) {
	ubuntu := fixture(t, "java-release-ubuntu.txt")
	env, _ := fakeEnv(t, "linux", nil, map[string][]byte{
		"/usr/lib/jvm/java-17-openjdk-amd64/release": ubuntu,
		"/opt/corretto-21/release":                   []byte("IMPLEMENTOR=\"Amazon.com Inc.\"\nJAVA_VERSION=\"21.0.1\"\n"),
		"/opt/app/jre/release":                       []byte("JAVA_VERSION=\"1.8.0_392\"\n"),
		"/home/dev/jdk-22/release":                   []byte("JAVA_VERSION=\"22\"\n"),
		"/opt/notjava/release":                       []byte("VERSION=\"1\"\n"),
	})
	env.Getenv = func(k string) string {
		switch k {
		case "JAVA_HOME":
			return "/home/dev/jdk-22/"
		case "PATH":
			return "/usr/local/bin:/home/dev/jdk-22/bin:/usr/lib/jvm/java-17-openjdk-amd64/bin"
		}
		return ""
	}
	inv := Collect(context.Background(), env, "1.0.0")
	j := inv.Facts.Java
	if !j.Checked || len(j.Runtimes) != 4 {
		t.Fatalf("want 4 runtimes (one listed twice, one not Java), got %#v", j)
	}
	got := []string{}
	for _, r := range j.Runtimes {
		got = append(got, r.Path+"="+r.Version)
	}
	want := "/home/*/jdk-22=22,/opt/app/jre=1.8.0_392,/opt/corretto-21=21.0.1,/usr/lib/jvm/java-17-openjdk-amd64=17.0.9"
	if strings.Join(got, ",") != want {
		t.Errorf("got %s", strings.Join(got, ","))
	}
	// Off Windows the Windows-only facts are a definite "none".
	f := inv.Facts
	if !f.Dotnet.Checked || len(f.Dotnet.Releases) != 0 || !f.IIS.Checked || f.IIS.Installed || !f.HTTPSys.Checked || f.HTTPSys.Version != "" {
		t.Errorf("Windows-only facts wrong off Windows: %#v", f)
	}
}

func TestCollectJavaWindowsFindsProgramFilesAndBundled(t *testing.T) {
	env, _ := fakeEnv(t, "windows", nil, map[string][]byte{
		`C:\Program Files\Java\jdk-21\release`:                           []byte("JAVA_VERSION=\"21.0.5\"\nIMPLEMENTOR=\"Oracle Corporation\"\n"),
		`C:\Program Files\JetBrains\IDEA 2026.3\jbr\release`:             []byte("JAVA_VERSION=\"21.0.9\"\nIMPLEMENTOR=\"JetBrains s.r.o.\"\n"),
		`C:\Program Files (x86)\Vendor\App\jre\release`:                  []byte("JAVA_VERSION=\"17.0.12\"\n"),
		`C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.11`:    nil,
		`C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App\8.0.11`: nil,
		`C:\Program Files\dotnet\shared\Microsoft.NETCore.App\notes.txt`: nil,
	})
	env.Getenv = func(k string) string {
		switch k {
		case "ProgramFiles", "ProgramW6432":
			return `C:\Program Files`
		case "ProgramFiles(x86)":
			return `C:\Program Files (x86)`
		}
		return ""
	}
	env.Run = func(_ context.Context, name string, args ...string) (Result, error) {
		if args[len(args)-1] == PSJavaHomes {
			return Result{Stdout: []byte("[]")}, nil
		}
		return Result{}, errors.New("not in this test")
	}
	inv := Collect(context.Background(), env, "1.0.0")
	j := inv.Facts.Java
	if !j.Checked || len(j.Runtimes) != 3 {
		t.Fatalf("want 3 runtimes, got %#v", j)
	}
	if j.Runtimes[2].Path != `C:\Program Files\JetBrains\IDEA 2026.3\jbr` || j.Runtimes[2].Vendor != "JetBrains s.r.o." {
		t.Errorf("bundled runtime wrong (sorted by path): %#v", j.Runtimes)
	}
	rt := inv.Facts.Dotnet.Runtimes
	if len(rt) != 2 || rt[0].Name != "Microsoft.AspNetCore.App" || rt[1].Version != "8.0.11" {
		t.Errorf(".NET runtimes wrong: %#v", rt)
	}
	// The other Windows collectors failed in this test: unchecked.
	if inv.Facts.Dotnet.Checked || inv.Facts.IIS.Checked || inv.Facts.HTTPSys.Checked {
		t.Errorf("failed collectors read as checked: %#v", inv.Facts)
	}
}

// The first run on a real PC missed two runtimes in JetBrains folders under
// the user's profile and answered "checked, none found".
func TestCollectJavaInUserProfiles(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		files map[string]string
		want  string
	}{
		{"windows", map[string]string{
			`D:\Users\sam\AppData\Local\JetBrains\Installations\Rider231\jbr\release`:                      "17.0.7",
			`D:\Users\sam\AppData\Roaming\JetBrains\jetbrains-ai-lsp\jbr_21.0.7_b992.24\release`:           "21.0.7",
			`D:\Users\kit\.jdks\temurin-17\release`:                                                        "17.0.9",
			`D:\Users\kit\AppData\Local\Programs\Eclipse Adoptium\jdk-25\release`:                          "25.0.1",
			`D:\Users\kit\.vscode\extensions\redhat.java-1.50.0-win32-x64\jre\21.0.9-win32-x86_64\release`: "21.0.9",
		}, `D:\Users\*\.jdks\temurin-17=17.0.9,` +
			`D:\Users\*\.vscode\extensions\redhat.java-1.50.0-win32-x64\jre\21.0.9-win32-x86_64=21.0.9,` +
			`D:\Users\*\AppData\Local\JetBrains\Installations\Rider231\jbr=17.0.7,` +
			`D:\Users\*\AppData\Local\Programs\Eclipse Adoptium\jdk-25=25.0.1,` +
			`D:\Users\*\AppData\Roaming\JetBrains\jetbrains-ai-lsp\jbr_21.0.7_b992.24=21.0.7`},
		{"darwin", map[string]string{
			"/Users/sam/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/release": "21.0.4",
		}, "/Users/*/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home=21.0.4"},
		{"linux", map[string]string{
			"/home/sam/.sdkman/candidates/java/21.0.4-tem/release": "21.0.4",
			"/root/.sdkman/candidates/java/17.0.8-tem/release":     "17.0.8",
		}, "/home/*/.sdkman/candidates/java/21.0.4-tem=21.0.4,/root/.sdkman/candidates/java/17.0.8-tem=17.0.8"},
	} {
		files := map[string][]byte{}
		for p, v := range tc.files {
			files[p] = []byte("JAVA_VERSION=\"" + v + "\"\n")
		}
		env, _ := fakeEnv(t, tc.goos, nil, files)
		env.Getenv = func(k string) string {
			if k == "PUBLIC" && tc.goos == "windows" {
				return `D:\Users\Public`
			}
			return ""
		}
		if tc.goos == "windows" {
			env.Run = func(_ context.Context, _ string, args ...string) (Result, error) {
				if args[len(args)-1] == PSJavaHomes {
					return Result{Stdout: []byte("[]")}, nil
				}
				return Result{}, errors.New("not in this test")
			}
		}
		j := Collect(context.Background(), env, "1.0.0").Facts.Java
		got := []string{}
		for _, r := range j.Runtimes {
			got = append(got, r.Path+"="+r.Version)
		}
		if !j.Checked || strings.Join(got, ",") != tc.want {
			t.Errorf("%s: checked=%v\n got %s\nwant %s", tc.goos, j.Checked, strings.Join(got, ","), tc.want)
		}
	}
}

func TestMaskUser(t *testing.T) {
	env := Env{GOOS: "windows"}
	for in, want := range map[string]string{
		`c:\users\sam\jdk`:             `C:\Users\*\jdk`,
		`C:\Users\sam`:                 `C:\Users\sam`,
		`C:\Program Files\Java\jdk-21`: `C:\Program Files\Java\jdk-21`,
		`C:\UsersOld\sam\jdk`:          `C:\UsersOld\sam\jdk`,
	} {
		if got := maskUser(env, in); got != want {
			t.Errorf("maskUser(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeCPU(t *testing.T) {
	c := DecodeCPU(fakeCPU(vbmiGuest))
	if !c.Checked || !strings.Contains(","+strings.Join(c.Features, ",")+",", ",avx512vbmi,") || !strings.Contains(strings.Join(c.Features, ","), "bmi2") {
		t.Errorf("features wrong: %#v", c.Features)
	}
	if c.VirtualMachine == nil || !*c.VirtualMachine || c.Hypervisor != "KVMKVMKVM" {
		t.Errorf("VM wrong: %v %q", c.VirtualMachine, c.Hypervisor)
	}

	// The CPU has AVX-512 but the OS doesn't save ZMM state: not usable.
	noZMM := vbmiGuest
	noZMM.xcr0 = 0x7
	c = DecodeCPU(fakeCPU(noZMM))
	for _, f := range c.Features {
		if strings.HasPrefix(f, "avx512") {
			t.Errorf("%s reported without OS support", f)
		}
	}
	if !strings.Contains(strings.Join(c.Features, ","), "avx2") {
		t.Errorf("AVX2 is still usable: %#v", c.Features)
	}

	// No OSXSAVE: no AVX at all, and XGETBV must not be called.
	noXSAVE := vbmiGuest
	noXSAVE.ecx1 &^= 1 << 27
	cpu := fakeCPU(noXSAVE)
	cpu.XGetBV = func() (uint32, uint32) { t.Fatal("XGETBV without OSXSAVE"); return 0, 0 }
	for _, f := range DecodeCPU(cpu).Features {
		if strings.HasPrefix(f, "avx") {
			t.Errorf("%s reported without OSXSAVE", f)
		}
	}

	// Windows' own OS on Hyper-V (the root partition) is the physical machine.
	root := cpuRegs{ecx1: 1 << 31, hypervisor: "Microsoft Hv", rootPartition: true}
	if c := DecodeCPU(fakeCPU(root)); c.VirtualMachine == nil || *c.VirtualMachine || c.Hypervisor != "Microsoft Hv" {
		t.Errorf("root partition read as a VM: %#v", c)
	}
	guest := root
	guest.rootPartition = false
	if c := DecodeCPU(fakeCPU(guest)); !*c.VirtualMachine {
		t.Error("a Hyper-V guest is a VM")
	}
	if c := DecodeCPU(fakeCPU(cpuRegs{})); *c.VirtualMachine || len(c.Features) != 0 {
		t.Errorf("bare CPU: %#v", c)
	}
}

func TestCollectCPUWithoutCPUID(t *testing.T) {
	env, _ := fakeEnv(t, "linux", nil, nil)
	env.CPUID = nil
	env.GOARCH = "arm64"
	inv := Collect(context.Background(), env, "1.0.0")
	if c := inv.Facts.CPU; !c.Checked || len(c.Features) != 0 || c.VirtualMachine != nil {
		t.Errorf("an ARM CPU has none of the x86 features, VM unknown: %#v", c)
	}
	env.GOARCH = "amd64"
	inv = Collect(context.Background(), env, "1.0.0")
	if inv.Facts.CPU.Checked || !strings.Contains(strings.Join(inv.Errors, "|"), "cpu features") {
		t.Errorf("x86-64 without CPUID must be unchecked: %#v", inv.Facts.CPU)
	}
}

func TestSystemCPUID(t *testing.T) {
	c := systemCPUID()
	if c == nil {
		t.Skip("not x86-64")
	}
	got := DecodeCPU(c)
	if !got.Checked || got.VirtualMachine == nil {
		t.Errorf("real CPU decode: %#v", got)
	}
	t.Logf("this CPU: %v (vm=%v %s)", got.Features, *got.VirtualMachine, got.Hypervisor)
}

func TestPathHelpers(t *testing.T) {
	if got := joinPath("windows", `C:\Program Files\`, "Java", "release"); got != `C:\Program Files\Java\release` {
		t.Errorf("joinPath windows: %q", got)
	}
	if got := joinPath("linux", "/usr/lib/jvm/", "x", "release"); got != "/usr/lib/jvm/x/release" {
		t.Errorf("joinPath linux: %q", got)
	}
	if dir, last := splitDir("windows", `C:\jdk\bin\`); dir != `C:\jdk` || last != "bin" {
		t.Errorf("splitDir windows: %q %q", dir, last)
	}
	if dir, last := splitDir("linux", "bin"); dir != "" || last != "bin" {
		t.Errorf("splitDir bare: %q %q", dir, last)
	}
	if v, err := decodeStrings([]byte(`"C:\\jdk"`)); err != nil || len(v) != 1 || v[0] != `C:\jdk` {
		t.Errorf("one string: %v %v", v, err)
	}
	if v, err := decodeStrings([]byte("")); err != nil || v != nil {
		t.Errorf("empty: %v %v", v, err)
	}
}
