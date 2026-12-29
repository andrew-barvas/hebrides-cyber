package collect

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/andrew-barvas/hebrides-cyber/agent/internal/inventory"
)

func states(r inventory.SettingsReport) map[string]string {
	out := map[string]string{}
	for _, s := range r.Items {
		out[s.ID] = s.State
	}
	return out
}

func windowsStates(t *testing.T, out string) map[string]string {
	t.Helper()
	r, err := ParseWindowsSettings([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	return states(r)
}

func TestWindowsSettings(t *testing.T) {
	r, err := ParseWindowsSettings(fixture(t, "ps-settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"disk_encryption": off, "firewall": off, "antivirus": on, "antivirus_current": on,
		"auto_updates": on, "screen_lock": on, "remote_login": on, "guest_account": on,
	}
	if got := states(r); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if r.Admins == nil || *r.Admins != 2 {
		t.Errorf("admins: %v", r.Admins)
	}
	if !strings.Contains(r.Items[1].Detail, "public") {
		t.Errorf("the firewall detail should name the network: %q", r.Items[1].Detail)
	}
}

func TestWindowsSettingsThatCantBeReadAreUnknownNeverOff(t *testing.T) {
	for id, state := range windowsStates(t, `{}`) {
		if state != unknown {
			t.Errorf("%s: %s", id, state)
		}
	}
	// A server doesn't list other makers' antivirus, so Defender being off proves nothing.
	if got := windowsStates(t, `{"server":true,"defender":{"on":false,"age":0},"update_service":"Manual"}`); got["antivirus"] != unknown || got["auto_updates"] != unknown {
		t.Errorf("server: %v", got)
	}
	if _, err := ParseWindowsSettings([]byte("Access denied")); err == nil {
		t.Error("output that isn't JSON must be an error")
	}
}

func TestWindowsSettingsVariants(t *testing.T) {
	for name, c := range map[string]struct{ in, id, want string }{
		"bitlocker on":              {`{"bitlocker":1}`, "disk_encryption", on},
		"bitlocker locked":          {`{"bitlocker":2}`, "disk_encryption", unknown},
		"another firewall":          {`{"firewall":[{"name":"Public","on":false}],"other_firewall":["ESET Firewall"]}`, "firewall", on},
		"antivirus out of date":     {`{"antivirus":[{"name":"X","state":397584}]}`, "antivirus_current", off},
		"antivirus stopped":         {`{"antivirus":[{"name":"X","state":393216}]}`, "antivirus", off},
		"one stopped, one running":  {`{"antivirus":[{"name":"X","state":393216},{"name":"Y","state":397312}]}`, "antivirus", on},
		"old Defender definitions":  {`{"defender":{"on":true,"age":30}}`, "antivirus_current", off},
		"no antivirus on a desktop": {`{"server":false,"antivirus":[],"defender":{"on":false,"age":0}}`, "antivirus", off},
		"updates disabled":          {`{"server":false,"update_service":"Disabled"}`, "auto_updates", off},
		"updates off by policy":     {`{"server":false,"update_service":"Manual","update_policy":{"off":1,"option":0}}`, "auto_updates", off},
		"updates wait for someone":  {`{"server":true,"update_service":"Manual","update_policy":{"off":0,"option":3}}`, "auto_updates", off},
		"updates by policy":         {`{"server":true,"update_service":"Manual","update_policy":{"off":0,"option":4}}`, "auto_updates", on},
		"no lock rule":              {`{"lock_seconds":0}`, "screen_lock", unknown},
		"remote desktop off":        {`{"rdp_blocked":1,"rdp_nla":0}`, "remote_login", on},
		"remote desktop, no NLA":    {`{"rdp_blocked":0,"rdp_nla":0}`, "remote_login", off},
		"guest enabled":             {`{"guest":true}`, "guest_account", off},
	} {
		if got := windowsStates(t, c.in)[c.id]; got != c.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

// PowerShell unrolls a list of one: seen on a real PC with only Defender.
func TestWindowsSettingsWithOneOfEach(t *testing.T) {
	got := windowsStates(t, `{"firewall":{"name":"Public","on":false},"other_firewall":"ESET Firewall","antivirus":{"name":"Windows Defender","state":397568}}`)
	if got["firewall"] != on || got["antivirus"] != on || got["antivirus_current"] != on {
		t.Errorf("got %v", got)
	}
	if got := windowsStates(t, `{"firewall":null,"other_firewall":null,"antivirus":null}`); got["firewall"] != unknown || got["antivirus"] != unknown {
		t.Errorf("nothing read: %v", got)
	}
}

func TestWindowsHealth(t *testing.T) {
	h, err := ParseWindowsHealth(fixture(t, "ps-health.json"))
	if err != nil || h.StartedAt != "2026-11-19T07:30:00Z" || h.RestartNeeded == nil || !*h.RestartNeeded {
		t.Fatalf("got %#v %v", h, err)
	}
	if want := []inventory.Disk{{Name: "C:", TotalMB: 243186, UsedPercent: 96}}; !reflect.DeepEqual(h.Disks, want) {
		t.Errorf("disks: %#v", h.Disks)
	}
	if _, err := ParseWindowsHealth([]byte("no")); err == nil {
		t.Error("want an error")
	}
}

func TestOpenPortsLeavesOutLocalOnesAndRepeats(t *testing.T) {
	r, err := ParseWindowsPorts(fixture(t, "ps-ports.json"))
	want := []inventory.Port{{Protocol: "tcp", Port: 135, Program: "svchost"}, {Protocol: "tcp", Port: 139, Program: "System"}, {Protocol: "tcp", Port: 3389, Program: "svchost"}}
	if err != nil || !r.Checked || !reflect.DeepEqual(r.Open, want) {
		t.Fatalf("got %#v %v", r, err)
	}
	if none, err := ParseWindowsPorts([]byte("[]")); err != nil || !none.Checked || len(none.Open) != 0 {
		t.Errorf("no open ports is an answer: %#v %v", none, err)
	}
	if _, err := ParseWindowsPorts([]byte("no")); err == nil {
		t.Error("want an error")
	}
}

func TestLinuxPosture(t *testing.T) {
	inv := Collect(context.Background(), goldenEnvs(t)["linux"], "1.0.0")
	want := map[string]string{
		"disk_encryption": off, "firewall": off, "antivirus": unknown, "antivirus_current": notHere,
		"auto_updates": off, "screen_lock": notHere, "remote_login": on, "guest_account": notHere,
	}
	if got := states(inv.Settings); !reflect.DeepEqual(got, want) {
		t.Errorf("settings: %v", got)
	}
	if inv.Settings.Admins == nil || *inv.Settings.Admins != 3 {
		t.Errorf("root, ann and bob, each counted once: %v", *inv.Settings.Admins)
	}
	h := inv.Health
	if !h.Checked || h.StartedAt != "2023-11-14T22:13:20Z" || h.RestartNeeded == nil || !*h.RestartNeeded {
		t.Errorf("health: %#v", h)
	}
	if len(h.Disks) != 2 || h.Disks[0].Name != "/" || h.Disks[0].UsedPercent != 95 || h.Disks[1].Name != "/srv/my data" {
		t.Errorf("disks: %#v", h.Disks)
	}
	ports := []inventory.Port{{Protocol: "tcp", Port: 22, Program: "sshd"}, {Protocol: "tcp", Port: 5432, Program: "postgres"}}
	if !inv.Ports.Checked || !reflect.DeepEqual(inv.Ports.Open, ports) {
		t.Errorf("ports: %#v", inv.Ports.Open)
	}
	// Only how many there are is sent, never who.
	sent, _ := json.Marshal(inv)
	for _, private := range []string{`ann`, `"address"`} {
		if strings.Contains(string(sent), private) {
			t.Errorf("sent %s", private)
		}
	}
}

func TestLinuxPostureThatCantBeReadIsUnknown(t *testing.T) {
	env, _ := fakeEnv(t, "linux", nil, nil)
	inv := Collect(context.Background(), env, "1.0.0")
	for _, s := range inv.Settings.Items {
		if s.State == off {
			t.Errorf("%s read as off with nothing to go on", s.ID)
		}
	}
	if inv.Health.Checked || inv.Ports.Checked || inv.Settings.Admins != nil {
		t.Errorf("must not read as checked: %#v %#v", inv.Health, inv.Ports)
	}
}

func TestLinuxFirewall(t *testing.T) {
	for name, c := range map[string]struct {
		cmds  map[string]fakeCmd
		files map[string][]byte
		want  string
	}{
		"ufw":                {nil, map[string][]byte{"/etc/ufw/ufw.conf": []byte("# x\nENABLED=yes\n")}, on},
		"ufw off, no rules":  {map[string]fakeCmd{"iptables -S": {stdout: "-P INPUT ACCEPT\n"}}, map[string][]byte{"/etc/ufw/ufw.conf": []byte("ENABLED=no\n")}, off},
		"firewalld":          {map[string]fakeCmd{"systemctl is-active": {stdout: "active\n"}}, nil, on},
		"nft drops":          {map[string]fakeCmd{"nft list": {stdout: "table inet f {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n"}}, nil, on},
		"nft own rules":      {map[string]fakeCmd{"nft list": {stdout: "chain input { type filter hook input priority 0; policy accept; tcp dport 23 drop }\n"}}, nil, unknown},
		"nft drop elsewhere": {map[string]fakeCmd{"nft list": {stdout: "chain input { type filter hook input priority 0; policy accept; }\nchain fwd { type filter hook forward priority 0; policy drop; }\n"}}, nil, unknown},
		"iptables drops":     {map[string]fakeCmd{"iptables -S": {stdout: "-P INPUT DROP\n-A INPUT -p tcp -j ACCEPT\n"}}, nil, on},
		"iptables rules":     {map[string]fakeCmd{"iptables -S": {stdout: "-P INPUT ACCEPT\n-A INPUT -j REJECT\n"}}, nil, unknown},
		"not allowed":        {map[string]fakeCmd{"iptables -S": {exit: 4, stderr: "Permission denied"}}, nil, unknown},
	} {
		env, _ := fakeEnv(t, "linux", c.cmds, c.files)
		if got := linuxFirewall(context.Background(), env).State; got != c.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestLinuxRemoteLogin(t *testing.T) {
	for name, c := range map[string]struct {
		cmd  fakeCmd
		want string
	}{
		"keys only":     {fakeCmd{stdout: "PermitRootLogin yes\nPasswordAuthentication no\n"}, on},
		"passwords":     {fakeCmd{stdout: "permitrootlogin no\npasswordauthentication yes\n"}, off},
		"root password": {fakeCmd{stdout: "permitrootlogin yes\npasswordauthentication yes\n"}, off},
		"refused":       {fakeCmd{exit: 1, stderr: "no hostkeys"}, unknown},
		"not installed": {fakeCmd{err: errors.New("not found")}, notHere},
	} {
		env, _ := fakeEnv(t, "linux", map[string]fakeCmd{"sshd -T": c.cmd}, nil)
		if got := linuxRemoteLogin(context.Background(), env).State; got != c.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
	env, _ := fakeEnv(t, "linux", nil, map[string][]byte{"/usr/sbin/sshd": nil})
	if got := linuxRemoteLogin(context.Background(), env).State; got != unknown {
		t.Errorf("installed but unreadable: %s", got)
	}
}

func TestLinuxAutoUpdates(t *testing.T) {
	deb := []inventory.Software{{Name: "unattended-upgrades", Source: "dpkg"}}
	rpm := []inventory.Software{{Name: "bash", Source: "rpm"}}
	apt := func(v string) map[string]fakeCmd {
		return map[string]fakeCmd{"apt-config dump": {stdout: `APT::Periodic::Unattended-Upgrade "` + v + "\";\n"}}
	}
	timer := map[string]fakeCmd{"systemctl is-enabled": {stdout: "disabled\n", exit: 1}}
	for name, c := range map[string]struct {
		sw   []inventory.Software
		cmds map[string]fakeCmd
		want string
	}{
		"apt on":            {deb, apt("1"), on},
		"apt off":           {deb, apt("0"), off},
		"apt not set":       {deb, map[string]fakeCmd{"apt-config dump": {}}, off},
		"apt not installed": {[]inventory.Software{{Name: "bash", Source: "dpkg"}}, apt("1"), off},
		"apt unreadable":    {deb, nil, unknown},
		"dnf on":            {rpm, map[string]fakeCmd{"systemctl is-enabled": {stdout: "enabled\n"}}, on},
		"dnf off":           {rpm, timer, off},
		"neither":           {nil, nil, unknown},
	} {
		env, _ := fakeEnv(t, "linux", c.cmds, nil)
		if got := linuxAutoUpdates(context.Background(), env, &inventory.Inventory{Software: c.sw}).State; got != c.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
}

func TestRootEncrypted(t *testing.T) {
	luks := `{"blockdevices":[{"type":"disk","mountpoint":null,"children":[{"type":"part","mountpoint":"/boot"},{"type":"part","mountpoint":null,"children":[{"type":"crypt","mountpoint":null,"children":[{"type":"lvm","mountpoint":"/"}]}]}]}]}`
	if enc, found, err := RootEncrypted([]byte(luks)); !enc || !found || err != nil {
		t.Errorf("LVM on LUKS: %v %v %v", enc, found, err)
	}
	data := `{"blockdevices":[{"type":"part","mountpoint":"/"},{"type":"crypt","mountpoint":"/data"}]}`
	if enc, found, _ := RootEncrypted([]byte(data)); enc || !found {
		t.Error("an encrypted data disk doesn't protect the system disk")
	}
	if _, found, _ := RootEncrypted([]byte(`{"blockdevices":[]}`)); found {
		t.Error("a container has no root device")
	}
	if _, _, err := RootEncrypted([]byte("x")); err == nil {
		t.Error("want an error")
	}
}

func TestLinuxRestart(t *testing.T) {
	yes, no := true, false
	deb := []inventory.Software{{Name: "bash", Source: "dpkg"}}
	for name, c := range map[string]struct {
		sw   []inventory.Software
		cmds map[string]fakeCmd
		want *bool
	}{
		"nothing leaves the note": {deb, nil, nil},
		"no note":                 {append(deb, inventory.Software{Name: "unattended-upgrades", Source: "dpkg"}), nil, &no},
		"rpm needs one":           {nil, map[string]fakeCmd{"needs-restarting -r": {stdout: "Reboot is required", exit: 1}}, &yes},
		"rpm doesn't":             {nil, map[string]fakeCmd{"needs-restarting -r": {}}, &no},
		"rpm failed":              {nil, map[string]fakeCmd{"needs-restarting -r": {exit: 1, stderr: "error"}}, nil},
		"no tool":                 {nil, nil, nil},
	} {
		env, _ := fakeEnv(t, "linux", c.cmds, nil)
		got := linuxRestart(context.Background(), env, &inventory.Inventory{Software: c.sw})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestMissingIPv6SocketsAreNotTakenForNone(t *testing.T) {
	files := map[string][]byte{"/proc/net/tcp": fixture(t, "proc-net-tcp.txt")}
	env, _ := fakeEnv(t, "linux", nil, files)
	inv := Collect(context.Background(), env, "1.0.0")
	if !inv.Ports.Checked {
		t.Error("a machine with IPv6 off has no tcp6 table")
	}
	files["/proc/sys/net/ipv6"] = nil
	inv = Collect(context.Background(), env, "1.0.0")
	if inv.Ports.Checked {
		t.Error("IPv6 is on and couldn't be read")
	}
}
