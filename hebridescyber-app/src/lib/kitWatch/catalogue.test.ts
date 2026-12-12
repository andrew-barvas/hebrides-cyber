import { describe, expect, it } from "vitest";
import { KIT_CATALOGUE, catalogueEntry, cleanVersion, clientCatalogue, cpesFor, modelSlug, normaliseVersion, windowsBuild } from "./catalogue";

const cpeString = (c: { part: string; vendor: string; product: string }) => `${c.part}:${c.vendor}:${c.product}`;

// Every mapping, pinned. Each CPE was checked against NVD's CPE dictionary
// (services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=…, 2026-12-03) and
// each endoflife.date slug against endoflife.date/api/<slug>.json. Changing
// one of these needs the same check again.
const FIXED: Record<string, { cpes: string[]; eol?: string }> = {
  "fortinet-fortigate": { cpes: ["o:fortinet:fortios"], eol: "fortios:version" },
  "fortinet-forticlient-ems": { cpes: ["a:fortinet:forticlient_enterprise_management_server"] },
  "sonicwall-sonicos": { cpes: ["o:sonicwall:sonicos"] },
  "ivanti-connect-secure": { cpes: ["a:ivanti:connect_secure", "a:pulsesecure:pulse_connect_secure"] },
  "cisco-asa": { cpes: ["o:cisco:adaptive_security_appliance_software"] },
  "cisco-ftd": { cpes: ["a:cisco:firepower_threat_defense"] },
  "cisco-ios-xe": { cpes: ["o:cisco:ios_xe"], eol: "cisco-ios-xe:version" },
  "citrix-netscaler": {
    cpes: ["a:citrix:netscaler_application_delivery_controller", "a:citrix:netscaler_gateway", "o:citrix:application_delivery_controller_firmware", "a:citrix:gateway"],
  },
  "paloalto-panos": { cpes: ["o:paloaltonetworks:pan-os"], eol: "panos:version" },
  "paloalto-globalprotect": { cpes: ["a:paloaltonetworks:globalprotect"], eol: "pangp:version" },
  "sophos-firewall": { cpes: ["o:sophos:sfos"] },
  "watchguard-firebox": { cpes: ["o:watchguard:fireware"] },
  "mikrotik-routeros": { cpes: ["o:mikrotik:routeros"] },
  "ubiquiti-unifi-os": { cpes: ["o:ui:unifi_os"] },
  "synology-dsm": { cpes: ["o:synology:diskstation_manager"] },
  "qnap-qts": { cpes: ["o:qnap:qts"] },
  "qnap-quts-hero": { cpes: ["o:qnap:quts_hero"] },
  "windows-11-25h2": { cpes: ["o:microsoft:windows_11_25h2"], eol: "windows:11-25h2-w" },
  "windows-11-24h2": { cpes: ["o:microsoft:windows_11_24h2"], eol: "windows:11-24h2-w" },
  "windows-11-23h2": { cpes: ["o:microsoft:windows_11_23h2"], eol: "windows:11-23h2-w" },
  "windows-10-22h2": { cpes: ["o:microsoft:windows_10_22h2"], eol: "windows:10-22h2" },
  "windows-server-2025": { cpes: ["o:microsoft:windows_server_2025"], eol: "windows-server:2025" },
  "windows-server-2022": { cpes: ["o:microsoft:windows_server_2022"], eol: "windows-server:2022" },
  "windows-server-2019": { cpes: ["o:microsoft:windows_server_2019"], eol: "windows-server:2019" },
  "windows-server-2016": { cpes: ["o:microsoft:windows_server_2016"], eol: "windows-server:2016" },
  "apple-macos": { cpes: ["o:apple:macos"], eol: "macos:version" },
  "apple-ios": { cpes: ["o:apple:iphone_os", "o:apple:ipados"], eol: "ios:version" },
  "veeam-backup-replication": { cpes: ["a:veeam:veeam_backup_\\&_replication", "a:veeam:backup_\\&_replication"], eol: "veeam-backup-and-replication:version" },
  "connectwise-screenconnect": { cpes: ["a:connectwise:screenconnect"] },
  "microsoft-office": { cpes: [], eol: "office:version" },
  "microsoft-exchange-server": { cpes: [], eol: "msexchange:version" },
};

// Model-built CPEs: the sample models were checked against NVD the same way.
const MODELS: Array<[string, string, string]> = [
  ["sonicwall-sma100", "210", "o:sonicwall:sma_210_firmware"],
  ["sonicwall-sma100", "500v", "o:sonicwall:sma_500v_firmware"],
  ["cisco-rv", "RV340", "o:cisco:rv340_firmware"],
  ["cisco-rv", "rv 345p", "o:cisco:rv345p_firmware"],
  ["zyxel-firewall", "USG FLEX 100", "o:zyxel:usg_flex_100_firmware"],
  ["zyxel-firewall", "ATP100", "o:zyxel:atp100_firmware"],
  ["zyxel-firewall", "VPN50", "o:zyxel:vpn50_firmware"],
  ["draytek-vigor", "Vigor 2865", "o:draytek:vigor2865_firmware"],
  ["draytek-vigor", "2927ax", "o:draytek:vigor2927ax_firmware"],
  ["netgear-router", "R7000", "o:netgear:r7000_firmware"],
  ["tplink-router", "Archer AX21", "o:tp-link:archer_ax21_firmware"],
  ["tplink-router", "TL-WR841N", "o:tp-link:tl-wr841n_firmware"],
  ["hikvision-camera", "DS-2CD2032-I", "o:hikvision:ds-2cd2032-i_firmware"],
];

const NOT_MODELS: Array<[string, string]> = [
  ["sonicwall-sma100", "SMA 1000"],
  ["cisco-rv", "Catalyst 9300"],
  ["zyxel-firewall", "NAS326"],
  ["draytek-vigor", "AP 903"],
  ["netgear-router", "!!"],
  ["tplink-router", "Deco M5"],
  ["hikvision-camera", "Doorbell"],
];

describe("Kit Watch catalogue", () => {
  it("has unique ids, and about forty entries", () => {
    const ids = KIT_CATALOGUE.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBeGreaterThanOrEqual(40);
  });

  it.each(Object.entries(FIXED))("maps %s to its NVD CPEs and endoflife.date slug", (id, want) => {
    const entry = catalogueEntry(id)!;
    expect(entry, id).not.toBeNull();
    expect(entry.cpes.map(cpeString)).toEqual(want.cpes);
    expect(entry.model).toBeUndefined();
    const eol = entry.eol ? `${entry.eol.product}:${entry.eol.cycle === "fixed" ? entry.eol.value : "version"}` : undefined;
    expect(eol).toBe(want.eol);
  });

  it.each(MODELS)("builds %s's CPE for model %s", (id, model, cpe) => {
    const entry = catalogueEntry(id)!;
    expect(cpesFor(entry, model)!.map(cpeString)).toEqual([cpe]);
  });

  it.each(NOT_MODELS)("rejects %s model %s rather than guessing", (id, model) => {
    expect(cpesFor(catalogueEntry(id)!, model)).toBeNull();
  });

  it("needs a model for model entries and none for fixed ones", () => {
    expect(cpesFor(catalogueEntry("draytek-vigor")!, "")).toBeNull();
    expect(cpesFor(catalogueEntry("draytek-vigor")!, null)).toBeNull();
    expect(cpesFor(catalogueEntry("synology-dsm")!, null)!.map(cpeString)).toEqual(["o:synology:diskstation_manager"]);
  });

  it("covers every edge and VPN vendor that dominates the KEV list", () => {
    const vendors = new Set(KIT_CATALOGUE.flatMap((e) => e.kevVendors));
    for (const v of ["Fortinet", "SonicWall", "Ivanti", "Cisco", "Citrix", "Palo Alto Networks", "Zyxel", "DrayTek", "Synology", "QNAP", "Hikvision", "Dahua", "Ubiquiti", "NETGEAR", "TP-Link", "Microsoft", "Apple"]) {
      expect(vendors.has(v), v).toBe(true);
    }
  });

  it("says why an entry isn't checked, and gives everything update steps", () => {
    for (const e of KIT_CATALOGUE) {
      expect(e.updateSteps.length, e.id).toBeGreaterThan(0);
      if (e.cpes.length === 0 && !e.model) expect(e.notChecked ?? (e.eol ? "eol" : null), e.id).toBeTruthy();
      for (const s of [...e.updateSteps, e.notChecked ?? ""]) {
        expect(s, e.id).not.toMatch(/\b(safe|secure)\b/i);
      }
    }
  });

  it("marks cloud services as cloud, with nothing to update", () => {
    const xero = catalogueEntry("xero")!;
    expect(xero.cloud).toBe(true);
    expect(xero.cpes).toEqual([]);
    expect(xero.notChecked).toMatch(/provider patches it/);
  });

  it("returns null for unknown or missing ids", () => {
    expect(catalogueEntry("nope")).toBeNull();
    expect(catalogueEntry(null)).toBeNull();
    expect(catalogueEntry(undefined)).toBeNull();
  });
});

describe("versions", () => {
  it.each([
    ["7.4.3", "7.4.3"],
    ["v7.4.3", "7.4.3"],
    ["FortiOS v7.4.3 build2573", "7.4.3"],
    ["QTS 5.1.0.2444 build 20230629", "5.1.0.2444"],
    ["  22.7R2.4 ", "22.7R2.4"],
    ["5.7.3 (build 220112)", "5.7.3"],
  ])("cleans %j to %j", (raw, want) => {
    expect(cleanVersion(raw)).toBe(want);
  });

  it("turns a winver build into NVD's Windows version", () => {
    expect(windowsBuild("26100.4652")).toBe("10.0.26100.4652");
    expect(windowsBuild("OS Build 22631.4317")).toBe("10.0.22631.4317");
    expect(windowsBuild("10.0.19045.5011")).toBe("10.0.19045.5011");
  });

  it("normalises per entry, lowercased, and treats blank as missing", () => {
    expect(normaliseVersion(catalogueEntry("windows-11-24h2")!, "26100.4652")).toBe("10.0.26100.4652");
    expect(normaliseVersion(catalogueEntry("ivanti-connect-secure")!, "22.7R2.4")).toBe("22.7r2.4");
    expect(normaliseVersion(catalogueEntry("fortinet-fortigate")!, "  ")).toBeNull();
    expect(normaliseVersion(catalogueEntry("fortinet-fortigate")!, null)).toBeNull();
  });

  it("writes models as NVD product text", () => {
    expect(modelSlug("USG FLEX 100W")).toBe("usg_flex_100w");
    expect(modelSlug("a/b")).toBe("a\\/b");
    expect(modelSlug("")).toBeNull();
    expect(modelSlug("x".repeat(41))).toBeNull();
  });
});

describe("clientCatalogue", () => {
  it("strips functions and says what each entry can check", () => {
    const list = clientCatalogue();
    expect(list).toHaveLength(KIT_CATALOGUE.length);
    const vigor = list.find((e) => e.id === "draytek-vigor")!;
    expect(vigor.checks).toEqual({ kev: true, eol: false });
    expect(vigor.model).toEqual({ label: "Model", placeholder: "Vigor 2865" });
    expect(JSON.parse(JSON.stringify(list))).toEqual(list);
    const office = list.find((e) => e.id === "microsoft-office")!;
    expect(office.checks).toEqual({ kev: false, eol: true });
    expect(office.notChecked).toBeTruthy();
  });
});
