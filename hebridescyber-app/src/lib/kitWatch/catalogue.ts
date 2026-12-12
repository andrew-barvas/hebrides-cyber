// Kit Watch catalogue: the office kit a UK small business commonly runs, each
// item mapped to what we can check it against.
//
//   - NVD CPE names (part:vendor:product) for the CPE → CVE index
//     (cveIndex.ts) and the 6-hourly emerging-threat job (emergingThreats.ts).
//     A CVE only counts against an item when it is also on CISA's Known
//     Exploited Vulnerabilities (KEV) list: Kit Watch alerts on nothing else.
//   - An endoflife.date product slug, for "this has stopped getting security
//     updates".
//
// Every CPE was checked against NVD's CPE dictionary, and every endoflife.date
// slug against https://endoflife.date/api/<slug>.json, before being added
// (catalogue.test.ts pins each mapping). Add entries only with the same check.
//
// Three shapes of entry:
//   - Fixed CPEs: the product name is the same for every customer (FortiOS,
//     PAN-OS, Synology DSM).
//   - Model CPEs: NVD files router, camera and SMA firmware per model
//     ("vigor2865_firmware"), so the customer gives the model and the entry
//     builds the product name from it. A model NVD has never heard of gives
//     no criteria at all, which evaluate.ts reports as "model not found",
//     never as "no known issues".
//   - No CPE: printers (firmware is filed per model under irregular names),
//     Microsoft Office and Exchange (NVD names the edition, not the build, so
//     every patched install would match), and cloud services (the provider
//     patches them). These are tracked for end of life where a date exists,
//     or listed so the inventory is complete, and say so.
import type { CpePart } from "@/lib/cveIndex";

export type KitCategory =
  | "firewall_vpn"
  | "router"
  | "nas"
  | "cctv"
  | "printer"
  | "operating_system"
  | "business_software"
  | "remote_access";

export const KIT_CATEGORY_LABELS: Record<KitCategory, string> = {
  firewall_vpn: "Firewall or VPN",
  router: "Router",
  nas: "File storage (NAS)",
  cctv: "CCTV and cameras",
  printer: "Printer",
  operating_system: "Computer operating system",
  business_software: "Business software",
  remote_access: "Remote access and backup",
};

export type KitCpe = { part: Extract<CpePart, "a" | "o">; vendor: string; product: string };

export type KitEol =
  /** The endoflife.date cycle is read from the version ("7.4.3" → 7.4, else 7). */
  | { product: string; cycle: "version" }
  /** The entry is one cycle ("Windows 11 23H2" is cycle 11-23h2-w). */
  | { product: string; cycle: "fixed"; value: string };

export type KitModel = {
  label: string;
  placeholder: string;
  /** NVD product names for a model; null when the model text can't be one. */
  toProducts: (model: string) => KitCpe[] | null;
};

export type KitCatalogueEntry = {
  id: string;
  name: string;
  vendor: string;
  category: KitCategory;
  cpes: KitCpe[];
  model?: KitModel;
  eol?: KitEol;
  version: {
    label: string;
    placeholder: string;
    /** Where the customer finds it. */
    hint: string;
    /** Turns what the customer typed into NVD's form (Windows builds gain "10.0."). */
    normalise?: (raw: string) => string;
  };
  /** CISA KEV vendorProject names, for the fresh-addition pre-filter. */
  kevVendors: string[];
  /** Plain-English update steps for this kind of kit, shown with every alert. */
  updateSteps: string[];
  /** Why there is no CPE check, when there isn't one. */
  notChecked?: string;
  cloud?: boolean;
};

// ---- Helpers -------------------------------------------------------------------------

/** "FortiOS v7.4.3 build2573" → "7.4.3"; "QTS 5.1.0.2444 build 20230629" → "5.1.0.2444". */
export function cleanVersion(raw: string): string {
  let v = raw.trim().replace(/\s+/g, " ");
  v = v.replace(/^[A-Za-z][A-Za-z ]*?\s+(?=v?\d)/, ""); // a product name in front
  v = v.replace(/^v(?=\d)/i, "");
  v = v.replace(/[\s,_-]*\(?build[\s_]*\d+\)?$/i, "");
  return v.trim();
}

/** A model as NVD writes it in a product name: lowercase, spaces to "_". */
export function modelSlug(model: string): string | null {
  const m = model.trim().toLowerCase().replace(/\s+/g, "_");
  return /^[a-z0-9][a-z0-9_.\-/]{0,39}$/.test(m) ? m.replace(/\//g, "\\/") : null;
}

/** Strips a prefix the customer may type before the model ("Vigor 2865" → "2865"). */
function withoutPrefix(model: string, prefix: RegExp): string {
  return model.trim().replace(prefix, "").trim();
}

const firmwareModel = (vendor: string, build: (slug: string) => string | null): KitModel["toProducts"] => (model) => {
  const slug = modelSlug(model);
  if (!slug) return null;
  const product = build(slug);
  return product ? [{ part: "o", vendor, product }] : null;
};

/** Windows builds: winver shows "OS Build 26100.4652"; NVD writes 10.0.26100.4652. */
export function windowsBuild(raw: string): string {
  const v = cleanVersion(raw).replace(/^os\s*build\s*/i, "");
  return /^\d{5}\.\d+$/.test(v) ? `10.0.${v}` : v;
}

const WINDOWS_VERSION = {
  label: "Build number (optional)",
  placeholder: "26100.4652",
  hint: "Press Windows + R, type winver and press Enter: the build is the number after \"OS Build\". Without it we can still check end of life.",
  normalise: windowsBuild,
};

const APPLIANCE_STEPS = (where: string): string[] => [
  `Update the firmware ${where}. Install the vendor's latest release for your version line, not just any newer one.`,
  "If you can't update today, turn off the affected feature (often the SSL VPN or the web admin page on the internet side) until you can.",
  "After updating, change the admin and VPN passwords and check for admin accounts you don't recognise: attackers who got in before the fix often leave a way back.",
  "Then come back here, mark the alert updated and enter the new version.",
];

const OS_STEPS = (product: string): string[] => [
  `Install every pending ${product} update now, then restart.`,
  "Turn on automatic updates so the next fix arrives without anyone remembering to do it.",
  "Then mark the alert updated here and enter the new build number.",
];

const EOL_STEPS = (product: string): string[] => [
  `Plan to replace or upgrade ${product}: it no longer gets security fixes, so new flaws stay open for good.`,
  "Until it's replaced, keep it off the internet and away from your most sensitive data.",
  "Cyber Essentials does not allow unsupported software, so this needs to be done before you apply.",
];

// ---- The catalogue ------------------------------------------------------------------------

export const KIT_CATALOGUE: readonly KitCatalogueEntry[] = [
  // ---- Firewalls and VPN ----
  {
    id: "fortinet-fortigate",
    name: "Fortinet FortiGate firewall (FortiOS)",
    vendor: "Fortinet",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "fortinet", product: "fortios" }],
    eol: { product: "fortios", cycle: "version" },
    version: { label: "FortiOS version", placeholder: "7.4.3", hint: "Log in to the FortiGate: the version is on the dashboard's System Information panel, or under System > Firmware." },
    kevVendors: ["Fortinet"],
    updateSteps: APPLIANCE_STEPS("from the FortiGate's System > Firmware page"),
  },
  {
    id: "fortinet-forticlient-ems",
    name: "Fortinet FortiClient EMS",
    vendor: "Fortinet",
    category: "firewall_vpn",
    cpes: [{ part: "a", vendor: "fortinet", product: "forticlient_enterprise_management_server" }],
    version: { label: "EMS version", placeholder: "7.2.4", hint: "In the EMS console, the version is shown under Help > About." },
    kevVendors: ["Fortinet"],
    updateSteps: APPLIANCE_STEPS("by installing the latest EMS release on its server"),
  },
  {
    id: "sonicwall-sonicos",
    name: "SonicWall firewall (SonicOS)",
    vendor: "SonicWall",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "sonicwall", product: "sonicos" }],
    version: { label: "SonicOS version", placeholder: "7.0.1-5161", hint: "In the SonicWall management page, the firmware version is on Device > Settings > Firmware and Settings." },
    kevVendors: ["SonicWall"],
    updateSteps: APPLIANCE_STEPS("from Device > Settings > Firmware and Settings"),
  },
  {
    id: "sonicwall-sma100",
    name: "SonicWall SMA 100 remote access",
    vendor: "SonicWall",
    category: "firewall_vpn",
    cpes: [],
    model: {
      label: "Model",
      placeholder: "SMA 210",
      toProducts: firmwareModel("sonicwall", (slug) => (/^\d{3}v?$/.test(slug) ? `sma_${slug}_firmware` : null)),
    },
    version: { label: "Firmware version", placeholder: "10.2.1.13", hint: "In the SMA admin page, the firmware is on System > Status." },
    kevVendors: ["SonicWall"],
    updateSteps: APPLIANCE_STEPS("from the SMA's System > Settings page"),
  },
  {
    id: "ivanti-connect-secure",
    name: "Ivanti Connect Secure VPN (formerly Pulse Secure)",
    vendor: "Ivanti",
    category: "firewall_vpn",
    cpes: [
      { part: "a", vendor: "ivanti", product: "connect_secure" },
      { part: "a", vendor: "pulsesecure", product: "pulse_connect_secure" },
    ],
    version: { label: "Version", placeholder: "22.7R2.4", hint: "In the admin console, the version is at the top of System > Status, for example 22.7R2.4." },
    kevVendors: ["Ivanti", "Pulse Secure"],
    updateSteps: [
      "Upgrade to Ivanti's latest release for your version line straight away. Ivanti VPNs are among the most attacked devices on the internet.",
      "Run Ivanti's Integrity Checker Tool after updating: some attacks survive an upgrade.",
      "Reset passwords, VPN certificates and API keys stored on the appliance if the checker finds anything.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },
  {
    id: "cisco-asa",
    name: "Cisco ASA firewall",
    vendor: "Cisco",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "cisco", product: "adaptive_security_appliance_software" }],
    version: { label: "ASA software version", placeholder: "9.18.4", hint: "Run show version on the firewall, or look at the Device Information panel in ASDM." },
    kevVendors: ["Cisco"],
    updateSteps: APPLIANCE_STEPS("with Cisco's fixed release for your train (the Cisco advisory names it)"),
  },
  {
    id: "cisco-ftd",
    name: "Cisco Firepower / Secure Firewall Threat Defense",
    vendor: "Cisco",
    category: "firewall_vpn",
    cpes: [{ part: "a", vendor: "cisco", product: "firepower_threat_defense" }],
    version: { label: "FTD version", placeholder: "7.2.5", hint: "Run show version, or look at Devices > Device Management in the management centre." },
    kevVendors: ["Cisco"],
    updateSteps: APPLIANCE_STEPS("from the management centre's System > Updates page"),
  },
  {
    id: "cisco-ios-xe",
    name: "Cisco router or switch (IOS XE)",
    vendor: "Cisco",
    category: "router",
    cpes: [{ part: "o", vendor: "cisco", product: "ios_xe" }],
    eol: { product: "cisco-ios-xe", cycle: "version" },
    version: { label: "IOS XE version", placeholder: "17.9.4", hint: "Run show version on the device: the first line names the IOS XE version." },
    kevVendors: ["Cisco"],
    updateSteps: APPLIANCE_STEPS("with Cisco's fixed release for your train"),
  },
  {
    id: "cisco-rv",
    name: "Cisco Small Business RV router",
    vendor: "Cisco",
    category: "router",
    cpes: [],
    model: {
      label: "Model",
      placeholder: "RV340",
      toProducts: firmwareModel("cisco", (slug) => {
        const s = slug.replace(/^rv_?/, "");
        return /^\d{3}[a-z0-9]*$/.test(s) ? `rv${s}_firmware` : null;
      }),
    },
    version: { label: "Firmware version", placeholder: "1.0.03.29", hint: "In the router's web page, the firmware version is on the Status and Statistics > System Summary page." },
    kevVendors: ["Cisco"],
    updateSteps: [
      "Check whether Cisco still publishes firmware for this model: several RV routers are end of life and will never be fixed.",
      "If a fixed release exists, install it from Administration > File Management.",
      "If not, replace the router, and until then turn off remote management on the internet side.",
      "Then mark the alert updated here.",
    ],
  },
  {
    id: "citrix-netscaler",
    name: "Citrix NetScaler ADC or Gateway",
    vendor: "Citrix",
    category: "firewall_vpn",
    cpes: [
      { part: "a", vendor: "citrix", product: "netscaler_application_delivery_controller" },
      { part: "a", vendor: "citrix", product: "netscaler_gateway" },
      { part: "o", vendor: "citrix", product: "application_delivery_controller_firmware" },
      { part: "a", vendor: "citrix", product: "gateway" },
    ],
    version: { label: "Build", placeholder: "14.1-25.53", hint: "Run show version on the appliance, or see the build at the top of the NetScaler GUI, for example 14.1-25.53." },
    kevVendors: ["Citrix"],
    updateSteps: [
      "Install the fixed build from Citrix's advisory for your version line.",
      "Afterwards, end every active session (kill icaconnection -all and kill aaa session -all): stolen session tokens keep working after the patch.",
      "Then mark the alert updated here and enter the new build.",
    ],
  },
  {
    id: "paloalto-panos",
    name: "Palo Alto Networks firewall (PAN-OS)",
    vendor: "Palo Alto Networks",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "paloaltonetworks", product: "pan-os" }],
    eol: { product: "panos", cycle: "version" },
    version: { label: "PAN-OS version", placeholder: "11.1.2-h3", hint: "In the web interface, the software version is on Dashboard > General Information." },
    kevVendors: ["Palo Alto Networks"],
    updateSteps: APPLIANCE_STEPS("from Device > Software"),
  },
  {
    id: "paloalto-globalprotect",
    name: "Palo Alto GlobalProtect VPN app",
    vendor: "Palo Alto Networks",
    category: "firewall_vpn",
    cpes: [{ part: "a", vendor: "paloaltonetworks", product: "globalprotect" }],
    eol: { product: "pangp", cycle: "version" },
    version: { label: "App version", placeholder: "6.2.1", hint: "Open the GlobalProtect app, click the settings cog and choose About." },
    kevVendors: ["Palo Alto Networks"],
    updateSteps: [
      "Activate the latest GlobalProtect app version on the firewall (Device > GlobalProtect Client) so laptops pick it up.",
      "Check each laptop has updated: the version is under About in the app.",
      "Then mark the alert updated here.",
    ],
  },
  {
    id: "zyxel-firewall",
    name: "Zyxel firewall (ATP, USG FLEX, VPN series)",
    vendor: "Zyxel",
    category: "firewall_vpn",
    cpes: [],
    model: {
      label: "Model",
      placeholder: "USG FLEX 100",
      toProducts: firmwareModel("zyxel", (slug) => (/^(atp|usg_flex_|vpn|usg)\d/.test(slug) || /^(atp|usg_flex|vpn|usg)_?\d/.test(slug) ? `${slug}_firmware` : null)),
    },
    version: { label: "Firmware version", placeholder: "5.38", hint: "In the web configurator, the firmware version is on the dashboard's Device Information panel, for example V5.38(ABUH.0) - enter 5.38." },
    kevVendors: ["Zyxel"],
    updateSteps: APPLIANCE_STEPS("from Maintenance > File Manager > Firmware Package"),
  },
  {
    id: "sophos-firewall",
    name: "Sophos Firewall (XG / SFOS)",
    vendor: "Sophos",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "sophos", product: "sfos" }],
    version: { label: "SFOS version", placeholder: "20.0.1", hint: "In the web admin console, the firmware version is under Backup & firmware > Firmware." },
    kevVendors: ["Sophos"],
    updateSteps: APPLIANCE_STEPS("from Backup & firmware > Firmware, or let Sophos's automatic hotfixes install"),
  },
  {
    id: "watchguard-firebox",
    name: "WatchGuard Firebox (Fireware)",
    vendor: "WatchGuard",
    category: "firewall_vpn",
    cpes: [{ part: "o", vendor: "watchguard", product: "fireware" }],
    version: { label: "Fireware version", placeholder: "12.10.3", hint: "In Fireware Web UI, the version is on the Front Panel dashboard." },
    kevVendors: ["WatchGuard"],
    updateSteps: APPLIANCE_STEPS("from System > Upgrade OS"),
  },

  // ---- Routers ----
  {
    id: "draytek-vigor",
    name: "DrayTek Vigor router",
    vendor: "DrayTek",
    category: "router",
    cpes: [],
    model: {
      label: "Model",
      placeholder: "Vigor 2865",
      toProducts: (model) => {
        const s = modelSlug(withoutPrefix(model, /^vigor[\s_-]*/i));
        return s && /^\d{3,4}[a-z0-9]*$/.test(s) ? [{ part: "o", vendor: "draytek", product: `vigor${s}_firmware` }] : null;
      },
    },
    version: { label: "Firmware version", placeholder: "4.4.5.1", hint: "In the router's web page, the firmware version is on the Dashboard's System Information panel." },
    kevVendors: ["DrayTek"],
    updateSteps: [
      "Download the latest firmware for your exact model from DrayTek's site and install it from System Maintenance > Firmware Upgrade.",
      "Turn off remote management from the internet (System Maintenance > Management) unless you need it, and if you do, restrict it to your own addresses.",
      "Change the admin password afterwards, then mark the alert updated here.",
    ],
  },
  {
    id: "netgear-router",
    name: "NETGEAR router",
    vendor: "NETGEAR",
    category: "router",
    cpes: [],
    model: { label: "Model", placeholder: "R7000", toProducts: firmwareModel("netgear", (slug) => (/^[a-z]{1,6}\d{2,5}[a-z0-9]*$/.test(slug) ? `${slug}_firmware` : null)) },
    version: { label: "Firmware version", placeholder: "1.0.11.208", hint: "Log in to the router (routerlogin.net): the firmware version is under Advanced > Administration > Router Update." },
    kevVendors: ["NETGEAR"],
    updateSteps: [
      "Check for a firmware update under Advanced > Administration > Router Update. If NETGEAR no longer updates this model, replace it.",
      "Turn off remote management unless you need it.",
      "Then mark the alert updated here.",
    ],
  },
  {
    id: "tplink-router",
    name: "TP-Link router or access point",
    vendor: "TP-Link",
    category: "router",
    cpes: [],
    model: {
      label: "Model",
      placeholder: "Archer AX21",
      toProducts: firmwareModel("tp-link", (slug) => (/^(archer_[a-z]{1,3}\d{1,5}[a-z0-9]*|tl-[a-z]{2,5}\d{2,5}[a-z0-9]*)$/.test(slug) ? `${slug}_firmware` : null)),
    },
    version: { label: "Firmware version", placeholder: "1.1.4", hint: "In the router's web page, the firmware version is under Advanced > System > Firmware Update." },
    kevVendors: ["TP-Link"],
    updateSteps: [
      "Install the latest firmware for your model and hardware version from TP-Link's support site. Several TP-Link models are end of life and won't be fixed: replace those.",
      "Turn off remote management unless you need it.",
      "Then mark the alert updated here.",
    ],
  },
  {
    id: "mikrotik-routeros",
    name: "MikroTik router (RouterOS)",
    vendor: "MikroTik",
    category: "router",
    cpes: [{ part: "o", vendor: "mikrotik", product: "routeros" }],
    version: { label: "RouterOS version", placeholder: "7.15.3", hint: "In WinBox or WebFig, the version is shown in the title bar and under System > Packages." },
    kevVendors: ["MikroTik"],
    updateSteps: APPLIANCE_STEPS("from System > Packages > Check For Updates (choose the stable channel)"),
  },
  {
    id: "ubiquiti-unifi-os",
    name: "Ubiquiti UniFi gateway or console (UniFi OS)",
    vendor: "Ubiquiti",
    category: "router",
    cpes: [{ part: "o", vendor: "ui", product: "unifi_os" }],
    version: { label: "UniFi OS version", placeholder: "4.1.13", hint: "In the UniFi console, the UniFi OS version is under Settings > Control Plane > Updates." },
    kevVendors: ["Ubiquiti"],
    updateSteps: APPLIANCE_STEPS("from Settings > Control Plane > Updates, and turn on automatic updates there"),
  },

  // ---- NAS ----
  {
    id: "synology-dsm",
    name: "Synology NAS (DSM)",
    vendor: "Synology",
    category: "nas",
    cpes: [{ part: "o", vendor: "synology", product: "diskstation_manager" }],
    version: { label: "DSM version", placeholder: "7.2.1-69057", hint: "In DSM, open Control Panel > Info Center: the DSM version is on the General tab." },
    kevVendors: ["Synology"],
    updateSteps: [
      "Install the latest DSM update from Control Panel > Update & Restore.",
      "Turn off QuickConnect and port forwarding to the NAS unless you need remote access, and use a VPN instead if you do.",
      "Check your backups are current and that one copy is offline: ransomware gangs target NAS boxes.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },
  {
    id: "qnap-qts",
    name: "QNAP NAS (QTS)",
    vendor: "QNAP",
    category: "nas",
    cpes: [{ part: "o", vendor: "qnap", product: "qts" }],
    version: { label: "QTS version", placeholder: "5.1.8.2823", hint: "In QTS, open Control Panel > System > Firmware Update: the current version is shown, for example 5.1.8.2823 build 20240712 - enter 5.1.8.2823." },
    kevVendors: ["QNAP"],
    updateSteps: [
      "Install the latest firmware from Control Panel > System > Firmware Update, then update every app in App Center (QNAP's apps have been attacked too).",
      "Turn off myQNAPcloud and router port forwarding to the NAS unless you need them.",
      "Check your backups are current and that one copy is offline.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },
  {
    id: "qnap-quts-hero",
    name: "QNAP NAS (QuTS hero)",
    vendor: "QNAP",
    category: "nas",
    cpes: [{ part: "o", vendor: "qnap", product: "quts_hero" }],
    version: { label: "QuTS hero version", placeholder: "h5.1.8.2823", hint: "In QuTS hero, open Control Panel > System > Firmware Update." },
    kevVendors: ["QNAP"],
    updateSteps: [
      "Install the latest firmware from Control Panel > System > Firmware Update, then update every app in App Center.",
      "Turn off myQNAPcloud and router port forwarding to the NAS unless you need them.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },

  // ---- CCTV ----
  {
    id: "hikvision-camera",
    name: "Hikvision camera or recorder",
    vendor: "Hikvision",
    category: "cctv",
    cpes: [],
    model: { label: "Model", placeholder: "DS-2CD2143G2-I", toProducts: firmwareModel("hikvision", (slug) => (/^(ds|ids|ipc)-[a-z0-9]/.test(slug) ? `${slug}_firmware` : null)) },
    version: { label: "Firmware version", placeholder: "5.7.3", hint: "In the camera or recorder's web page, the firmware is under Configuration > System > System Settings > Basic Information, for example V5.7.3 build 220112 - enter 5.7.3." },
    kevVendors: ["Hikvision"],
    updateSteps: [
      "Download the latest firmware for your exact model from Hikvision's download portal and install it from Maintenance > Upgrade.",
      "Never forward the camera's or recorder's ports on your router. View it remotely through a VPN or Hikvision's own app instead.",
      "Change the admin password, then mark the alert updated here.",
    ],
  },
  {
    id: "dahua-camera",
    name: "Dahua camera or recorder",
    vendor: "Dahua",
    category: "cctv",
    cpes: [],
    version: { label: "Firmware version", placeholder: "2.820.0000000.12", hint: "In the web page, the firmware is under Setting > System Info > Version." },
    kevVendors: ["Dahua"],
    updateSteps: [
      "Install the latest firmware for your model from Dahua's support site.",
      "Never forward the camera's or recorder's ports on your router. Use a VPN or Dahua's app for remote viewing.",
      "Change the admin password, then mark the alert updated here.",
    ],
    notChecked:
      "NVD files Dahua's flaws against whole camera series (\"IPC-HFW2xxx\") with no version ranges, so they can't be compared with your firmware. We list it; check Dahua's security advisories for your model.",
  },
  {
    id: "other-cctv",
    name: "Other CCTV camera or recorder",
    vendor: "Other",
    category: "cctv",
    cpes: [],
    version: { label: "Firmware version", placeholder: "", hint: "Usually on the device's web page under System or About." },
    kevVendors: [],
    updateSteps: ["Check the maker's site for firmware updates for your model, and never forward its ports on your router."],
    notChecked: "Camera firmware is filed per make and model, so we list it but can't check it automatically. Tell us the make and model and we'll look at adding it.",
  },

  // ---- Printers ----
  {
    id: "hp-printer",
    name: "HP printer",
    vendor: "HP",
    category: "printer",
    cpes: [],
    version: { label: "Firmware version", placeholder: "", hint: "Print a configuration page, or open the printer's web page (type its IP address in a browser)." },
    kevVendors: ["HP"],
    updateSteps: ["Turn on automatic firmware updates in the printer's web page (General > Firmware Updates), and make sure the printer is not reachable from the internet."],
    notChecked: "HP files printer firmware under hundreds of per-model names, so we list printers but can't check them automatically yet.",
  },
  {
    id: "other-printer",
    name: "Other printer",
    vendor: "Other",
    category: "printer",
    cpes: [],
    version: { label: "Firmware version", placeholder: "", hint: "Usually on a printed configuration page." },
    kevVendors: [],
    updateSteps: ["Turn on automatic firmware updates if the printer has them, and make sure it is not reachable from the internet."],
    notChecked: "Printer firmware is filed per make and model, so we list printers but can't check them automatically yet.",
  },

  // ---- Operating systems ----
  ...(
    [
      ["windows-11-25h2", "Windows 11 version 25H2", "windows_11_25h2", "11-25h2-w"],
      ["windows-11-24h2", "Windows 11 version 24H2", "windows_11_24h2", "11-24h2-w"],
      ["windows-11-23h2", "Windows 11 version 23H2", "windows_11_23h2", "11-23h2-w"],
      ["windows-10-22h2", "Windows 10 version 22H2", "windows_10_22h2", "10-22h2"],
    ] as const
  ).map(
    ([id, name, product, cycle]): KitCatalogueEntry => ({
      id,
      name: `${name} (Home or Pro)`,
      vendor: "Microsoft",
      category: "operating_system",
      cpes: [{ part: "o", vendor: "microsoft", product }],
      eol: { product: "windows", cycle: "fixed", value: cycle },
      version: WINDOWS_VERSION,
      kevVendors: ["Microsoft"],
      updateSteps: OS_STEPS("Windows Update"),
    })
  ),
  ...(
    [
      ["windows-server-2025", "Windows Server 2025", "windows_server_2025", "2025"],
      ["windows-server-2022", "Windows Server 2022", "windows_server_2022", "2022"],
      ["windows-server-2019", "Windows Server 2019", "windows_server_2019", "2019"],
      ["windows-server-2016", "Windows Server 2016", "windows_server_2016", "2016"],
    ] as const
  ).map(
    ([id, name, product, cycle]): KitCatalogueEntry => ({
      id,
      name,
      vendor: "Microsoft",
      category: "operating_system",
      cpes: [{ part: "o", vendor: "microsoft", product }],
      eol: { product: "windows-server", cycle: "fixed", value: cycle },
      version: { ...WINDOWS_VERSION, placeholder: "20348.2849" },
      kevVendors: ["Microsoft"],
      updateSteps: OS_STEPS("Windows Update"),
    })
  ),
  {
    id: "apple-macos",
    name: "Apple macOS",
    vendor: "Apple",
    category: "operating_system",
    cpes: [{ part: "o", vendor: "apple", product: "macos" }],
    eol: { product: "macos", cycle: "version" },
    version: { label: "macOS version", placeholder: "15.6.1", hint: "Apple menu > About This Mac shows the version, for example macOS Sequoia 15.6.1." },
    kevVendors: ["Apple"],
    updateSteps: OS_STEPS("macOS (System Settings > General > Software Update)"),
  },
  {
    id: "apple-ios",
    name: "Apple iPhone or iPad (iOS / iPadOS), including till iPads",
    vendor: "Apple",
    category: "operating_system",
    cpes: [
      { part: "o", vendor: "apple", product: "iphone_os" },
      { part: "o", vendor: "apple", product: "ipados" },
    ],
    eol: { product: "ios", cycle: "version" },
    version: { label: "iOS / iPadOS version", placeholder: "18.6.2", hint: "Settings > General > About > iOS Version." },
    kevVendors: ["Apple"],
    updateSteps: OS_STEPS("iOS (Settings > General > Software Update)"),
  },

  // ---- Business software ----
  {
    id: "microsoft-office",
    name: "Microsoft Office (bought outright: 2016, 2019, 2021, 2024)",
    vendor: "Microsoft",
    category: "business_software",
    cpes: [],
    eol: { product: "office", cycle: "version" },
    version: { label: "Edition (year)", placeholder: "2019", hint: "Open Word, then File > Account: the product name includes the year." },
    kevVendors: [],
    updateSteps: EOL_STEPS("this Office edition"),
    notChecked: "NVD lists Office flaws by edition, not by update, so a fully patched copy would look the same as an unpatched one. We check its end-of-life date; Windows Update installs its security fixes.",
  },
  {
    id: "microsoft-exchange-server",
    name: "Microsoft Exchange Server (on-premises)",
    vendor: "Microsoft",
    category: "business_software",
    cpes: [],
    eol: { product: "msexchange", cycle: "version" },
    version: { label: "Version (year)", placeholder: "2019", hint: "Exchange Admin Center > Servers shows the version." },
    kevVendors: [],
    updateSteps: EOL_STEPS("this Exchange server (most small businesses move to Exchange Online)"),
    notChecked: "NVD lists Exchange flaws by cumulative update, which isn't a version number we can compare, so we check its end-of-life date only.",
  },
  {
    id: "veeam-backup-replication",
    name: "Veeam Backup & Replication",
    vendor: "Veeam",
    category: "remote_access",
    cpes: [{ part: "a", vendor: "veeam", product: "veeam_backup_\\&_replication" }, { part: "a", vendor: "veeam", product: "backup_\\&_replication" }],
    eol: { product: "veeam-backup-and-replication", cycle: "version" },
    version: { label: "Version", placeholder: "12.1.2.172", hint: "In the Veeam console, open the main menu > Help > About." },
    kevVendors: ["Veeam"],
    updateSteps: [
      "Install Veeam's latest cumulative patch for your version: ransomware gangs go after the backup server first.",
      "Make sure the Veeam server is not joined to your main Windows domain and is not reachable from the internet.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },
  {
    id: "connectwise-screenconnect",
    name: "ConnectWise ScreenConnect (self-hosted)",
    vendor: "ConnectWise",
    category: "remote_access",
    cpes: [{ part: "a", vendor: "connectwise", product: "screenconnect" }],
    version: { label: "Version", placeholder: "24.2.4", hint: "In ScreenConnect, open Administration > License or the About page." },
    kevVendors: ["ConnectWise"],
    updateSteps: [
      "Upgrade the self-hosted ScreenConnect server to ConnectWise's latest release now (cloud-hosted instances are updated for you).",
      "Check the user list for accounts you don't recognise.",
      "If your IT provider runs it, forward them this alert and ask for the date they updated.",
      "Then mark the alert updated here and enter the new version.",
    ],
  },
  {
    id: "sage-50-accounts",
    name: "Sage 50 Accounts (desktop)",
    vendor: "Sage",
    category: "business_software",
    cpes: [],
    version: { label: "Version", placeholder: "32.0", hint: "In Sage 50, open Help > About." },
    kevVendors: [],
    updateSteps: ["Install Sage's updates when the program offers them, and keep the PC it runs on fully updated."],
    notChecked: "Sage 50 has no listing in NVD's product dictionary, so we can't check it automatically. Sage supports each yearly version for a limited time: check yours is still covered.",
  },
  {
    id: "quickbooks-desktop",
    name: "QuickBooks Desktop",
    vendor: "Intuit",
    category: "business_software",
    cpes: [],
    version: { label: "Version (year)", placeholder: "2024", hint: "Press F2 in QuickBooks: the product information window shows the version." },
    kevVendors: [],
    updateSteps: ["Install QuickBooks updates when prompted, and check Intuit still supports your year's version."],
    notChecked: "No QuickBooks Desktop flaw is on CISA's known-exploited list, and NVD doesn't list it in a way we can compare. We list it so your inventory is complete.",
  },
  ...(
    [
      ["xero", "Xero (cloud accounting)", "Xero"],
      ["quickbooks-online", "QuickBooks Online", "Intuit"],
      ["sage-accounting-cloud", "Sage Accounting (cloud)", "Sage"],
      ["square-pos", "Square Point of Sale (till)", "Square"],
      ["epos-now", "Epos Now (till)", "Epos Now"],
      ["lightspeed-pos", "Lightspeed (till)", "Lightspeed"],
      ["resdiary", "ResDiary (bookings)", "ResDiary"],
      ["fresha", "Fresha (bookings)", "Fresha"],
      ["microsoft-365", "Microsoft 365 (cloud email and Office apps)", "Microsoft"],
      ["google-workspace", "Google Workspace", "Google"],
    ] as const
  ).map(
    ([id, name, vendor]): KitCatalogueEntry => ({
      id,
      name,
      vendor,
      category: "business_software",
      cpes: [],
      version: { label: "Version", placeholder: "", hint: "Cloud services have no version for you to manage." },
      kevVendors: [],
      updateSteps: [
        "The provider installs security updates for you. Your part: turn on multi-factor sign-in for every account, and remove accounts for people who have left.",
        "If you use its app on a till, phone or tablet, keep that device's operating system up to date.",
      ],
      notChecked: "A cloud service: the provider patches it, so there is nothing for you to update. We list it so your inventory is complete.",
      cloud: true,
    })
  ),
];

const BY_ID = new Map(KIT_CATALOGUE.map((e) => [e.id, e]));

export function catalogueEntry(id: string | null | undefined): KitCatalogueEntry | null {
  return id ? BY_ID.get(id) ?? null : null;
}

/** The CPEs to check for one item: the entry's fixed ones plus its model's. Null when the model can't be read. */
export function cpesFor(entry: KitCatalogueEntry, model: string | null | undefined): KitCpe[] | null {
  if (!entry.model) return entry.cpes;
  if (!model?.trim()) return null;
  const fromModel = entry.model.toProducts(model);
  return fromModel ? [...entry.cpes, ...fromModel] : null;
}

/** The version as NVD writes it, or null when nothing usable was given. */
export function normaliseVersion(entry: KitCatalogueEntry, raw: string | null | undefined): string | null {
  if (!raw?.trim()) return null;
  const v = entry.version.normalise ? entry.version.normalise(raw) : cleanVersion(raw);
  return v ? v.toLowerCase() : null;
}

/** What the client needs to draw the picker (functions stripped). */
export type ClientCatalogueEntry = {
  id: string;
  name: string;
  vendor: string;
  category: KitCategory;
  checks: { kev: boolean; eol: boolean };
  model: { label: string; placeholder: string } | null;
  version: { label: string; placeholder: string; hint: string };
  notChecked: string | null;
  cloud: boolean;
};

export function clientCatalogue(): ClientCatalogueEntry[] {
  return KIT_CATALOGUE.map((e) => ({
    id: e.id,
    name: e.name,
    vendor: e.vendor,
    category: e.category,
    checks: { kev: e.cpes.length > 0 || Boolean(e.model), eol: Boolean(e.eol) },
    model: e.model ? { label: e.model.label, placeholder: e.model.placeholder } : null,
    version: { label: e.version.label, placeholder: e.version.placeholder, hint: e.version.hint },
    notChecked: e.notChecked ?? null,
    cloud: Boolean(e.cloud),
  }));
}
