// @vitest-environment node
import { describe, it, expect } from "vitest";
import { briefTitle, isDigest, leadParagraph, notYetCovered, tidyExcerpt, toStory, whatToDo, type Headline } from "./briefWriting";

const h = (title: string, source = "Wire"): Headline => ({ title, source });

// Real headlines our briefs led with, October to December 2026.
describe("toStory", () => {
  it.each([
    ["Attackers exploit Barracuda ESG flaw to gain root access, delete log entries (CVE-2026-151754)", "Barracuda", "attacked"],
    ["Second Anthropic-Found Drupal Flaw Comes Under Attack", "Drupal", "attacked"],
    ["Cisco Discloses Actively Exploited CVSS 10.0 VPN RCE Flaw in ASA and FTD Firewalls", "Cisco", "attacked"],
    ["Critical VMware vCenter auth-bypass bug exploited to hijack SSO directory and steal secrets", "VMware", "attacked"],
    ["Hackers Exploit Two GeoServer Flaws as Researchers Warn of Unauthenticated RCE Chains", "GeoServer", "attacked"],
    ["Exchange Server OWA zero-day exploited via crafted emails, no patch yet (CVE-2026-145693)", "Microsoft Exchange", "attacked"],
    ["Hackers exploit critical WordPress WP Rocket flaw to breach sites", "WordPress", "attacked"],
    ["Critical Fortinet Flaw Allowing Unauthenticated Code Execution Under Active Exploitation", "Fortinet", "attacked"],
    ["PostgreSQL Patches 52 Flaws, Including 22-Year-Old Bug Enabling Authenticated RCE", "PostgreSQL", "flaw"],
    ["NGINX2Root: F5 patches five critical NGINX vulnerabilities", "NGINX", "flaw"],
    ["Google Issues Patches for Critical Android Flaw That Could Allow RCE Without User Interaction", "Android", "flaw"],
    ["Coinbase data breach exposes customer KYC verification information", "Coinbase", "breach"],
    ["Quest Diagnostics Data Breach Impacts 2.45 Million People", "Quest Diagnostics", "breach"],
    ["Nestlé data breach exposed information of 1 million accounts", "Nestlé", "breach"],
    ["Financial services giant Voya discloses data breach affecting advisors", "Voya", "breach"],
    ["Game marketplace itch.io discloses data breach affecting early users", "itch.io", "breach"],
    ["Redis Confirms Stolen Credentials Were Used to Gain Unauthorized Access After Breach", "Redis", "breach"],
    ["easyDNS Data Breach Impacts Customer Information", "easyDNS", "breach"],
    ["Revolve Puts Data Breach Victim Count at 1.5 Million", "Revolve", "breach"],
    ["Critical ASP.NET NemesIIS Flaw Under Mass Exploitation, Impacting Over 2,200 Hosts", "Microsoft IIS", "attacked"],
    ["Microsoft Flags In-the-Wild Exploitation of IIS2Bleed Vulnerability", "Microsoft IIS", "attacked"],
  ])("%s", (title, name, kind) => {
    expect(toStory(h(title))).toMatchObject({ name, kind });
  });

  it.each([
    "Apple Patches iPhone Zero-Day Vulnerability Suspected of Exploitation in Targeted Attacks",
    "SonicWall Warns of Suspected Exploitation Attempts Targeting Critical SMA 1000 Vulnerability",
    "Exploitation attempts against recently patched Oracle EBS flaw have begun (CVE-2026-101767)",
    "Critical 21-Year-Old Linux Kernel Flaw Lets Attackers Exploit Firewalls",
  ])("doesn't call a suspected or possible attack an attack: %s", (title) => {
    expect(toStory(h(title))?.kind).toBe("flaw");
  });

  it.each([
    "Vendor Breach Puts Up to 27.57 Million Sompo Records at Risk",
    "Market Research Giant Ipsos Investigating Breach of Internal System",
    "Week in review: Deloitte breach exposes staff data, NemesIIS attacks escalate to ransomware",
    "⚡ Recap: WeChat 0-Click, Microsoft 365 Spoofing, Redis Hack, AI Passcode Guessing and More",
    "Microsoft PowerToys adds CursorHide, Button Lock mouse tools",
    "Inside the Underground Market for Know Your Client Services",
  ])("says nothing rather than guess: %s", (title) => {
    expect(toStory(h(title))).toBeNull();
  });

  it("names the provider for a status-page entry, unless it's already over", () => {
    expect(toStory(h("Azure Storage experiencing issues across multiple regions", "Azure status"))).toMatchObject({ name: "Azure", kind: "outage" });
    expect(toStory(h("RESOLVED: Multiple services were experiencing issues in the europe-west2 region.", "Google Cloud status"))).toBeNull();
  });

  it("knows a digest of other stories when it sees one", () => {
    expect(isDigest("Week in review: Deloitte breach")).toBe(true);
    expect(isDigest("Coinbase data breach")).toBe(false);
  });
});

const stories = (...titles: string[]) => titles.map((t) => toStory(h(t))!).filter(Boolean);
const DAY20 = stories("Attackers exploit Barracuda ESG flaw to gain root access", "Second Anthropic-Found Drupal Flaw Comes Under Attack", "Coinbase data breach exposes customer information");

describe("briefTitle", () => {
  it("says what happened, in our own words, with no date", () => {
    expect(briefTitle(DAY20, { date: "2026-12-20" })).toBe("Barracuda and Drupal flaws under attack, plus Coinbase data breach");
    expect(briefTitle(stories("Coinbase data breach exposes x", "Quest Diagnostics Data Breach Impacts y"), { date: "2026-12-21" })).toBe("Coinbase and Quest Diagnostics data breaches");
    expect(briefTitle(stories("PostgreSQL Patches 52 Flaws"), { date: "2026-12-21" })).toBe("PostgreSQL security flaws");
    expect(briefTitle([{ name: "Azure", kind: "outage", several: false }], { date: "2026-12-21" })).toBe("Azure service problems");
  });

  it("puts a provider's outage after security stories", () => {
    expect(briefTitle([{ name: "AWS", kind: "outage", several: false }, ...stories("Cursor confirms security breach")], { date: "2026-11-15" })).toBe("Cursor data breach, plus AWS service problems");
  });

  it("leads with something new when yesterday's title already had the top story", () => {
    const recent = ["Barracuda flaw under attack"];
    expect(briefTitle(DAY20, { date: "2026-12-21", recent })).toBe("Drupal flaw under attack, plus Coinbase data breach");
  });

  it("says Apple in a title and Apple devices in a sentence, and still knows it as the same story", () => {
    const apple = stories("Apple Patches iPhone Zero-Day Vulnerability", "Coinbase data breach exposes x");
    const title = briefTitle(apple, { date: "2026-12-23" });
    expect(title).toBe("Apple security flaw, plus Coinbase data breach");
    expect(leadParagraph(apple)).toContain("A security flaw has been reported in Apple devices.");
    expect(briefTitle(apple, { date: "2026-12-24", recent: ["Apple security flaw"] })).toBe("Coinbase data breach");
  });

  it("is never the same as a recent title", () => {
    const only = stories("Hackers Exploit Two GeoServer Flaws");
    const first = briefTitle(only, { date: "2026-11-25" });
    expect(first).toBe("GeoServer flaws under attack");
    expect(briefTitle(only, { date: "2026-11-26", recent: [first] })).toBe("GeoServer flaws under attack: 26 November update");
  });

  it("falls back to a dated title when no story can be named, and marks the weekly round-up", () => {
    expect(briefTitle([], { date: "2026-12-01" })).toBe("Security news for 1 December 2026");
    expect(briefTitle([], { date: "2026-12-01", quiet: true })).toBe("Small business security check-in, 1 December 2026");
    expect(briefTitle(DAY20, { date: "2026-12-21", weekly: true })).toBe("Week in security: Barracuda and Drupal flaws under attack, plus Coinbase data breach");
  });

  it("stays short enough for search results and cards", () => {
    const long = [1, 2, 3, 4].map((n) => ({ name: `Extremely Long Company Name ${n}`, kind: n < 3 ? ("attacked" as const) : ("breach" as const), several: false }));
    expect(briefTitle(long, { date: "2026-12-21" }).length).toBeLessThanOrEqual(80);
  });
});

describe("the opening and the advice", () => {
  it("opens with what happened", () => {
    expect(leadParagraph(DAY20)).toBe("Attackers are exploiting flaws in Barracuda and Drupal. A data breach has been reported at Coinbase.");
    expect(leadParagraph([])).toBe("");
  });

  it("tells the reader what to do, for each kind of story", () => {
    const text = whatToDo([...DAY20, { name: "Azure", kind: "outage", several: false }]);
    expect(text).toContain("## What to do");
    expect(text).toContain("**If you use Barracuda or Drupal:**");
    expect(text).toContain("**If you have an account with Coinbase:**");
    expect(text).toContain("**If you rely on Azure:**");
    expect(whatToDo([])).toBe("");
  });
});

describe("notYetCovered", () => {
  it("drops items a recent post already had, unless that would leave too few", () => {
    const items = ["a", "b", "c", "d"].map((id) => ({ link: `https://n.example/${id}` }));
    const bodies = ["- [x](https://n.example/a) and [y](https://n.example/b)"];
    expect(notYetCovered(items, (i) => i.link, bodies, 2).map((i) => i.link.at(-1))).toEqual(["c", "d"]);
    expect(notYetCovered(items, (i) => i.link, bodies, 3).map((i) => i.link.at(-1))).toEqual(["c", "d", "a"]);
    expect(notYetCovered([{ link: "" }], (i) => i.link, bodies, 0)).toHaveLength(1);
  });

  it("doesn't take a longer id for a shorter one", () => {
    expect(notYetCovered(["CVE-2026-1234"], (i) => i, ["CVE-2026-12345"], 0)).toEqual(["CVE-2026-1234"]);
  });
});

describe("tidyExcerpt", () => {
  it("removes feed boilerplate", () => {
    expect(tidyExcerpt("Hackers accessed health details. The post Quest Diagnostics Data Breach appeared first on SecurityWeek .", 200)).toBe("Hackers accessed health details.");
    expect(tidyExcerpt("Voya disclosed a data breach. [...]", 200)).toBe("Voya disclosed a data breach.");
  });

  it("cuts at a sentence, or failing that a word, never mid-word", () => {
    expect(tidyExcerpt("One short sentence here to keep it. Another that runs on far too long", 50)).toBe("One short sentence here to keep it.");
    expect(tidyExcerpt("alpha bravo charlie delta echo", 18)).toBe("alpha bravo…");
  });
});
