import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import PrivacyPage from "./page";

// Where package names are sent: src/lib/scanners/osv.ts, depsDev.ts and typosquatRisk.ts.
describe("Privacy policy: software package lookups", () => {
  const section = () => screen.getByRole("heading", { name: "Software package lookups" }).nextElementSibling?.textContent ?? "";

  it("names every outside service that is told about a customer's packages", () => {
    render(<PrivacyPage />);
    for (const service of ["OSV.dev", "deps.dev", "npm", "PyPI"]) expect(section()).toContain(service);
  });

  it("says what is sent, that private names are included, and what is not sent", () => {
    render(<PrivacyPage />);
    expect(section()).toContain("names and version numbers");
    expect(section()).toContain("including any private packages");
    expect(section()).toMatch(/do not send them your source code/);
  });
});

// What a connected tenant is read for: m365Posture.ts and m365-callback.ts.
describe("Privacy policy: Microsoft 365 connection", () => {
  it("says what is read about staff, what is kept, what isn't read and how to stop", () => {
    render(<PrivacyPage />);
    const parts: string[] = [];
    for (let el = screen.getByRole("heading", { name: /Microsoft 365 connection/ }).nextElementSibling; el && !/^H[23]$/.test(el.tagName); el = el.nextElementSibling) parts.push(el.textContent ?? "");
    const text = parts.join(" ");
    for (const said of ["user name", "inbox rules", "Global Administrator", "tenant ID", "do not read emails, files, calendars or chats", "disconnect at any time"]) expect(text).toContain(said);
  });
});

// Where a scanned site is looked up: recon.ts, safeBrowsing.ts, waybackDiscovery.ts,
// domainRegistration.ts, subdomains.ts, and nuclei's callback server (worker/tools/nuclei.ts).
describe("Privacy policy: website lookups", () => {
  const text = () => {
    const parts: string[] = [];
    for (let el = screen.getByRole("heading", { name: "Website lookups" }).nextElementSibling; el && !/^H[23]$/.test(el.tagName); el = el.nextElementSibling) parts.push(el.textContent ?? "");
    return parts.join(" ");
  };

  it("names every outside service a scan looks the site up with", () => {
    render(<PrivacyPage />);
    for (const service of ["Google Safe Browsing", "Shodan", "crt.sh", "Internet Archive", "Cloudflare", "registry", "ProjectDiscovery"]) expect(text()).toContain(service);
  });

  it("says what is sent and what is not", () => {
    render(<PrivacyPage />);
    for (const sent of ["web address", "domain name", "IP address"]) expect(text()).toContain(sent);
    expect(text()).toContain("do not send them your name, your account details or your scan results");
  });

  it("doesn't name a service that isn't switched on", () => {
    render(<PrivacyPage />);
    expect(text()).not.toMatch(/have i been pwned/i);
  });
});
