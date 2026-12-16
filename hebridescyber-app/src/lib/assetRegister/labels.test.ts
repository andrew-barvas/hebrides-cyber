import { describe, expect, it } from "vitest";
import { ASSET_KINDS } from "./keys";
import { discoveredViaText, KIND_LABELS, SOURCE_LABELS, statusText } from "./labels";
import { SOURCE_KINDS, STATUS_REASONS } from "./sync";

describe("register wording (§8.5)", () => {
  it("labels every kind and source", () => {
    for (const k of ASSET_KINDS) expect(KIND_LABELS[k]).toBeTruthy();
    for (const s of SOURCE_KINDS) expect(SOURCE_LABELS[s]).toBeTruthy();
  });

  it("explains every status without ever saying safe or offline", () => {
    const all: string[] = [];
    for (const kind of ASSET_KINDS) {
      all.push(statusText(kind, "active", "seen"), statusText(kind, "retired", null));
      for (const reason of STATUS_REASONS) all.push(statusText(kind, "unknown", reason));
    }
    for (const text of all) {
      expect(text).not.toMatch(/\bsafe\b|offline/i);
      expect(text.length).toBeGreaterThan(10);
    }
    expect(statusText("web_host", "unknown", "not_seen_recently")).toBe(
      "Unknown: we haven't seen this site in a scan for 14 days. It may be gone, or it may not have been scanned."
    );
    expect(statusText("device", "unknown", "source_removed")).toMatch(/retire it/);
  });

  it("says where a host was found, and 'an earlier scan' when nobody stored it", () => {
    expect(discoveredViaText("scan_inventory", null)).toBe("found by an earlier scan");
    expect(discoveredViaText("easm", "crt.sh")).toBe("certificate transparency");
    expect(discoveredViaText("easm", "dns-brute")).toBe("DNS name guessing");
    expect(discoveredViaText("scan_inventory", "subfinder")).toBe("passive subdomain sources");
    expect(discoveredViaText("scan_inventory", "recon")).toBe("certificate transparency during a scan");
    expect(discoveredViaText("kit_item", "customer")).toBeNull();
  });
});
