import { describe, expect, it } from "vitest";
import { chatKind, forChat, shownUrl } from "./webhookChat";

const TEAMS = "https://env1.aa.environment.api.powerplatform.com:443/powerautomate/automations/direct/cu/25/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=s3cret";
const SLACK = "https://hooks.slack.com/services/T1/B1/s3cret";

const texts = (json: string): string[] => {
  const card = JSON.parse(json).attachments[0].content;
  return card.body.flatMap((b: { inlines?: Array<{ text: string }> }) => (b.inlines ?? []).map((i) => i.text));
};

describe("chatKind", () => {
  it("knows a Teams or Slack link from any other address", () => {
    expect(chatKind(TEAMS)).toBe("teams");
    expect(chatKind(SLACK)).toBe("slack");
    expect(chatKind("https://tenant.webhook.office.com/webhookb2/abc")).toBe("teams");
    expect(chatKind("https://hooks.example.test/a")).toBeNull();
    expect(chatKind("https://hooks.slack.com.evil.test/services/a")).toBeNull();
  });
});

describe("shownUrl", () => {
  it("leaves out the part that lets anyone post", () => {
    for (const url of [TEAMS, SLACK]) expect(shownUrl(url)).not.toContain("s3cret");
    expect(shownUrl(TEAMS)).toContain("env1.aa.environment.api.powerplatform.com");
    expect(shownUrl("https://hooks.example.test/a?token=s3cret")).toBe("https://hooks.example.test/a?…");
    expect(shownUrl("https://me:s3cret@hooks.example.test/a")).toBe("https://hooks.example.test/a");
    expect(shownUrl("https://hooks.example.test/a")).toBe("https://hooks.example.test/a");
  });
});

describe("forChat", () => {
  it("leaves an ordinary address's event as it is", () => {
    expect(forChat("https://hooks.example.test/a", { event: "scan.completed", data: {} })).toBeNull();
  });

  it("sends a finished scan to Teams as a card, the only thing its workflow accepts", () => {
    const json = forChat(TEAMS, {
      event: "scan.completed",
      data: { scan_id: "scan-1", target_url: "https://shop.example.test", score: 62, counts: { critical: 1, high: 2, medium: 0 }, new_finding_count: 3, fixed_finding_count: 1, findings: [{ detail: "x".repeat(50_000) }] },
    })!;
    const message = JSON.parse(json);
    expect(message.type).toBe("message");
    expect(message.attachments[0].contentType).toBe("application/vnd.microsoft.card.adaptive");
    expect(texts(json)).toEqual(["Scan complete", "https://shop.example.test", "Score 62/100", "1 critical, 2 high", "3 new, 1 fixed since the last scan"]);
    expect(message.attachments[0].content.actions[0].url).toMatch(/\/dashboard\/scans\/scan-1$/);
    // Teams refuses a card over 28 KB.
    expect(json.length).toBeLessThan(5_000);
  });

  it("doesn't call a scan without a score a score of nothing", () => {
    const json = forChat(TEAMS, { event: "scan.completed", data: { scan_id: "s", target_url: "https://a.test", score: null } })!;
    expect(texts(json)).toEqual(["Scan complete", "https://a.test", "No score for this scan"]);
  });

  it("lists new findings, worst first, and counts the rest", () => {
    const findings = Array.from({ length: 12 }, (_, i) => ({ severity: "high", title: `Finding ${i}` }));
    const lines = texts(forChat(TEAMS, { event: "findings.new", data: { target_url: "https://a.test", score: 50, new_finding_count: 60, findings, links: { scan: "https://x.test/s" } } })!);
    expect(lines[0]).toBe("60 new findings");
    expect(lines).toContain("High: Finding 0");
    expect(lines).toContain("High: Finding 9");
    expect(lines).not.toContain("High: Finding 10");
    expect(lines.at(-1)).toBe("50 more in the report");
  });

  it.each([
    ["scan.failed", { target_url: "https://a.test", message: "We couldn't reach it." }, ["Scan failed", "https://a.test", "We couldn't reach it."]],
    ["threat.published", { search: { description: "Microsoft" }, total: 2, threats: [{ product: "Exchange", name: "A flaw", exploited: true }] }, ["2 new threats: Microsoft", "Exchange: A flaw. Being exploited", "1 more on the list"]],
    ["threat.exposure.opened", { threat: { name: "NemesIIS" }, exposure: { asset: { label: "shop.a.test" }, reason_text: "Exposed: old version." } }, ["Threat Watch: newly exposed", "NemesIIS", "shop.a.test", "Exposed: old version."]],
    ["threat.exposure.resolved", { threat: { name: "NemesIIS" }, exposure: { asset: { label: "shop.a.test" } } }, ["Threat Watch: exposure resolved", "NemesIIS", "shop.a.test"]],
    ["engagement.finding_confirmed", { reference: "HC-1", severity: "high" }, ["Penetration test: finding confirmed", "HC-1", "High"]],
    ["webhook.test", {}, ["Test message from Hebrides Cyber", "Alerts for your account will be posted here."]],
    ["something.new", {}, ["Hebrides Cyber: something.new"]],
  ])("words %s", (event, data, want) => {
    expect(texts(forChat(TEAMS, { event, data })!)).toEqual(want);
  });

  it("writes Slack's own format, with its special characters escaped", () => {
    const message = JSON.parse(forChat(SLACK, { event: "scan.failed", data: { target_url: "https://a.test", message: "<!channel> & more" } })!);
    expect(message.text).toContain("Scan failed");
    expect(JSON.stringify(message)).toContain("&lt;!channel&gt; &amp; more");
    expect(message.blocks.at(-1).elements[0].url).toMatch(/\/dashboard/);
  });

  it("refuses a link Microsoft has switched off, and says so", () => {
    expect(() => forChat("https://tenant.webhook.office.com/webhookb2/abc", { event: "webhook.test", data: {} })).toThrow(/switched off/);
  });

  it("refuses a Teams address that isn't a workflow's link", () => {
    expect(() => forChat("https://env1.aa.environment.api.powerplatform.com/other", { event: "webhook.test", data: {} })).toThrow(/isn't a Teams webhook link/);
  });
});
