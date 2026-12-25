import { describe, it, expect, vi, afterEach } from "vitest";
import { sendTeamsAlert, sendTeamsNotice } from "./msTeams";
import type { SlackAlertPayload } from "./slack";

const payload: SlackAlertPayload = {
  scanId: "scan-1",
  targetUrl: "https://example.com",
  score: 82,
  findingsCount: 3,
  criticalCount: 0,
  highCount: 1,
  dashboardUrl: "https://www.hebridescyber.co.uk",
};

afterEach(() => {
  vi.unstubAllGlobals();
});

type Card = { type: string; summary: string; attachments: [{ contentType: string; content: { type: string; version: string; body: object[]; actions: object[] } }] };
const sentCard = (fetchMock: ReturnType<typeof vi.fn>) => JSON.parse(fetchMock.mock.calls[0][1].body as string) as Card;

describe("sendTeamsAlert", () => {
  it("posts to a real Teams tenant webhook", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await sendTeamsAlert("https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x", payload);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe("https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x");
  });

  it("sends an Adaptive Card in a message envelope", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 202 }));
    vi.stubGlobal("fetch", fetchMock);

    await sendTeamsAlert("https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x", { ...payload, newFindingsCount: 1, fixedFindingsCount: 2 });

    const card = sentCard(fetchMock);
    expect(card.type).toBe("message");
    expect(card.summary).toContain("https://example.com scored 82/100, 1 new finding");
    const [{ contentType, content }] = card.attachments;
    expect(contentType).toBe("application/vnd.microsoft.card.adaptive");
    expect(content).toMatchObject({ type: "AdaptiveCard", version: "1.4" });
    expect(content.body).toContainEqual({ type: "RichTextBlock", inlines: [{ type: "TextRun", text: "Score 82/100", weight: "Bolder", color: "Good" }] });
    expect(content.body).toContainEqual({
      type: "FactSet",
      facts: [
        { title: "New findings", value: "1" },
        { title: "Fixed since last scan", value: "2" },
      ],
    });
    expect(content.actions).toEqual([{ type: "Action.OpenUrl", title: "View full report", url: "https://www.hebridescyber.co.uk/dashboard/scans/scan-1" }]);
    expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
  });

  it("throws when the workflow refuses the card", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 401 })));
    await expect(sendTeamsAlert("https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x", payload)).rejects.toThrow("Teams responded 401");
  });

  it("never calls a webhook Microsoft has retired", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    await expect(sendTeamsAlert("https://mytenant.webhook.office.com/webhookb2/abc", payload)).rejects.toThrow(/retired/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a non-Teams host without ever calling fetch", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(sendTeamsAlert("https://169.254.169.254/latest/meta-data", payload)).rejects.toThrow(
      /not a recognised Teams webhook host/
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects an internal/private target disguised as a normal URL", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(sendTeamsAlert("https://internal.example.corp/webhook", payload)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("sendTeamsNotice", () => {
  const URL_OK = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";

  it("posts a card with the lines as plain text and a dashboard link", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await sendTeamsNotice(URL_OK, "2 new hostnames found for shop.example", ["New hostnames: a.shop.example, b.shop.example", "Why"], "https://app.example/dashboard/assets");

    const card = sentCard(fetchMock);
    expect(card.summary).toBe("2 new hostnames found for shop.example");
    expect(card.attachments[0].content.body).toEqual([
      { type: "RichTextBlock", inlines: [{ type: "TextRun", text: "2 new hostnames found for shop.example", weight: "Bolder", size: "Medium" }] },
      { type: "RichTextBlock", inlines: [{ type: "TextRun", text: "New hostnames: a.shop.example, b.shop.example" }] },
      { type: "RichTextBlock", inlines: [{ type: "TextRun", text: "Why" }] },
    ]);
    expect(card.attachments[0].content.actions).toEqual([{ type: "Action.OpenUrl", title: "Open dashboard", url: "https://app.example/dashboard/assets" }]);
  });

  it("throws on a non-2xx answer and refuses a non-Teams host", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 400 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(sendTeamsNotice(URL_OK, "t", ["x"], "https://app.example")).rejects.toThrow("Teams responded 400");
    await expect(sendTeamsNotice("https://internal.example.corp/hook", "t", ["x"], "https://app.example")).rejects.toThrow(/not a recognised Teams webhook host/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
