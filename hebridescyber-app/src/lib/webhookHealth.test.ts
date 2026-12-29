import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { sendEmail } = vi.hoisted(() => ({ sendEmail: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));

import { buildWebhookOffEmail, recordWebhookFailure, recordWebhookSuccess } from "./webhookHealth";

const NOW = new Date("2026-12-28T10:00:00Z");
function db(email: string | null = "owner@example.test", failSave = false) {
  const saved: Array<Record<string, unknown>> = [];
  const client = {
    from: (table: string) =>
      table === "users"
        ? { select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: { email }, error: null }) }) }) }
        : { update: (patch: Record<string, unknown>) => (saved.push(patch), { eq: async () => ({ error: failSave ? { message: "down" } : null }) }) },
  };
  return { client: client as unknown as SupabaseClient, saved };
}
const hook = (failure_count: number, over = {}) => ({ id: "w1", owner: "o1", name: "SOC", url: "https://hooks.example.test/a?token=s3cret", failure_count, ...over });

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
});

describe("a webhook's record", () => {
  it("keeps why a delivery failed", async () => {
    const { client, saved } = db();
    expect(await recordWebhookFailure(client, hook(3), "HTTP 400", NOW)).toEqual({ failureCount: 4, disabledAt: null });
    expect(saved).toEqual([{ failure_count: 4, last_failure_at: NOW.toISOString(), last_error: "HTTP 400" }]);
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("switches off at 20 and tells the owner once", async () => {
    const { client, saved } = db();
    expect(await recordWebhookFailure(client, hook(19), "HTTP 400", NOW)).toEqual({ failureCount: 20, disabledAt: NOW.toISOString() });
    expect(saved[0]).toMatchObject({ failure_count: 20, disabled_at: NOW.toISOString() });
    expect(sendEmail).toHaveBeenCalledTimes(1);
    expect(sendEmail.mock.calls[0][0]).toMatchObject({ to: "owner@example.test" });
  });

  it("doesn't email about one it couldn't switch off", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await recordWebhookFailure(db(undefined, true).client, hook(19), "HTTP 400", NOW)).toEqual({ failureCount: 20, disabledAt: null });
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("never fails the scan when the email can't go", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    sendEmail.mockRejectedValue(new Error("down"));
    await expect(recordWebhookFailure(db().client, hook(19), "HTTP 400", NOW)).resolves.toMatchObject({ failureCount: 20 });
    await expect(recordWebhookFailure(db(null).client, hook(19), "HTTP 400", NOW)).resolves.toMatchObject({ failureCount: 20 });
  });

  it("clears the count and the reason once one arrives", async () => {
    const { client, saved } = db();
    await recordWebhookSuccess(client, "w1", NOW);
    expect(saved).toEqual([{ failure_count: 0, last_success_at: NOW.toISOString(), last_error: null }]);
  });
});

describe("the email", () => {
  it("names the webhook without the key in its address, and escapes what the customer typed", () => {
    const { html } = buildWebhookOffEmail(hook(20, { name: "<b>SOC</b>" }), "HTTP 400");
    expect(html).toContain("&lt;b&gt;SOC&lt;/b&gt;");
    expect(html).not.toContain("s3cret");
    expect(html).toContain("HTTP 400");
    expect(html).toContain("/dashboard/integrations");
  });
});
