// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const { sendEmail } = vi.hoisted(() => ({ sendEmail: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));
import { notifyCustomer, notifyTeam } from "./engagementNotify";

const ENG = { id: "e1", owner: "o1", reference: "ENG-1 <b>" };
beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
});

it("tells the customer with a link to sign in", async () => {
  const db = fakeDb({ users: [{ id: "o1", email: "customer@example.test" }] });
  expect(await notifyCustomer(db as unknown as SupabaseClient, ENG, "your retest is done", "Results & more.")).toBe(true);
  const sent = sendEmail.mock.calls[0][0];
  expect(sent.to).toBe("customer@example.test");
  expect(sent.html).toContain("Results &amp; more.");
  expect(sent.html).toMatch(/https:\/\/www\.[^"]+\/dashboard\/engagements\/e1/);
});

it("never throws: no address, a failed read or a failed email just answers false", async () => {
  const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
  const db = fakeDb({ users: [] });
  expect(await notifyCustomer(db as unknown as SupabaseClient, ENG, "x", "y")).toBe(false);
  db.failing.users = { message: "down" };
  expect(await notifyCustomer(db as unknown as SupabaseClient, ENG, "x", "y")).toBe(false);
  sendEmail.mockRejectedValue(new Error("offline"));
  expect(await notifyTeam("ENG-1", "Something happened")).toBe(false);
  expect(error).toHaveBeenCalled();
});
