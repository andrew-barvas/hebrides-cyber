import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";

type Answer = { data: unknown; error: { message: string } | null };
const { answers, reads } = vi.hoisted(() => ({ answers: {} as Record<string, unknown>, reads: [] as string[] }));
vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    from: (table: string) => {
      reads.push(table);
      const b = {
        select: () => b,
        eq: () => b,
        not: () => b,
        maybeSingle: async () => answers[table],
        then: (resolve: (v: unknown) => void) => resolve(answers[table]),
      };
      return b;
    },
  },
}));

import MonitoringNotice, { unscannedHosts } from "./MonitoringNotice";

const ok = (data: unknown): Answer => ({ data, error: null });
const proof = (domain: string, expires_at = "2999-01-01T00:00:00Z") => ({ domain, verified_at: "2026-01-01T00:00:00Z", expires_at });
const setup = (targets: string[], proofs: unknown[], isAdmin = false) =>
  Object.assign(answers, { monitored_targets: ok(targets.map((target_url) => ({ target_url }))), verifications: ok(proofs), users: ok({ is_admin: isAdmin }) });

async function settled() {
  await waitFor(() => expect(reads).toContain("users"));
  await new Promise((r) => setTimeout(r, 0));
}

beforeEach(() => {
  reads.length = 0;
});

describe("MonitoringNotice", () => {
  it("names a monitored site whose proof lapsed", async () => {
    setup(["https://a.test", "https://b.test"], [proof("a.test"), proof("b.test", "2020-01-01T00:00:00Z")]);
    render(<MonitoringNotice ownerId="o1" plan="pro" />);
    expect((await screen.findByRole("status")).textContent).toContain("b.test");
    expect(screen.getByRole("status").textContent).not.toContain("a.test");
    expect(screen.getByRole("link").getAttribute("href")).toBe("/dashboard/assets#domain-verification");
  });

  it("says when a paying account has nothing monitored", async () => {
    setup([], []);
    render(<MonitoringNotice ownerId="o1" plan="basic" />);
    expect(await screen.findByText("Nothing is being scanned yet")).toBeTruthy();
  });

  it.each([
    ["everything is proved", "pro", () => setup(["https://a.test"], [proof("a.test")])],
    ["Lookout has no sites yet", "lookout_assured", () => setup([], [])],
    ["the account is an admin", "pro", () => setup(["https://a.test"], [], true)],
    ["the unproved site is paused", "pro", () => Object.assign(setup([], []), { monitored_targets: ok([{ target_url: "https://a.test", paused_at: "2027-01-01T00:00:00Z" }]) })],
    ["a read failed", "pro", () => Object.assign(answers, { monitored_targets: ok([]), verifications: { data: null, error: { message: "x" } }, users: ok(null) })],
  ])("stays quiet when %s", async (_name, plan, arrange) => {
    arrange();
    render(<MonitoringNotice ownerId="o1" plan={plan} />);
    await settled();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("asks nothing without an active plan", () => {
    render(<MonitoringNotice ownerId="o1" plan="none" />);
    expect(reads).toEqual([]);
  });

  it("ignores an address it can't read and repeats of one host", () => {
    expect(unscannedHosts(["nonsense", "https://A.test/x", "https://a.test/y"], [])).toEqual(["a.test"]);
  });
});
