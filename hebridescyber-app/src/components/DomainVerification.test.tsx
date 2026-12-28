import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const { getSessionMock, verificationsRows } = vi.hoisted(() => ({
  getSessionMock: vi.fn(),
  verificationsRows: { value: [] as { domain: string; verified_at: string | null }[], error: null as { message: string } | null },
}));

vi.mock("@/lib/auth", () => ({ getSession: getSessionMock }));
vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    from: () => ({ select: () => ({ order: async () => ({ data: verificationsRows.error ? null : verificationsRows.value, error: verificationsRows.error }) }) }),
  },
}));

import DomainVerification from "./DomainVerification";
import { checkedSite, rememberCheckedSite } from "@/lib/checkedSite";

const START = {
  domain: "example.com",
  token: "tok123",
  verified: false,
  dnsRecord: { type: "TXT", name: "example.com", value: "hebridescyber-verify=tok123" },
  file: { url: "https://example.com/.well-known/hebridescyber-verify.txt", contents: "tok123" },
};

function stubApi(...replies: { status?: number; body: unknown }[]) {
  const fetchMock = vi.fn(async () => {
    const r = replies.shift()!;
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

async function getInstructions() {
  fireEvent.change(screen.getByLabelText("Website to verify"), { target: { value: "https://example.com" } });
  fireEvent.click(screen.getByRole("button", { name: "Get instructions" }));
  await screen.findByText("Option A: add a DNS record");
}

describe("DomainVerification", () => {
  beforeEach(() => {
    getSessionMock.mockReset().mockResolvedValue({ access_token: "t" });
    verificationsRows.value = [];
    localStorage.clear();
    verificationsRows.error = null;
  });

  it("says when the verified domains couldn't be loaded", async () => {
    verificationsRows.error = { message: "timeout" };
    render(<DomainVerification />);
    expect(await screen.findByText(/couldn't load the domains you have already verified/)).toBeInTheDocument();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("fills in the site checked before signing up, and lets go of it once it's been started", async () => {
    rememberCheckedSite("https://example.com");
    stubApi({ body: START });
    render(<DomainVerification />);
    await waitFor(() => expect(screen.getByLabelText("Website to verify")).toHaveValue("https://example.com"));
    // Filled in only: nothing is asked of the server until they press the button.
    expect(fetch).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Get instructions" }));
    await screen.findByText("Option A: add a DNS record");
    expect(checkedSite()).toBeNull();
  });

  it("keeps the site when starting fails, so a reload still has it", async () => {
    rememberCheckedSite("https://example.com");
    stubApi({ status: 500, body: { error: "Try again later" } });
    render(<DomainVerification />);
    await waitFor(() => expect(screen.getByLabelText("Website to verify")).toHaveValue("https://example.com"));
    fireEvent.click(screen.getByRole("button", { name: "Get instructions" }));
    await screen.findByText("Try again later");
    expect(checkedSite()).toBe("https://example.com");
  });

  it("doesn't fill in a site that's already on their list", async () => {
    rememberCheckedSite("https://done.example");
    verificationsRows.value = [{ domain: "done.example", verified_at: "2026-10-01T00:00:00Z" }];
    render(<DomainVerification />);
    await screen.findByRole("list", { name: "Your domains" });
    expect(screen.getByLabelText("Website to verify")).toHaveValue("");
    expect(checkedSite()).toBeNull();
  });

  it("lists domains already started, verified or not, so instructions survive a reload", async () => {
    verificationsRows.value = [{ domain: "done.example", verified_at: "2026-10-01T00:00:00Z" }, { domain: "pending.example", verified_at: null }];
    const fetchMock = stubApi({ body: { ...START, domain: "pending.example" } });
    render(<DomainVerification />);
    const list = await screen.findByRole("list", { name: "Your domains" });
    expect(list.textContent).toContain("done.example");
    expect(list.textContent).toContain("Verified");
    fireEvent.click(screen.getByRole("button", { name: "Show instructions" }));
    await screen.findByText("Option A: add a DNS record");
    expect(JSON.parse(String((fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body))).toEqual({ action: "start", targetUrl: "https://pending.example" });
  });

  it("shows the record and file to add, each with a copy button", async () => {
    stubApi({ body: START });
    render(<DomainVerification />);
    await getInstructions();
    expect(screen.getByText("hebridescyber-verify=tok123")).toBeTruthy();
    expect(screen.getByText(START.file.url)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy value" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy url" })).toBeTruthy();
    expect(screen.queryByText(/For a www site the record goes on the bare domain/)).toBeNull();
  });

  it("explains that a www site's record goes on the bare domain", async () => {
    stubApi({ body: { ...START, domain: "www.example.com", dnsRecord: { ...START.dnsRecord, name: "example.com" } } });
    render(<DomainVerification />);
    await getInstructions();
    expect(screen.getByText(/For a www site the record goes on the bare domain/)).toBeTruthy();
  });

  it("explains why a check failed, using the server's hints", async () => {
    stubApi({ body: START }, { body: { verified: false, hints: ["DNS: no TXT record on example.com yet.", "File: nothing at the address yet."] } });
    render(<DomainVerification />);
    await getInstructions();
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(await screen.findByText("DNS: no TXT record on example.com yet.")).toBeTruthy();
    expect(screen.getByText("File: nothing at the address yet.")).toBeTruthy();
  });

  it("confirms success in plain words and points to the next step", async () => {
    stubApi({ body: START }, { body: { verified: true, method: "dns" } });
    const { container } = render(<DomainVerification />);
    await getInstructions();
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(await screen.findByText("example.com is verified")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Run a scan/ }).getAttribute("href")).toBe("/dashboard/scans#run-a-scan");
    expect(container.textContent).not.toMatch(/dev token/i);
  });

  it.each([
    [{ status: "monitored", limit: 1 }, /scan it automatically on your plan's schedule/],
    [{ status: "at_limit", limit: 1 }, /your plan's one monitored site is in use/],
    [{ status: "at_limit", limit: 3 }, /your plan's 3 monitored sites are in use/],
    [{ status: "by_arrangement", limit: 3 }, /agree on your onboarding call/],
    [{ status: "failed" }, /Add it under Monitored sites/],
  ])("says what happens to a newly proved site (%o)", async (monitoring, text) => {
    stubApi({ body: START }, { body: { verified: true, method: "dns", monitoring } });
    render(<DomainVerification />);
    await getInstructions();
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(await screen.findByText(text)).toBeTruthy();
  });

  it("says before any proof what scheduled scans will do, and doesn't claim attack input they no longer send", () => {
    stubApi({ body: START });
    const { container } = render(<DomainVerification />);
    expect(container.textContent).toMatch(/scheduled scans then start by themselves. They don't send attack input/);
    expect(container.textContent).not.toMatch(/send test attack input/);
  });

  it("promises no automatic scan without a plan", async () => {
    stubApi({ body: START }, { body: { verified: true, method: "dns", monitoring: { status: "no_plan", limit: 0 } } });
    const { container } = render(<DomainVerification />);
    await getInstructions();
    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    await screen.findByText("example.com is verified");
    expect(container.textContent).not.toMatch(/automatically/);
  });

  it("shows the server's error, such as a rate limit, and a lapsed session", async () => {
    stubApi({ status: 429, body: { error: "Too many attempts. Try again in 3 minutes." } });
    render(<DomainVerification />);
    fireEvent.change(screen.getByLabelText("Website to verify"), { target: { value: "https://example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Get instructions" }));
    expect(await screen.findByText("Too many attempts. Try again in 3 minutes.")).toBeTruthy();

    getSessionMock.mockResolvedValue(null);
    fireEvent.click(screen.getByRole("button", { name: "Get instructions" }));
    await waitFor(() => expect(screen.getByText(/session has expired/)).toBeTruthy());
  });
});
