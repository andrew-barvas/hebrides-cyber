import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

vi.mock("@/lib/supabaseClient", () => ({ supabase: { auth: { getSession: async () => ({ data: { session: { access_token: "tok" } } }) } } }));
vi.mock("./AwsRoleConnect", () => ({ default: () => null }));

import CloudCredentialsConfig from "./CloudCredentialsConfig";
import { AWS_READ_ACTIONS } from "@/lib/cloudSystems/types";

const base = { id: "c1", provider: "azure", label: "Main", validated_at: null, created_at: "2026-12-01T00:00:00Z", systems_status: null, systems_checked_at: null, systems_found: null, systems_unread: [] };
const read = { ...base, systems_status: "read", systems_checked_at: "2026-12-29T04:00:00Z", systems_found: 12 };
type Answer = { ok: boolean; status?: number; body: unknown };
let credentials: Answer;
let look: Answer;
let calls: Array<{ url: string; method: string; body: unknown }>;

beforeEach(() => {
  calls = [];
  credentials = { ok: true, body: { credentials: [read] } };
  look = { ok: true, body: { status: "read", found: 12, unread: [] } };
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? "GET", body: init?.body ? JSON.parse(String(init.body)) : null });
    const a = url.endsWith("cloud-systems") ? look : init?.method ? { ok: true, body: { ok: true, id: "c1" } } : credentials;
    return { ok: a.ok, status: a.status ?? 200, json: async () => a.body };
  }));
});

const row = async () => within((await screen.findByText("Main")).closest("li")!);

describe("connected cloud accounts", () => {
  it("says how many systems it found and when, and links to them", async () => {
    render(<CloudCredentialsConfig />);
    const r = await row();
    expect(r.getByText(/12 internet-facing systems, checked 29 December 2026/)).toBeInTheDocument();
    expect(r.getByRole("link", { name: "View in Assets" })).toHaveAttribute("href", "/dashboard/assets/register?seen_by=cloud_account");
  });

  it("names what it couldn't read, and doesn't call that a full answer", async () => {
    credentials.body = { credentials: [{ ...read, systems_unread: ["azure-app-service"] }] };
    render(<CloudCredentialsConfig />);
    expect((await row()).getByText(/Not read: Azure App Service/)).toBeInTheDocument();
  });

  it("says when the details were refused, and when nothing has been looked at", async () => {
    credentials.body = { credentials: [{ ...base, systems_status: "refused", systems_checked_at: "2026-12-29T04:00:00Z" }, { ...base, id: "c2", label: "New" }] };
    render(<CloudCredentialsConfig />);
    expect((await row()).getByText(/Azure refused these details/)).toBeInTheDocument();
    expect(screen.getByText(/Systems not listed yet/)).toBeInTheDocument();
  });

  it("looks again on request, and says what happened", async () => {
    render(<CloudCredentialsConfig />);
    fireEvent.click((await row()).getByRole("button", { name: "Check now: Main" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Main: 12 internet-facing systems found.");
    expect(calls.find((c) => c.url.endsWith("cloud-systems"))).toMatchObject({ method: "POST", body: { id: "c1" } });

    look = { ok: false, status: 502, body: { error: "That didn't work." } };
    fireEvent.click((await row()).getByRole("button", { name: "Check now: Main" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("That didn't work."));
  });

  it("looks straight after saving, so wrong details show at once", async () => {
    look = { ok: true, body: { status: "refused" } };
    render(<CloudCredentialsConfig />);
    await row();
    fireEvent.click(screen.getByRole("button", { name: "Add account" }));
    fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "azure" } });
    for (const l of ["Label", "Tenant ID", "Client ID", "Client secret", "Subscription ID"]) fireEvent.change(screen.getByLabelText(l), { target: { value: l === "Label" ? "Main" : "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save and check" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Azure refused these details/);
    expect(calls.some((c) => c.url.endsWith("cloud-systems"))).toBe(true);
  });

  it("connects Cloudflare with a token alone, and says what access to give it", async () => {
    render(<CloudCredentialsConfig />);
    await row();
    fireEvent.click(screen.getByRole("button", { name: "Add account" }));
    fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "cloudflare" } });
    expect(screen.getByText(/two permissions, Zone Read and DNS Read/)).toBeInTheDocument();
    expect(screen.getByLabelText("API token")).toHaveAttribute("type", "password");
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "DNS" } });
    fireEvent.change(screen.getByLabelText("API token"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save and check" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ provider: "cloudflare", label: "DNS", credentials: { apiToken: "x" } }));
  });

  it("shows the exact read-only access before connecting", async () => {
    render(<CloudCredentialsConfig />);
    await row();
    fireEvent.click(screen.getByRole("button", { name: "Add account" }));
    for (const action of AWS_READ_ACTIONS) expect(screen.getByLabelText("AWS policy")).toHaveTextContent(action);
    expect(AWS_READ_ACTIONS.every((a) => /^[a-z0-9]+:(Describe|List|Get)/.test(a))).toBe(true);
    fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "azure" } });
    expect(screen.getByText(/Reader role on the subscription/)).toBeInTheDocument();
  });

  it("doesn't show a failed read as no accounts", async () => {
    credentials = { ok: false, status: 500, body: {} };
    render(<CloudCredentialsConfig />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/couldn't load/i);
    expect(screen.queryByText(/No cloud accounts connected/)).not.toBeInTheDocument();
  });
});
