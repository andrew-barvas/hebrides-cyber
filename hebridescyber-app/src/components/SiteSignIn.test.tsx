import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

vi.mock("@/lib/auth", () => ({ getSession: vi.fn(async () => ({ access_token: "test-token" })) }));
import { SiteSignIn, type SignInStatus } from "./SiteSignIn";

const fetchMock = vi.fn();
const changed = vi.fn(async () => {});
const sent = () => fetchMock.mock.calls.map(([url, init]) => ({ url, method: init.method, body: JSON.parse(init.body) }));

beforeEach(() => {
  changed.mockClear();
  fetchMock.mockReset().mockResolvedValue({ ok: true, json: async () => ({ ok: true }) });
  vi.stubGlobal("fetch", fetchMock);
});

function open(kind?: string) {
  render(<SiteSignIn monitoredTargetId="t1" status={null} onChange={changed} />);
  fireEvent.click(screen.getByRole("button", { name: "Add a sign-in for scans" }));
  if (kind) fireEvent.change(screen.getByLabelText("How should we sign in?"), { target: { value: kind } });
}
const fill = (values: Record<string, string>) => Object.entries(values).forEach(([label, value]) => fireEvent.change(screen.getByLabelText(new RegExp(`^${label}`)), { target: { value } }));
const press = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

describe("adding a sign-in", () => {
  it("logs in with a test account, once the customer says it is one", async () => {
    open();
    fill({ "Login page": "https://example.com/login", Username: "tester", Password: " s3 cret " });
    expect(screen.getByRole("checkbox")).toBeRequired();
    fireEvent.click(screen.getByRole("checkbox"));
    press("Log in and save");
    await waitFor(() => expect(changed).toHaveBeenCalled());
    // A password is sent as typed, spaces and all.
    expect(sent()).toEqual([{ url: "/api/account/record-login", method: "POST", body: { monitoredTargetId: "t1", loginUrl: "https://example.com/login", username: "tester", password: " s3 cret ", acknowledged: true } }]);
  });

  it.each([
    ["cookie", { Cookie: " sid=1 " }, "Save", { cookieValue: "sid=1" }],
    ["basic", { Username: "u", Password: "p" }, "Save", { username: "u", password: "p" }],
    ["bearer", { "Token or key": "k1", "Header name": "X-API-Key" }, "Save", { token: "k1", headerName: "X-API-Key" }],
    ["bearer", { "Token or key": "k1" }, "Save", { token: "k1" }],
    ["oauth2", { "Token address": "https://l.example.com/t", "Client ID": "c", "Client secret": "s" }, "Try and save", { tokenUrl: "https://l.example.com/t", clientId: "c", clientSecret: "s", clientAuth: "basic" }],
  ])("saves a %s sign-in with only what was filled in", async (kind, values, button, body) => {
    open(kind);
    fill(values as Record<string, string>);
    press(button);
    await waitFor(() => expect(changed).toHaveBeenCalled());
    expect(sent()).toEqual([{ url: "/api/account/target-auth", method: "POST", body: { monitoredTargetId: "t1", authType: kind, ...body } }]);
  });

  it("can send OAuth2 details in the form instead", async () => {
    open("oauth2");
    fill({ "Token address": "https://l.example.com/t", "Client ID": "c", "Client secret": "s" });
    fireEvent.click(screen.getByLabelText(/in the form/));
    press("Try and save");
    await waitFor(() => expect(sent()[0].body.clientAuth).toBe("body"));
  });

  it("forgets what was typed when the kind changes, and hides secrets", () => {
    open("basic");
    fill({ Username: "u", Password: "p" });
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");
    fireEvent.change(screen.getByLabelText("How should we sign in?"), { target: { value: "login" } });
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });

  it("says why it wasn't saved, keeps what was typed, and doesn't try again by itself", async () => {
    fetchMock.mockResolvedValue({ ok: false, json: async () => ({ error: "Nothing was saved. The token service didn't accept the client ID or secret." }) });
    open("bearer");
    fill({ "Token or key": "k1" });
    press("Save");
    expect(await screen.findByRole("alert")).toHaveTextContent("Nothing was saved.");
    expect(screen.getByLabelText("Token or key")).toHaveValue("k1");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(changed).not.toHaveBeenCalled();
  });
});

describe("a saved sign-in", () => {
  const show = (status: SignInStatus) => render(<SiteSignIn monitoredTargetId="t1" status={status} onChange={changed} />);
  const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

  it("says what it is, and can be removed", async () => {
    show({ auth_type: "oauth2" });
    expect(screen.getByText("Scans sign in with a saved OAuth2 client.")).toBeInTheDocument();
    press("Remove sign-in");
    await waitFor(() => expect(changed).toHaveBeenCalled());
    expect(sent()).toEqual([{ url: "/api/account/target-auth", method: "DELETE", body: { monitoredTargetId: "t1" } }]);
  });

  it("says when a token runs out, or has", () => {
    const { unmount } = show({ auth_type: "bearer", token_expires_at: inDays(30) });
    expect(screen.getByText(/^Runs out on/)).toBeInTheDocument();
    unmount();
    show({ auth_type: "bearer", token_expires_at: inDays(-1) });
    expect(screen.getByText(/It ran out on .* save a new one/)).toBeInTheDocument();
  });
});
