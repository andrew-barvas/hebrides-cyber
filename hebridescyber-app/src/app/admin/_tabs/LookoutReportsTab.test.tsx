import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", () => ({ apiFetch }));
vi.mock("./LookoutReportsDue", () => ({ LookoutReportsDue: () => null }));

import LookoutReportsTab from "./LookoutReportsTab";

const item = (id: string, check_id: string, title: string, included: boolean, priority: number) => ({ id, host: "a.test", check_id, severity: "high", title, included, priority, analyst_note: "", business_impact: "", fix_owner: "customer" });
const FINDING = item("i1", "tls.expiry", "Certificate expires", true, 1);
const THREAT = item("i2", "threat:x1", "Leaky Box: Possibly exposed", false, 2);
let items = [FINDING, THREAT];
let threats: unknown = null;
let contacts: unknown = undefined;
let sign_off: object;

beforeEach(() => {
  items = [FINDING, THREAT];
  threats = null;
  contacts = undefined;
  sign_off = { required: false, blocked: null };
  apiFetch.mockReset().mockImplementation(async (_url: string, _token: string, init?: { method?: string }) => {
    if (init?.method === "PATCH") return { notice: { owner: true, contacts: { sent: 2, failed: 1 } } };
    if (init?.method === "POST") return { report: { id: "r1" }, items: items.length, threats };
    if (_url.endsWith("/r1")) return { report: { id: "r1", period_start: "a", period_end: "b", status: "draft", summary: "" }, items, sign_off, contacts };
    return { reports: [] };
  });
});

async function draft() {
  render(<LookoutReportsTab token="t" />);
  fireEvent.change(screen.getByLabelText("Customer email or user id"), { target: { value: "a@b.test" } });
  fireEvent.click(screen.getByRole("button", { name: "New draft report" }));
  await screen.findByRole("heading", { name: /Report a to b/ });
}

it("offers threats apart from the findings, unticked, and saves the ones the analyst ticks", async () => {
  await draft();
  const section = screen.getByRole("region", { name: "Major threats still open" });
  expect(within(section).getByText("Leaky Box: Possibly exposed")).toBeInTheDocument();
  expect(within(section).queryByText("Certificate expires")).toBeNull();
  const tick = within(section).getByRole("checkbox");
  expect(tick).not.toBeChecked();
  fireEvent.click(tick);
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(apiFetch.mock.calls.some(([, , init]) => init?.method === "PATCH")).toBe(true));
  const patch = apiFetch.mock.calls.find(([, , init]) => init?.method === "PATCH")!;
  expect(JSON.parse(patch[2].body).items).toMatchObject([{ id: "i1", included: true }, { id: "i2", included: true }]);
});

it("says when the two-person check is off, and not when it is on", async () => {
  await draft();
  expect(screen.getByText(/two-person check is off, so whoever writes this report can also publish it/)).toBeInTheDocument();
  sign_off = { required: true, blocked: null };
  fireEvent.click(screen.getByRole("button", { name: "New draft report" }));
  await waitFor(() => expect(screen.queryByText(/two-person check is off/)).toBeNull());
});

it("has no threat section when none were offered", async () => {
  items = [FINDING];
  await draft();
  expect(screen.queryByRole("region", { name: "Major threats still open" })).toBeNull();
});

it("says when Threat Watch couldn't be read, or offered only some", async () => {
  threats = { ok: false };
  await draft();
  expect(await screen.findByText(/couldn't read Threat Watch/)).toBeInTheDocument();
  threats = { ok: true, open: 30, offered: 20 };
  fireEvent.click(screen.getByRole("button", { name: "New draft report" }));
  expect(await screen.findByText(/30 Threat Watch flags are still open.*20 most urgent/)).toBeInTheDocument();
});

it("shows who the customer asked us to contact, the call list first", async () => {
  contacts = [
    { id: "c1", name: "Ann", role: "", email: "ann@b.test", phone: null, gets_reports: true, urgent_order: null },
    { id: "c2", name: "Bob", role: "Director", email: null, phone: "01851 700000", gets_reports: false, urgent_order: 1 },
  ];
  await draft();
  const rows = within(screen.getByRole("region", { name: "Who to contact" })).getAllByRole("listitem");
  expect(rows[0]).toHaveTextContent("Ring 1stBob, Director01851 700000");
  expect(rows[1]).toHaveTextContent("Not on the call listAnnann@b.testEmailed when a report is published");
});

it("tells an unread contact list from an empty one", async () => {
  contacts = null;
  await draft();
  expect(screen.getByText(/contacts couldn't be read/)).toBeInTheDocument();
  contacts = [];
  fireEvent.click(screen.getByRole("button", { name: "New draft report" }));
  expect(await screen.findByText(/hasn't listed anyone/)).toBeInTheDocument();
});

it("says who was emailed once the report is published", async () => {
  await draft();
  fireEvent.click(screen.getByRole("button", { name: "Save and publish" }));
  expect(await screen.findByText("Published. The customer can now read it. We emailed the account owner. We emailed 2 contacts. 1 contact couldn't be emailed.")).toBeInTheDocument();
});
