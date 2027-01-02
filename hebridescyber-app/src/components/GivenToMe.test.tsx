import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import GivenToMe from "./GivenToMe";

const ONE = { id: "f1", severity: "high", title: "Orders can be read", host: "app.example", meaning: "Anyone can read them", fix: "Check the owner", state: "assigned", dueOn: "2027-02-01", account: "owner@example.test", canUpdate: true };
let findings: unknown[] | null;
let save: { ok: boolean; error?: string };
const sent: unknown[] = [];
beforeEach(() => {
  findings = [ONE];
  save = { ok: true };
  sent.length = 0;
  vi.stubGlobal("fetch", async (_url: string, init?: RequestInit) => {
    if (init?.method === "PATCH") {
      sent.push(JSON.parse(String(init.body)));
      return { ok: save.ok, json: async () => ({ error: save.error }) };
    }
    return { ok: findings !== null, json: async () => ({ findings }) };
  });
});
afterEach(() => vi.unstubAllGlobals());

it("shows what it means, how to fix it and when by, and sends how far they are", async () => {
  render(<GivenToMe token="t" />);
  expect(await screen.findByRole("heading", { name: "Orders can be read" })).toBeInTheDocument();
  expect(screen.getByText("Anyone can read them")).toBeInTheDocument();
  expect(screen.getByText("Check the owner")).toBeInTheDocument();
  expect(screen.getByText(/Due 1 February 2027/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Where it stands"), { target: { value: "fixed" } });
  await waitFor(() => expect(sent).toEqual([{ id: "f1", status: "fixed" }]));
  await waitFor(() => expect(screen.getByLabelText("Where it stands")).toBeEnabled());
});

it("says why a change wasn't saved", async () => {
  save = { ok: false, error: "You don't have that finding any more." };
  render(<GivenToMe token="t" />);
  fireEvent.change(await screen.findByLabelText("Where it stands"), { target: { value: "fixed" } });
  expect(await screen.findByText(/You don't have that finding any more/)).toBeInTheDocument();
});

it("gives a read-only role nothing to change", async () => {
  findings = [{ ...ONE, canUpdate: false }];
  render(<GivenToMe token="t" />);
  expect(await screen.findByText(/Your role on that team is read-only/)).toBeInTheDocument();
  expect(screen.queryByLabelText("Where it stands")).toBeNull();
});

it("shows nothing when there is nothing, and says so when it couldn't look", async () => {
  findings = [];
  const { container, unmount } = render(<GivenToMe token="t" />);
  await waitFor(() => expect(container).toBeEmptyDOMElement());
  unmount();
  findings = null;
  render(<GivenToMe token="t" />);
  expect(await screen.findByText(/couldn't check whether another account/)).toBeInTheDocument();
});
