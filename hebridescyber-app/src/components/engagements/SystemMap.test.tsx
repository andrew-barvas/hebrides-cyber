import { afterEach, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import type { SystemMap as Map } from "@/lib/engagementSystemMap";
import { SystemMap } from "./SystemMap";

afterEach(() => vi.unstubAllGlobals());
const empty: Map = { groups: [], alone: [], behind: [], unknown: [], truncated: false };
function show(answer: object | null, asTeam = false) {
  const fetchMock = vi.fn(async () => ({ ok: answer !== null, json: async () => answer }));
  vi.stubGlobal("fetch", fetchMock);
  return { ...render(<SystemMap engagementId="e1" accessToken="t" asTeam={asTeam} />), fetchMock };
}
const GROUP = { addresses: ["192.0.2.1"], certificate: true, unsure: false, systems: [{ host: "old.test", place: "left_out" as const }, { host: "shop.test", place: "in" as const }] };

it("names each system in a group, what it is in this test, and what that could mean", async () => {
  const { fetchMock } = show({ map: { ...empty, groups: [GROUP] } });
  const list = within(await screen.findByRole("list", { name: "Probably the same server, and the same certificate" }));
  expect(list.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["old.testLeft out on purpose", "shop.testBeing tested"]);
  expect(screen.getByText(/might reach the ones that are\. Send us a message/)).toBeInTheDocument();
  expect(screen.getByText(/same private key/)).toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledWith("/api/engagements/e1/system-map", { headers: { Authorization: "Bearer t" } });
});

it("tells our team to check with the customer, and doesn't warn when all are tested", async () => {
  const { unmount } = show({ map: { ...empty, groups: [GROUP] } }, true);
  expect(await screen.findByText(/Check the customer knows/)).toBeInTheDocument();
  unmount();
  show({ map: { ...empty, groups: [{ ...GROUP, certificate: false, systems: [{ host: "a.test", place: "in" }, { host: "b.test", place: "in" }] }] } });
  expect(await screen.findByText("Probably the same server")).toBeInTheDocument();
  expect(screen.queryByText(/might reach/)).not.toBeInTheDocument();
});

it("is careful when it isn't sure, and shortens a long list", async () => {
  const systems = Array.from({ length: 15 }, (_, i) => ({ host: `h${i}.test`, place: "in" as const }));
  show({ map: { ...empty, groups: [{ addresses: ["192.0.2.1"], certificate: false, unsure: true, systems }], truncated: true } });
  expect(await screen.findByText("Possibly the same server")).toBeInTheDocument();
  expect(screen.getByText(/may be on separate servers/)).toBeInTheDocument();
  expect(screen.getByText("And 3 more.")).toBeInTheDocument();
  expect(screen.getByText(/some links may be missing/)).toBeInTheDocument();
});

it("always says what it couldn't see", async () => {
  show({ map: { ...empty, alone: ["a.test"], behind: [{ host: "b.test", network: "Cloudflare" }], unknown: ["c.test"] } });
  expect(await screen.findByText(/Nothing shared that we can see/)).toBeInTheDocument();
  expect(screen.getByText(/is behind Cloudflare, which hides its real server/)).toBeInTheDocument();
  expect(screen.getByText(/We hold no address for it/)).toBeInTheDocument();
});

it("says when it couldn't be loaded, and shows nothing with no systems", async () => {
  const { unmount } = show(null);
  expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  unmount();
  const { container, fetchMock } = show({ map: empty });
  await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});
