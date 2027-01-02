import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { NeverVisitConfig } from "./NeverVisitConfig";

vi.mock("@/lib/auth", () => ({ getSession: vi.fn().mockResolvedValue({ access_token: "tok" }) }));

const fetchMock = vi.fn();
const onChange = vi.fn();
const show = (paths: string[]) => render(<NeverVisitConfig targetUrl="https://shop.test/" paths={paths} onChange={onChange} />);
const type = (text: string) => fireEvent.change(screen.getByLabelText("Pages never to visit, one per line"), { target: { value: text } });
const save = () => fireEvent.click(screen.getByRole("button", { name: "Save list" }));

beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue({ ok: true, status: 200, json: async () => ({ ok: true }) });
  onChange.mockReset().mockResolvedValue(undefined);
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("NeverVisitConfig", () => {
  it.each([[[], "None"], [["/admin"], "/admin"], [["/admin", "/pay"], "2 entries"]])("sums up %j", (paths, said) => {
    show(paths as string[]);
    expect(screen.getByRole("button")).toHaveTextContent(said as string);
  });

  it("saves one entry a line, and says which checks the list costs", async () => {
    show(["/admin"]);
    fireEvent.click(screen.getByRole("button"));
    expect(screen.getByText(/Known-flaw templates and two link finders/)).toBeInTheDocument();
    type("/admin\n\nbasket/*/remove\n");
    save();
    await waitFor(() => expect(onChange).toHaveBeenCalled());
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ targetUrl: "https://shop.test/", paths: ["/admin", "/basket/*/remove"] });
  });

  it("explains an entry that can't be used, and sends nothing", () => {
    show([]);
    fireEvent.click(screen.getByRole("button"));
    type("/*");
    save();
    expect(screen.getByRole("alert")).toHaveTextContent("whole site");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("stays open and says so when it couldn't save", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 500, json: async () => ({ error: "x" }) });
    show(["/admin"]);
    fireEvent.click(screen.getByRole("button"));
    save();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save");
    expect(onChange).not.toHaveBeenCalled();
  });
});
