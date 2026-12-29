import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import BrandingSection from "./BrandingSection";

const calls: { method: string; body?: unknown }[] = [];
let picture: () => Response;
let answer: () => Response;

beforeEach(() => {
  calls.length = 0;
  picture = () => new Response("png", { headers: { "Content-Type": "image/png" } });
  answer = () => Response.json({ brand_logo_url: "https://files.test/new.png", brand_name: "Harbour IT" });
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:logo", revokeObjectURL: () => {} }));
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    if (method === "GET") return picture();
    calls.push({ method, ...(init.body ? { body: JSON.parse(init.body as string) } : {}) });
    return answer();
  });
});
afterEach(() => vi.unstubAllGlobals());

const show = (logo: string | null = "https://files.test/a.png") => render(<BrandingSection token="t" initialLogoUrl={logo} initialBrandName="Harbour IT" />);
const choose = (file: File) => fireEvent.change(screen.getByLabelText("Logo"), { target: { files: [file] } });

describe("BrandingSection", () => {
  it("shows the saved logo, loaded through our own API", async () => {
    show();
    expect(await screen.findByRole("img", { name: "Your logo" })).toHaveAttribute("src", "blob:logo");
  });

  it("says when a logo saved before can't be put on reports", async () => {
    picture = () => Response.json({ error: "This logo isn't a PNG or JPG, so reports leave it out." }, { status: 415 });
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent("reports leave it out");
  });

  it("refuses an SVG before sending anything", async () => {
    show(null);
    choose(new File(["x"], "logo.svg", { type: "image/svg+xml" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("PNG or JPG");
    expect(calls).toEqual([]);
  });

  it("saves a chosen logo, then removes it", async () => {
    show(null);
    choose(new File(["png"], "logo.png", { type: "image/png" }));
    fireEvent.click(await screen.findByRole("button", { name: "Remove logo" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Remove logo" })).toBeNull());
    expect(calls).toEqual([{ method: "POST", body: { dataUrl: "data:image/png;base64,cG5n" } }, { method: "DELETE" }]);
  });

  it("keeps the old logo and says why when a change isn't saved", async () => {
    answer = () => Response.json({ error: "Couldn't save the logo. Try again." }, { status: 500 });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Remove logo" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save the logo");
    expect(screen.getByRole("button", { name: "Remove logo" })).toBeInTheDocument();
  });

  it("saves the name", async () => {
    show();
    fireEvent.change(screen.getByLabelText("Name on reports"), { target: { value: "Acme" } });
    fireEvent.click(screen.getByRole("button", { name: "Save name" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Name saved");
    expect(calls).toEqual([{ method: "POST", body: { brandName: "Acme" } }]);
  });
});
