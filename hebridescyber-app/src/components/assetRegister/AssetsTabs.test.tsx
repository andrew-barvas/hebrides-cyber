import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";

const state = vi.hoisted(() => ({ pathname: "/dashboard/assets" }));
vi.mock("next/navigation", () => ({ usePathname: () => state.pathname }));

import AssetsTabs from "./AssetsTabs";

beforeEach(() => {
  state.pathname = "/dashboard/assets";
});

describe("AssetsTabs", () => {
  it("marks the sites view current on the Assets page", () => {
    render(<AssetsTabs register />);
    expect(screen.getByRole("link", { name: "Sites and discovery" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Register" })).not.toHaveAttribute("aria-current");
  });

  it("marks the changes view current, and leaves the register out while it's off", () => {
    state.pathname = "/dashboard/assets/changes";
    render(<AssetsTabs register={false} />);
    expect(screen.getByRole("link", { name: "Changes" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("link", { name: "Register" })).not.toBeInTheDocument();
  });

  it("marks the register current on the register and its detail pages", () => {
    state.pathname = "/dashboard/assets/register/abc";
    render(<AssetsTabs register />);
    expect(screen.getByRole("link", { name: "Register" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("navigation", { name: "Assets views" })).toBeInTheDocument();
  });
});
