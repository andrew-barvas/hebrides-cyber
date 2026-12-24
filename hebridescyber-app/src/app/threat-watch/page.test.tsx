import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";

const nav = vi.hoisted(() => ({ on: true }));
vi.mock("next/navigation", () => ({
  notFound: () => {
    throw new Error("NOT_FOUND");
  },
}));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/threatWatch/advisoryNav", () => ({ showAdvisoryLinks: () => Promise.resolve(nav.on) }));

import ThreatWatchPage from "./page";

afterEach(() => {
  vi.unstubAllEnvs();
  nav.on = true;
});

describe("/threat-watch", () => {
  it("404s while Threat Watch is off", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    await expect(ThreatWatchPage()).rejects.toThrow("NOT_FOUND");
  });

  it("links to the advisories only while they are public", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    const { unmount } = render(await ThreatWatchPage());
    expect(screen.getByRole("link", { name: "Read current advisories" })).toHaveAttribute("href", "/threats");
    unmount();
    nav.on = false;
    render(await ThreatWatchPage());
    expect(screen.queryByRole("link", { name: "Read current advisories" })).not.toBeInTheDocument();
  });

  it("never links to unlaunched Exploit", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    const { container } = render(await ThreatWatchPage());
    expect(container.querySelector('a[href*="/exploit"]')).toBeNull();
  });
});
