import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";

const answer = vi.hoisted(() => ({ value: { data: null as unknown, error: null as { message: string } | null } }));
vi.mock("@/lib/auth", () => ({ getSession: async () => null }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { from: () => ({ select: () => ({ in: async () => answer.value }) }) } }));

import OncallIntegrationConfig from "./OncallIntegrationConfig";

describe("OncallIntegrationConfig", () => {
  it("lists what is connected", async () => {
    answer.value = { data: [{ provider: "opsgenie", region: "eu", created_at: "2026-12-01" }], error: null };
    render(<OncallIntegrationConfig />);
    expect(await screen.findByText(/EU region/)).toBeInTheDocument();
  });

  it("says when the connections couldn't be loaded", async () => {
    answer.value = { data: null, error: { message: "timeout" } };
    render(<OncallIntegrationConfig />);
    expect(await screen.findByText(/couldn't load your on-call connections/)).toBeInTheDocument();
  });
});
