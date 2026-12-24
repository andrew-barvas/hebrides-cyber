import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";

const { answers } = vi.hoisted(() => ({ answers: {} as Record<string, { data: unknown[] | null; error: unknown }> }));
vi.mock("@/lib/supabaseClient", () => {
  const from = vi.fn((table: string) => {
    const q = { select: () => q, not: () => q, eq: () => q, limit: async () => answers[table] };
    return q;
  });
  return { supabase: { from } };
});
import { supabase } from "@/lib/supabaseClient";
import { LookoutSetup } from "./LookoutSetup";

const yes = { data: [{ id: "1" }], error: null };
const no = { data: [], error: null };

describe("LookoutSetup", () => {
  beforeEach(() => {
    Object.assign(answers, { verifications: yes, scans: no, kit_items: no });
  });

  it("ticks what's done and links to what's left", async () => {
    render(<LookoutSetup />);
    expect(await screen.findByText(/2 steps left/)).toBeInTheDocument();
    expect(screen.getByText("Prove you own your domain")).toHaveTextContent("(done)");
    expect(screen.queryByRole("link", { name: "Verify a domain" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Add office kit" })).toHaveAttribute("href", "/dashboard/cyber-essentials/kit");
  });

  it("says when a step couldn't be checked, not that it's undone", async () => {
    answers.kit_items = { data: null, error: { message: "down" } };
    render(<LookoutSetup />);
    expect(await screen.findByText("We couldn't check this just now.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Add office kit" })).not.toBeInTheDocument();
  });

  it("goes away once everything is done", async () => {
    Object.assign(answers, { scans: yes, kit_items: yes });
    const { container } = render(<LookoutSetup />);
    await waitFor(() => expect(supabase.from).toHaveBeenCalledWith("kit_items"));
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
