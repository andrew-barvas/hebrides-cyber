import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const db = vi.hoisted(() => ({ post: null as Record<string, unknown> | null, columns: "" }));
vi.mock("@/lib/supabaseClient", () => {
  const query = {
    select: (columns: string) => ((db.columns = columns), query),
    eq: () => query,
    // Only what was asked for, as the database answers.
    maybeSingle: async () => ({ data: db.post && Object.fromEntries(db.columns.split(", ").map((c) => [c, db.post![c] ?? null])) }),
  };
  return { supabase: { from: () => query } };
});

import BlogPostPage from "./page";

const show = async (post: Record<string, unknown>) => {
  db.post = { slug: "cyber-brief-2026-12-31", title: "A brief", body: "Body text", excerpt: "e", published_at: "2026-12-31T07:00:00Z", tags: [], ...post };
  render(await BlogPostPage({ params: Promise.resolve({ slug: "cyber-brief-2026-12-31" }) }));
};

describe("a blog post", () => {
  beforeEach(() => {
    db.post = null;
  });

  it("says how it was made, with a link to more", async () => {
    await show({ made_by: "ai" });
    expect(screen.getByText(/Drafted by AI from the sources it names/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "How we write our posts" })).toHaveAttribute("href", "/how-we-write");
    expect(screen.queryByRole("complementary", { name: "Correction" })).toBeNull();
  });

  it("shows a correction with its date, as plain text", async () => {
    await show({ made_by: "template", correction: "We said <b>2.1</b>; it is 2.2.", corrected_at: "2027-01-02T09:00:00Z" });
    const note = screen.getByRole("complementary", { name: "Correction" });
    expect(note).toHaveTextContent("Corrected on 2 January 2027");
    expect(note).toHaveTextContent("We said <b>2.1</b>; it is 2.2.");
  });

  it("has no label when a person wrote it", async () => {
    await show({ slug: "our-launch" });
    expect(screen.queryByRole("link", { name: "How we write our posts" })).toBeNull();
  });

  it("doesn't say its opening twice, but keeps a summary that differs", async () => {
    await show({ excerpt: "Two breaches were reported.", body: "Two breaches were reported.\n\n## What to do" });
    expect(screen.getAllByText("Two breaches were reported.")).toHaveLength(1);
    await show({ excerpt: "How to spot a fake invoice.", body: "Most look dull." });
    expect(screen.getByText("How to spot a fake invoice.")).toBeInTheDocument();
  });
});
