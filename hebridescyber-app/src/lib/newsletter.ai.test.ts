// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateDailyBlogPost } from "./newsletter";

const query: Record<string, unknown> = { then: (resolve: (v: unknown) => unknown) => resolve({ data: [] }) };
for (const m of ["select", "gt", "gte", "lte", "lt", "eq", "order", "limit"]) query[m] = () => query;
const supabase = { from: () => query } as never;

describe("a brief the AI drafts", () => {
  let content = "";
  const sent: string[] = [];

  beforeEach(() => {
    sent.length = 0;
    vi.stubEnv("NVD_PAUSE_MS", "0");
    for (const name of ["AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_KEY", "AZURE_OPENAI_DEPLOYMENT"]) vi.stubEnv(name, "https://ai.example.test");
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        if (!String(url).startsWith("https://ai.example.test/")) throw new Error("offline");
        sent.push(String(init?.body));
        return { ok: true, json: async () => ({ choices: [{ finish_reason: "stop", message: { content } }] }) };
      })
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("is marked as the AI's, so a person approves it, and its sources go in as information", async () => {
    content = "A quiet day. Check your updates.";
    const post = await generateDailyBlogPost(supabase, { date: "2026-12-19" });
    expect(post).toMatchObject({ aiWritten: true, body: expect.stringContaining("A quiet day.") });
    const [system, user] = JSON.parse(sent[0]).messages as Array<{ content: string }>;
    expect(system.content).not.toContain("Sites scanned");
    expect(user.content).toMatch(/<outside_information>[^]*Sites scanned: 0[^]*<\/outside_information>$/);
  });

  it("is dropped for our own template when it names a CVE we didn't give it", async () => {
    content = "Patch CVE-2026-99999 now.";
    const post = await generateDailyBlogPost(supabase, { date: "2026-12-19" });
    expect(post.aiWritten).toBe(false);
    expect(post.body).not.toContain("CVE-2026-99999");
  });
});
