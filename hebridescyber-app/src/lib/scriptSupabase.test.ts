import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createScriptSupabase } from "./scriptSupabase";

describe("createScriptSupabase", () => {
  let exit: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    exit = vi.spyOn(process, "exit").mockImplementation(((code?: number) => {
      throw new Error(`exit ${code}`);
    }) as never);
    vi.spyOn(console, "error").mockImplementation(() => {});
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("exits 1 before building a client when the URL is missing", () => {
    expect(() => createScriptSupabase({ SUPABASE_SERVICE_ROLE_KEY: "k" })).toThrow("exit 1");
    expect(exit).toHaveBeenCalledWith(1);
    expect(console.error).toHaveBeenCalledWith(expect.stringContaining("SUPABASE_URL"));
  });

  it("exits 1 when the service role key is missing", () => {
    expect(() => createScriptSupabase({ SUPABASE_URL: "https://example-project.supabase.co" })).toThrow("exit 1");
  });

  it("returns a client when both are set", () => {
    const client = createScriptSupabase({ SUPABASE_URL: "https://example-project.supabase.co", SUPABASE_SERVICE_ROLE_KEY: "k" });
    expect(typeof client.from).toBe("function");
    expect(exit).not.toHaveBeenCalled();
  });

  describe("what the script prints from then on", () => {
    const ENV = { SUPABASE_URL: "https://example-project.supabase.co", SUPABASE_SERVICE_ROLE_KEY: "k" };
    const printed = (env: Record<string, string>) => {
      const original = console.error;
      const lines: string[] = [];
      console.error = (...args: unknown[]) => void lines.push(args.join(" "));
      try {
        createScriptSupabase({ ...ENV, ...env });
        console.error("job failed:", new Error("refused for owner@shop.example"));
      } finally {
        console.error = original;
      }
      return lines.join("\n");
    };

    it("names no customer in GitHub Actions, even in a crash", () => {
      expect(printed({ GITHUB_ACTIONS: "true" })).toContain("refused for [email]");
      expect(printed({ GITHUB_ACTIONS: "true" })).not.toContain("shop.example");
    });

    it("is left as it is on a developer's machine", () => {
      expect(printed({})).toContain("owner@shop.example");
    });
  });
});
