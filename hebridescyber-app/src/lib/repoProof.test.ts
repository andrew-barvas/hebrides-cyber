import { describe, expect, it, vi } from "vitest";
import { checkRepoProof, repoProofLine } from "./repoProof";

const answer = (status: number, body = "") => vi.fn(async () => new Response(body, { status })) as unknown as typeof fetch;

describe("checkRepoProof", () => {
  it("accepts only a file naming this account", async () => {
    expect(await checkRepoProof("acme/site", "owner-1", "t", answer(200, `# Hebrides Cyber\r\n${repoProofLine("owner-1")}\r\n`))).toBe("ok");
    expect(await checkRepoProof("acme/site", "owner-2", "t", answer(200, repoProofLine("owner-1")))).toBe("missing");
    expect(await checkRepoProof("acme/site", "owner-1", "t", answer(200, `not ${repoProofLine("owner-1")}`))).toBe("missing");
    expect(await checkRepoProof("acme/site", "owner-1", "t", answer(404))).toBe("missing");
  });

  it("never reads a failed lookup as proof", async () => {
    expect(await checkRepoProof("acme/site", "owner-1", "t", answer(500))).toBe("error");
    expect(await checkRepoProof("acme/site", "owner-1", "t", vi.fn().mockRejectedValue(new Error("offline")))).toBe("error");
  });
});
