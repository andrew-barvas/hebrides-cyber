// @vitest-environment node
//
// The planner's registry (src/lib/exploitability/simulation/validatorRegistry.ts) is
// metadata about re-checks that live here. It can't import them, so this test holds it
// to them: each named function exists, each listed check type really is re-checked, and
// never with more requests than the registry says.
import { afterEach, describe, expect, it, vi } from "vitest";
import { VALIDATOR_REGISTRY, validatorFor } from "@/lib/exploitability/simulation/validatorRegistry";
import { PRECONDITION_CATALOGUE } from "@/lib/exploitability/preconditions/catalogue";
import type { Finding } from "./index";
import * as proof from "./proofOfExploit";

/** What each check really stores (proofWiring.test.ts). A type not listed stores nothing a re-check could use. */
const METADATA: Record<string, Finding["metadata"]> = {
  "business-logic.open-redirect": { url: "/go", parameter: "next" },
  "exposure.exposed-file": { path: "/x" },
};

async function requestsFor(checkId: string): Promise<number> {
  const send = vi.fn(async () => new Response("ok", { status: 200 }));
  vi.stubGlobal("fetch", send);
  await proof.enrichWithProofOfExploit("https://a.test", [{ severity: "medium", title: "t", detail: "d", checkId: `${checkId}:key`, metadata: METADATA[checkId] } as Finding]);
  return send.mock.calls.length;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("validator registry", () => {
  it("names functions that exist", () => {
    for (const v of VALIDATOR_REGISTRY) expect(typeof (proof as Record<string, unknown>)[v.implementedBy]).toBe("function");
  });

  it.each(VALIDATOR_REGISTRY.flatMap((v) => v.appliesTo.map((checkId) => [checkId, v.maxRequestsPerFinding] as const)))("%s is re-checked, with at most %i request(s)", async (checkId, max) => {
    const sent = await requestsFor(checkId);
    expect(sent).toBeGreaterThan(0);
    expect(sent).toBeLessThanOrEqual(max);
  });

  it("misses no rated check type that a scan would re-check", async () => {
    for (const checkId of Object.keys(PRECONDITION_CATALOGUE)) {
      expect({ checkId, rechecked: (await requestsFor(checkId)) > 0 }).toEqual({ checkId, rechecked: validatorFor(checkId) !== null });
    }
  });
});
