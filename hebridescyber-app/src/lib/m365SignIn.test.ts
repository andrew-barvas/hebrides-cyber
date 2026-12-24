import { describe, expect, it, vi } from "vitest";
import { createGraphClient, isTenantAdministrator, redeemSignInCode } from "./m365Graph";

const TENANT = "22222222-2222-2222-2222-222222222222";
const USER = "55555555-5555-5555-5555-555555555555";
const CONFIG = { clientId: "app", clientSecret: "secret" };
const claims = { tid: TENANT, aud: "app", nonce: "n", oid: USER, exp: Math.floor(Date.now() / 1000) + 600 };
const answer = (body: unknown, status = 200) => vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;
const token = (c: Record<string, unknown>) => ({ id_token: `h.${Buffer.from(JSON.stringify(c)).toString("base64url")}.s` });
const redeem = (f: typeof fetch) => redeemSignInCode(TENANT, "code", "https://www.example.test/cb", "n", CONFIG, f);

describe("redeemSignInCode", () => {
  it("names the person who signed in", async () => {
    expect(await redeem(answer(token(claims)))).toEqual({ ok: true, userId: USER });
  });

  it.each([
    ["another tenant", { tid: "33333333-3333-3333-3333-333333333333" }],
    ["another app", { aud: "other" }],
    ["another sign-in", { nonce: "x" }],
    ["an expired token", { exp: 1 }],
    ["no person", { oid: undefined }],
  ])("refuses %s", async (_label, change) => {
    expect(await redeem(answer(token({ ...claims, ...change })))).toEqual({ ok: false });
  });

  it("refuses when Microsoft does, or answers nonsense", async () => {
    expect(await redeem(answer({ error: "invalid_grant" }, 400))).toEqual({ ok: false });
    expect(await redeem(answer({}))).toEqual({ ok: false });
  });
});

describe("isTenantAdministrator", () => {
  const ask = (body: unknown, status = 200) => isTenantAdministrator(createGraphClient("t", answer(body, status)), USER);
  it("needs one of the consenting roles, and treats a failed lookup as an error", async () => {
    expect(await ask({ value: [{ roleTemplateId: "62e90394-69f5-4237-9190-012177145e10" }] })).toEqual({ ok: true, body: true });
    expect(await ask({ value: [{ roleTemplateId: "f2ef992c-3afb-46b9-b7cf-a126ee74c451" }] })).toEqual({ ok: true, body: false });
    expect(await ask({ value: [] })).toEqual({ ok: true, body: false });
    expect(await ask({}, 403)).toMatchObject({ ok: false });
  });
});
