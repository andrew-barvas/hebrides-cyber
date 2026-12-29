// @vitest-environment node
import { createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { encryptPush, isPushAddress, pushKeys, sendPush } from "./webPush";

// The worked example in RFC 8291, section 5.
const DEVICE = { p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", auth: "BTBZMqHH6r4Tts7J_aSIgg" };
const SENDER = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
const SALT = "DGv6ra1nlYgDCS1FRnbzlw";
const SEALED = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";

const jwk = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" });
const PUBLIC = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]).toString("base64url");
const ENDPOINT = "https://fcm.googleapis.com/fcm/send/abc";
const post = vi.fn();

beforeEach(() => {
  vi.stubEnv("PUSH_PUBLIC_KEY", PUBLIC);
  vi.stubEnv("PUSH_PRIVATE_KEY", jwk.d!);
  post.mockReset().mockResolvedValue(new Response(null, { status: 201 }));
  vi.stubGlobal("fetch", post);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("push messages", () => {
  it("seals a message exactly as the standard's example does", () => {
    const sealed = encryptPush(DEVICE, "When I grow up, I want to be a watermelon", { privateKey: Buffer.from(SENDER, "base64url"), salt: Buffer.from(SALT, "base64url") });
    expect(sealed.toString("base64url")).toBe(SEALED);
  });

  it("never seals two messages alike", () => {
    expect(encryptPush(DEVICE, "x").equals(encryptPush(DEVICE, "x"))).toBe(false);
  });

  it.each([
    [ENDPOINT, true],
    ["https://updates.push.services.mozilla.com/wpush/v2/abc", true],
    ["https://web.push.apple.com/abc", true],
    ["https://db5p.notify.windows.com/w/?token=abc", true],
    ["http://fcm.googleapis.com/fcm/send/abc", false],
    ["https://fcm.googleapis.com:8443/fcm/send/abc", false],
    ["https://user:pass@fcm.googleapis.com/fcm/send/abc", false],
    ["https://fcm.googleapis.com.example.test/abc", false],
    ["https://storage.googleapis.com/abc", false],
    ["https://169.254.169.254/latest", false],
    ["not an address", false],
  ])("%s: %s", (address, ok) => expect(isPushAddress(address)).toBe(ok));

  it("sends it signed, urgent and unreadable, and follows no redirect", async () => {
    expect(await sendPush({ endpoint: ENDPOINT, ...DEVICE }, { url: "/dashboard/scans/1" })).toBe("sent");
    const [url, init] = post.mock.calls[0];
    expect(url).toBe(ENDPOINT);
    expect(init).toMatchObject({ method: "POST", redirect: "error", headers: { Urgency: "high", "Content-Encoding": "aes128gcm" } });
    expect(Buffer.from(init.body).toString("latin1")).not.toContain("dashboard");
    const [, token, key] = /^vapid t=(\S+), k=(\S+)$/.exec(init.headers.Authorization)!;
    expect(key).toBe(PUBLIC);
    const [head, claims, signature] = token.split(".");
    const publicKey = createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" });
    expect(verify("sha256", Buffer.from(`${head}.${claims}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"))).toBe(true);
    const said = JSON.parse(Buffer.from(claims, "base64url").toString());
    expect(said.aud).toBe("https://fcm.googleapis.com");
    expect(said.exp - Date.now() / 1000).toBeLessThan(24 * 60 * 60);
  });

  it.each([[404, "gone"], [410, "gone"], [429, "failed"], [500, "failed"]])("an answer of %i means %s", async (status, outcome) => {
    post.mockResolvedValue(new Response(null, { status }));
    expect(await sendPush({ endpoint: ENDPOINT, ...DEVICE }, { url: "/dashboard" })).toBe(outcome);
  });

  it("fails without throwing, and without logging the device's address", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    post.mockRejectedValue(new Error(`could not reach ${ENDPOINT}`));
    expect(await sendPush({ endpoint: ENDPOINT, ...DEVICE }, { url: "/dashboard" })).toBe("failed");
    expect(await sendPush({ endpoint: ENDPOINT, p256dh: "short", auth: "x" }, { url: "/dashboard" })).toBe("failed");
    expect(await sendPush({ endpoint: "https://example.test/x", ...DEVICE }, { url: "/dashboard" })).toBe("failed");
    expect(post).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(log.mock.calls)).not.toContain("fcm/send");
  });

  it("is off without both keys, or while the service worker is switched off", () => {
    expect(pushKeys()?.publicKey).toBe(PUBLIC);
    vi.stubEnv("OFFLINE_PAGE_OFF", "true");
    expect(pushKeys()).toBeNull();
    vi.stubEnv("OFFLINE_PAGE_OFF", "");
    vi.stubEnv("PUSH_PRIVATE_KEY", "");
    expect(pushKeys()).toBeNull();
  });
});
