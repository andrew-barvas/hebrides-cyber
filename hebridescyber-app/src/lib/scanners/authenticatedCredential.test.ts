import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readSavedLogin, type SavedLoginRow } from "./siteLogin";
import { sealSecrets } from "../credentialEncryption";

const TEST_KEY = Buffer.alloc(32, 7).toString("base64");

const cookieRow: SavedLoginRow = { auth_type: "cookie", cookie_value: "session=PLAIN", basic_username: null, basic_password: null };
const basicRow: SavedLoginRow = { auth_type: "basic", cookie_value: null, basic_username: "svc", basic_password: "pw-PLAIN" };

describe("a saved cookie or password", () => {
  const original = process.env.CREDENTIALS_ENC_KEY;
  beforeEach(() => {
    process.env.CREDENTIALS_ENC_KEY = TEST_KEY;
  });
  afterEach(() => {
    if (original === undefined) delete process.env.CREDENTIALS_ENC_KEY;
    else process.env.CREDENTIALS_ENC_KEY = original;
  });

  it("decrypts a stored cookie and Basic Auth password", () => {
    expect(readSavedLogin(sealSecrets(cookieRow, ["cookie_value"]))).toEqual({ type: "cookie", cookieValue: "session=PLAIN" });
    expect(readSavedLogin(sealSecrets(basicRow, ["basic_password"]))).toEqual({ type: "basic", username: "svc", password: "pw-PLAIN" });
  });

  it("still uses a legacy plaintext credential that hasn't been re-saved", () => {
    expect(readSavedLogin(cookieRow)).toEqual({ type: "cookie", cookieValue: "session=PLAIN" });
    expect(readSavedLogin(basicRow)).toEqual({ type: "basic", username: "svc", password: "pw-PLAIN" });
  });

  it("is unreadable when the key is missing or rotated, never ciphertext", () => {
    const sealed = sealSecrets(cookieRow, ["cookie_value"]);
    delete process.env.CREDENTIALS_ENC_KEY;
    expect(readSavedLogin(sealed)).toEqual({ type: "unreadable" });
    process.env.CREDENTIALS_ENC_KEY = Buffer.alloc(32, 9).toString("base64");
    expect(readSavedLogin(sealed)).toEqual({ type: "unreadable" });
  });

  it("is unreadable when half of it is missing, so the scan says so instead of passing for signed out", () => {
    expect(readSavedLogin({ ...cookieRow, cookie_value: null })).toEqual({ type: "unreadable" });
    expect(readSavedLogin({ ...basicRow, basic_username: null })).toEqual({ type: "unreadable" });
  });
});
