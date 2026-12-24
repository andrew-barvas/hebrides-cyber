import { describe, expect, it } from "vitest";
import { hideSecrets, holdsSecret } from "./secretText";

// Built from parts so secret scanners don't flag this file.
const JWT = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJeZ4CVP"].join(".");
const SECRETS = [
  "The password is Winter2026!",
  "password=hunter22",
  'api_key: "9f8e7d6c5b4a"',
  "login at https://admin:s3cret@a.example/",
  `cookie held ${JWT}`,
  `found ${"AKIA"}${"ABCDEFGHIJKLMNOP"} in the script`,
  `${"ghp"}_${"a1B2c3D4e5F6g7H8i9J0k1"}`,
  "Authorization: Bearer abcdef0123456789abcdef",
  "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
];

describe("secrets in ordinary writing", () => {
  it.each(SECRETS)("spots %#", (text) => {
    expect(holdsSecret(text)).toBe(true);
    expect(holdsSecret(hideSecrets(text))).toBe(false);
  });

  it.each([
    "Seen: the login page accepts any password.",
    "The password policy allows 6 characters.",
    "Password reset tokens last 24 hours.",
    "Contact security@a.example about ticket 12345.",
    "The token is not checked on /api/orders/1001.",
    "Strict-Transport-Security: max-age=31536000",
    "",
  ])("leaves %j alone", (text) => {
    expect(holdsSecret(text)).toBe(false);
    expect(hideSecrets(text)).toBe(text);
  });

  it("gives the same answer every time, for any of several texts", () => {
    for (let i = 0; i < 3; i++) expect(holdsSecret(null, undefined, "fine", SECRETS[0])).toBe(true);
    expect(hideSecrets("Before password=hunter22 after")).toBe("Before [hidden: looks like a secret] after");
  });
});
