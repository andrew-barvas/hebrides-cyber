// How a scan signs in to a customer's site: a saved session cookie, a username
// and password (Basic), an access token or API key sent in a header, or OAuth2
// client credentials, which are swapped for a token at the start of each scan.
//
// A sign-in that was saved but can't be used is "failed", with the reason. It is
// never "none": that would scan the site signed out and call the result clean.
//
// No secret, and nothing a token service says, is put in a note: notes are
// stored with the scan and shown in reports.
import { revealSecrets } from "../credentialEncryption";
import { publicFetch } from "../publicNetwork";

export type AuthCredential =
  | { type: "cookie"; cookieValue: string }
  | { type: "basic"; username: string; password: string }
  /** `value` is the whole header, "Bearer " included. */
  | { type: "header"; name: string; value: string };

export type OAuthClient = {
  type: "oauth2";
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  scope: string | null;
  audience: string | null;
  /** Where the client's details go: the Authorization header, or the form. */
  clientAuth: "basic" | "body";
};

export type SavedLogin = AuthCredential | OAuthClient | { type: "unreadable" };

export type SiteLogin = { state: "none" } | { state: "ready"; credential: AuthCredential } | { state: "failed"; note: string };

/** A target_auth_credentials row, as stored. Older rows, and databases before migration 188, lack the later columns. */
export type SavedLoginRow = Partial<
  Record<
    | "auth_type"
    | "cookie_value"
    | "basic_username"
    | "basic_password"
    | "token_value"
    | "header_name"
    | "oauth_token_url"
    | "oauth_client_id"
    | "oauth_client_secret"
    | "oauth_scope"
    | "oauth_audience"
    | "oauth_client_auth",
    string | null
  >
>;

/** Every column that holds part of a sign-in, emptied: saving another kind must leave no old secret behind. */
export const NO_SIGN_IN = {
  cookie_value: null,
  basic_username: null,
  basic_password: null,
  totp_secret: null,
  token_value: null,
  header_name: null,
  token_expires_at: null,
  oauth_token_url: null,
  oauth_client_id: null,
  oauth_client_secret: null,
  oauth_scope: null,
  oauth_audience: null,
  oauth_client_auth: null,
};

const TOKEN_TIMEOUT_MS = 10_000;
const MAX_TOKEN_REPLY = 100_000;

export function credentialHeaders(credential: AuthCredential): Record<string, string> {
  if (credential.type === "cookie") return { Cookie: credential.cookieValue };
  if (credential.type === "header") return { [credential.name]: credential.value };
  return { Authorization: `Basic ${Buffer.from(`${credential.username}:${credential.password}`).toString("base64")}` };
}

// Headers that steer the connection, or that another kind of sign-in owns.
const RESERVED_HEADERS = new Set(["host", "cookie", "content-length", "content-type", "transfer-encoding", "connection", "upgrade", "expect", "te", "trailer", "keep-alive", "proxy-authorization", "proxy-connection", "origin", "referer", "user-agent"]);

/** Why a key can't be sent in this header, or null when it can. */
export function headerNameProblem(name: string): string | null {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name)) return "A header name can only have letters, numbers, hyphens and underscores.";
  if (RESERVED_HEADERS.has(name.toLowerCase())) return `A key can't be sent in the ${name} header.`;
  return null;
}

/** Visible characters only: anything else could end the header early. */
export const isHeaderSafe = (value: string): boolean => /^[\x21-\x7e]+$/.test(value);

export function readSavedLogin(row: SavedLoginRow | null): SavedLogin | null {
  if (!row) return null;
  const open = revealSecrets(row, ["cookie_value", "basic_password", "token_value", "oauth_client_secret"]);
  if (open?.auth_type === "cookie" && open.cookie_value) return { type: "cookie", cookieValue: open.cookie_value };
  if (open?.auth_type === "basic" && open.basic_username && open.basic_password) return { type: "basic", username: open.basic_username, password: open.basic_password };
  if (open?.auth_type === "bearer" && open.token_value) {
    return open.header_name ? { type: "header", name: open.header_name, value: open.token_value } : { type: "header", name: "Authorization", value: `Bearer ${open.token_value}` };
  }
  if (open?.auth_type === "oauth2" && open.oauth_token_url && open.oauth_client_id && open.oauth_client_secret) {
    return {
      type: "oauth2",
      tokenUrl: open.oauth_token_url,
      clientId: open.oauth_client_id,
      clientSecret: open.oauth_client_secret,
      scope: open.oauth_scope ?? null,
      audience: open.oauth_audience ?? null,
      clientAuth: open.oauth_client_auth === "body" ? "body" : "basic",
    };
  }
  return { type: "unreadable" };
}

/** When a token says it ends. Null for one that doesn't say, which is most API keys. */
export function tokenExpiry(token: string): Date | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const exp = (JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { exp?: unknown } | null)?.exp;
    if (typeof exp !== "number") return null;
    const ends = new Date(exp * 1000);
    return Number.isNaN(ends.getTime()) ? null : ends;
  } catch {
    return null;
  }
}

const REFUSALS: Record<string, string> = {
  invalid_client: "The token service didn't accept the client ID or secret.",
  invalid_scope: "The token service didn't accept the scope.",
  unauthorized_client: "This client isn't allowed to use client credentials.",
  unsupported_grant_type: "The token service doesn't offer client credentials.",
};

function parsed(text: string): { access_token?: unknown; token_type?: unknown; error?: unknown } | null {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** One request to the customer's token service. `problem` is a sentence of ours, never theirs. */
export async function requestToken(client: OAuthClient): Promise<{ ok: true; token: string } | { ok: false; problem: string }> {
  const no = (problem: string) => ({ ok: false as const, problem });
  if (!URL.canParse(client.tokenUrl) || new URL(client.tokenUrl).protocol !== "https:") return no("The token address has to start with https://.");

  const form = new URLSearchParams({ grant_type: "client_credentials" });
  if (client.scope) form.set("scope", client.scope);
  if (client.audience) form.set("audience", client.audience);
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
  if (client.clientAuth === "body") {
    form.set("client_id", client.clientId);
    form.set("client_secret", client.clientSecret);
  } else {
    // RFC 6749, 2.3.1: each half is form-encoded before they are joined.
    const encode = (s: string) => new URLSearchParams({ s }).toString().slice(2);
    headers.authorization = `Basic ${Buffer.from(`${encode(client.clientId)}:${encode(client.clientSecret)}`).toString("base64")}`;
  }

  let status: number;
  let text: string;
  try {
    const res = await publicFetch(client.tokenUrl, { method: "POST", headers, body: form.toString(), redirect: "manual", signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS) });
    status = res.status;
    text = (await res.text()).slice(0, MAX_TOKEN_REPLY);
  } catch {
    return no("The token service didn't answer.");
  }
  if (status >= 300 && status < 400) return no("The token address sends us to another address. Save the final one.");
  if (status === 429 || status >= 500) return no("The token service didn't answer properly. It may be busy or down.");

  const reply = parsed(text);
  if (status >= 400) return no((typeof reply?.error === "string" && Object.hasOwn(REFUSALS, reply.error) && REFUSALS[reply.error]) || "The token service refused the request.");
  if (typeof reply?.access_token !== "string" || !isHeaderSafe(reply.access_token)) return no("The token service answered, but gave no token we can use.");
  if (reply.token_type !== undefined && String(reply.token_type).toLowerCase() !== "bearer") return no("The token service gave a kind of token we can't use. We need a bearer token.");
  return { ok: true, token: reply.access_token };
}

const AGAIN = "Save it again on the Assets page.";

/** Turns what was saved into something a scan can send, asking for a token if that's what it takes. */
export async function signInToSite(saved: SavedLogin | null, now = new Date()): Promise<SiteLogin> {
  if (!saved) return { state: "none" };
  if (saved.type === "unreadable") return { state: "failed", note: `We couldn't open the saved sign-in, so nothing was checked signed in. ${AGAIN}` };
  if (saved.type === "oauth2") {
    const got = await requestToken(saved);
    if (!got.ok) return { state: "failed", note: `We couldn't sign in, so nothing was checked signed in. ${got.problem}` };
    return { state: "ready", credential: { type: "header", name: "Authorization", value: `Bearer ${got.token}` } };
  }
  if (saved.type === "header") {
    const ends = tokenExpiry(saved.value.replace(/^Bearer /, ""));
    if (ends && ends <= now) {
      const day = ends.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
      return { state: "failed", note: `The saved access token ran out on ${day}, so nothing was checked signed in. Save a new one on the Assets page.` };
    }
  }
  return { state: "ready", credential: saved };
}
