// Signing a read-only request to AWS (Signature Version 4), without the SDK.
// GET only, on purpose: nothing here can change a customer's account.
import { createHash, createHmac } from "node:crypto";

export type AwsKeys = { accessKeyId: string; secretAccessKey: string; /** Present when the keys came from a role. */ sessionToken?: string };

const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data).digest();
const sha256 = (data: string) => createHash("sha256").update(data).digest("hex");
/** Percent-encoding as AWS signs it: encodeURIComponent leaves a few characters it doesn't. */
const encode = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

export function signAwsGet(address: string, keys: AwsKeys, region: string, service: string, now: Date = new Date()): { url: string; headers: Record<string, string> } {
  const url = new URL(address);
  const query = [...url.searchParams].map(([k, v]) => `${encode(k)}=${encode(v)}`).sort().join("&");
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const payloadHash = sha256("");
  const signed: Array<[string, string]> = [["host", url.host], ["x-amz-content-sha256", payloadHash], ["x-amz-date", amzDate]];
  if (keys.sessionToken) signed.push(["x-amz-security-token", keys.sessionToken]);
  const names = signed.map(([k]) => k).join(";");
  const canonical = ["GET", url.pathname, query, signed.map(([k, v]) => `${k}:${v}\n`).join(""), names, payloadHash].join("\n");
  const scope = `${amzDate.slice(0, 8)}/${region}/${service}/aws4_request`;
  const key = [region, service, "aws4_request"].reduce((k, part) => hmac(k, part), hmac(`AWS4${keys.secretAccessKey}`, amzDate.slice(0, 8)));
  const signature = hmac(key, ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonical)].join("\n")).toString("hex");
  const headers: Record<string, string> = Object.fromEntries(signed.filter(([k]) => k !== "host"));
  headers.Authorization = `AWS4-HMAC-SHA256 Credential=${keys.accessKeyId}/${scope}, SignedHeaders=${names}, Signature=${signature}`;
  return { url: `${url.origin}${url.pathname}${query ? `?${query}` : ""}`, headers };
}
