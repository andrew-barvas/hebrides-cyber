// hc-signature, on everything we send (docs/API.md, Webhooks). On its own so
// that webhooks.ts and webhookQueue.ts can both use it and each other.
import { createHmac } from "node:crypto";

export function signPayload(secret: string, body: string, timestampSeconds: number): string {
  return createHmac("sha256", secret).update(`${timestampSeconds}.${body}`).digest("hex");
}

export function buildSignatureHeader(secret: string, body: string, timestampSeconds: number): string {
  return `t=${timestampSeconds},v1=${signPayload(secret, body, timestampSeconds)}`;
}
