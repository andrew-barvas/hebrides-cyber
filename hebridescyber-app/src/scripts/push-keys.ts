// npm run push:keys: a new key pair for urgent alerts on customers' devices.
// Prints it and saves nothing. Where it goes: .env.example, PUSH_PUBLIC_KEY.
import { createECDH } from "node:crypto";

const pair = createECDH("prime256v1");
pair.generateKeys();
console.log(`PUSH_PUBLIC_KEY=${pair.getPublicKey("base64url")}`);
// Always 32 bytes: a leading zero would otherwise be dropped.
console.log(`PUSH_PRIVATE_KEY=${Buffer.from(pair.getPrivateKey("hex").padStart(64, "0"), "hex").toString("base64url")}`);
