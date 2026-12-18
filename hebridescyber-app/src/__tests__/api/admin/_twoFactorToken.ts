// An unsigned test JWT whose payload says the session passed two-factor
// ("aal2"). requireAdmin (src/lib/adminAuth.ts) refuses any token without
// it, and the signature is never checked here: auth.getUser is mocked.
const b64url = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");

export const AAL2_TOKEN = [b64url({ alg: "none", typ: "JWT" }), b64url({ sub: "admin-1", aal: "aal2" }), "test-signature"].join(".");
