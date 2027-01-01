// The random value this browser is recognised by (signInChecks.ts), sent once
// for each sign-in. It says nothing about the person or the device.
const KEY = "hc-browser";
const MARK = /^[A-Za-z0-9_-]{43}$/;
type Saved = { mark: string; /** The last sign-in the server answered for. */ session: string | null };

function read(): Saved {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? "null") as Partial<Saved> | null;
    if (typeof saved?.mark === "string" && MARK.test(saved.mark)) return { mark: saved.mark, session: typeof saved.session === "string" ? saved.session : null };
  } catch {
    // Unreadable: make a new one.
  }
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return { mark: btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), session: null };
}

function sessionOf(token: string): string | null {
  try {
    const { session_id } = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))) as { session_id?: unknown };
    return typeof session_id === "string" ? session_id : null;
  } catch {
    return null;
  }
}

let asking: string | null = null;

/** Never throws, and tries again on the next page if it doesn't get through. */
export async function reportSignIn(token: string): Promise<void> {
  const session = sessionOf(token);
  if (!session || asking === session) return;
  asking = session;
  try {
    const saved = read();
    if (saved.session === session) return;
    // Kept before it is sent, so a lost answer doesn't make this a new browser next time.
    localStorage.setItem(KEY, JSON.stringify(saved));
    const res = await fetch("/api/account/sign-in-check", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ browser: saved.mark }),
    });
    if (res.ok) localStorage.setItem(KEY, JSON.stringify({ ...saved, session }));
  } catch {
    // No connection, or storage is off. The server's sweep still sees the sign-in.
  } finally {
    asking = null;
  }
}
