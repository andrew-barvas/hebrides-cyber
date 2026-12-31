/**
 * Supabase keeps the name of whatever last renewed a sign-in, and shows it in
 * "Signed-in devices". When our server renews one for a browser it must pass on
 * the browser's name, or the list shows our server.
 */
export function asBrowser(requestHeaders: Headers): { headers: Record<string, string> } {
  const browser = requestHeaders.get("user-agent");
  return { headers: browser ? { "User-Agent": browser } : {} };
}
