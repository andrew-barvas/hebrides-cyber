// The exposures page's calls to our own API. An answer is always one of two
// shapes, so a component can't mistake a failure for an empty list.
export type ApiResult<T> = { ok: true; body: T } | { ok: false; error: string; status: number; code?: string };

export async function callApi<T>(token: string, url: string, method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" = "GET", body?: unknown): Promise<ApiResult<T>> {
  try {
    const res = await fetch(url, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const json = (await res.json().catch(() => ({}))) as T & { error?: unknown; code?: unknown };
    if (res.ok) return { ok: true, body: json };
    return { ok: false, status: res.status, error: typeof json.error === "string" ? json.error : "Something went wrong.", ...(typeof json.code === "string" ? { code: json.code } : {}) };
  } catch {
    return { ok: false, status: 0, error: "We couldn't reach the server." };
  }
}

/** A path with a team's account on it, when looking at a team's. */
export function withAccount(path: string, account: string | undefined, params: URLSearchParams = new URLSearchParams()): string {
  const qs = new URLSearchParams(params);
  if (account) qs.set("account", account);
  const s = qs.toString();
  return s ? `${path}?${s}` : path;
}

export type Options = {
  /** Null when the list couldn't be read. */
  threats: Array<{ slug: string; name: string }> | null;
  tags: Array<{ id: string; name: string }> | null;
  people: Array<{ id: string; email: string | null; role: string }> | null;
  viewerId: string;
  rights: { act: boolean; tag: boolean; manageTags: boolean; context: boolean; devices: boolean };
};

export const SELECT_CLASS =
  "flex h-9 w-full rounded-md max-md:h-11 border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 disabled:opacity-50";
