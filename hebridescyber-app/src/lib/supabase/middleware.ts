// E-21: middleware Supabase client — creates a server-side client from the
// request cookies in Next.js middleware/proxy. Refreshes expired sessions
// and writes updated tokens back into the response cookies.
//
// Send the response only through `withSession`: Supabase may clear the sign-in's
// cookie (it was ended) or renew it (its token ran out) while the request is being
// checked, and a response built any other way leaves the browser with the old one.
import { createServerClient, type CookieMethodsServer } from "@supabase/ssr";
import { type NextRequest, NextResponse } from "next/server";
import { asBrowser } from "./asBrowser";

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL || "https://placeholder.supabase.co";
const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "placeholder-anon-key";

type SessionChange = Parameters<NonNullable<CookieMethodsServer["setAll"]>>;

export function createMiddlewareClient(req: NextRequest) {
  const cookies: SessionChange[0] = [];
  // Supabase's "don't cache this" headers: a cached copy would hand this sign-in to someone else.
  const headers: SessionChange[1] = {};

  const supabase = createServerClient(supabaseUrl, supabaseAnonKey, {
    global: asBrowser(req.headers),
    cookies: {
      getAll() {
        return req.cookies.getAll();
      },
      setAll(cookiesToSet, cacheHeaders) {
        for (const { name, value } of cookiesToSet) {
          req.cookies.set(name, value);
        }
        cookies.push(...cookiesToSet);
        Object.assign(headers, cacheHeaders);
      },
    },
  });

  function withSession(response: NextResponse): NextResponse {
    for (const { name, value, options } of cookies) response.cookies.set(name, value, options);
    for (const [name, value] of Object.entries(headers)) response.headers.set(name, value);
    return response;
  }

  return { supabase, withSession };
}
