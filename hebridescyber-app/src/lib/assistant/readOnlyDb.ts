// The database as the assistant's tools see it: it can be read and nothing else.
// The tools don't write, and registrySafety.test.ts checks what they import.
// This holds even if one is changed carelessly: a write throws before it is sent.
import type { SupabaseClient } from "@supabase/supabase-js";

const WRITES = new Set<PropertyKey>(["insert", "upsert", "update", "delete"]);
/** Database functions the tools need. Each only reads. */
const READING_FUNCTIONS = new Set(["threat_exposure_page"]);

const refuse = (what: string): never => {
  throw new Error(`The assistant's database access is read-only: ${what} refused`);
};

export function readOnlyDb(sb: SupabaseClient): SupabaseClient {
  const from = (table: string) =>
    new Proxy(sb.from(table), {
      get(target, name) {
        if (WRITES.has(name)) return () => refuse(`${String(name)} on ${table}`);
        const value = Reflect.get(target, name, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const rpc = (fn: string, args?: object) => (READING_FUNCTIONS.has(fn) ? sb.rpc(fn, args) : refuse(fn));
  return new Proxy({} as SupabaseClient, {
    get: (_target, name) => (name === "from" ? from : name === "rpc" ? rpc : name === "then" ? undefined : refuse(String(name))),
  });
}
