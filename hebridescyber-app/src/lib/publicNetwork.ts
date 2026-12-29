// Keeps requests to addresses a customer or visitor chose off private networks.
//
// validateNoSsrf (ownership.ts) checks a name before we use it, but the name is
// looked up again when the request is sent, and a site can also redirect. So
// inside onlyPublic() every connection this process opens is checked at the
// moment it opens, against the address it is really about to use. That covers
// fetch, TLS and plain sockets without each scanner having to remember it.
//
// It can't cover programs we start (nuclei, ZAP, a browser): they look names up
// themselves.

import { AsyncLocalStorage } from "node:async_hooks";
import dns from "node:dns";
import net from "node:net";
import { isRestrictedAddress } from "./restrictedAddress";

export class PrivateAddressError extends Error {
  constructor(host: string) {
    super(`Refused to connect to ${host}: it is a private address`);
    this.name = "PrivateAddressError";
  }
}

type Guard = { allow: ReadonlySet<string> };
const guard = new AsyncLocalStorage<Guard | null>();

type Options = { host?: string; port?: number | string; path?: string; lookup?: net.LookupFunction };
type LookupCallback = Parameters<net.LookupFunction>[2];

/** The socket's own lookup (or Node's), refusing an answer with any private address in it. */
function checkedLookup(inner: net.LookupFunction | undefined): net.LookupFunction {
  return (host, options, callback) => {
    // Read each time, so it is whatever node:dns has now.
    const lookup = inner ?? (dns.lookup as unknown as net.LookupFunction);
    const done = ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => {
      if (err) return callback(err, address as string, family);
      const all = Array.isArray(address) ? address.map((a) => a.address) : [address];
      if (all.some(isRestrictedAddress)) return callback(new PrivateAddressError(host), address as string, family);
      callback(null, address as string, family);
    }) as LookupCallback;
    lookup(host, options, done);
  };
}

// Node's fetch, tls and net all open their connections through this method.
const connect = net.Socket.prototype.connect as (this: net.Socket, ...args: unknown[]) => net.Socket;

function guardedConnect(this: net.Socket, ...args: unknown[]): net.Socket {
  const active = guard.getStore();
  if (!active) return connect.apply(this, args);

  // net.connect() passes its arguments on as one array, [options, callback].
  const packed = Array.isArray(args[0]) ? (args[0] as unknown[]) : null;
  const first = packed ? packed[0] : args[0];
  let options: Options;
  let rest = args.slice(1);
  if (first !== null && typeof first === "object") {
    options = first as Options;
  } else if (typeof first === "string" && !/^\d+$/.test(first)) {
    options = { path: first };
  } else {
    options = { port: first as number | string };
    if (typeof rest[0] === "string") {
      options.host = rest[0];
      rest = rest.slice(1);
    }
  }
  // A local pipe, not a network address.
  if (options.path && options.port === undefined) return connect.apply(this, args);

  const host = (options.host || "localhost").replace(/^\[|\]$/g, "");
  if (active.allow.has(`${host}:${options.port}`)) return connect.apply(this, args);
  if (net.isIP(host) && isRestrictedAddress(host)) {
    process.nextTick(() => this.destroy(new PrivateAddressError(host)));
    return this;
  }

  const checked: Options = { ...options, lookup: checkedLookup(options.lookup) };
  if (packed) {
    packed[0] = checked;
    return connect.apply(this, args);
  }
  return connect.call(this, checked, ...rest);
}
net.Socket.prototype.connect = guardedConnect as typeof net.Socket.prototype.connect;

/**
 * Runs `fn` with every connection it opens, however deep, refused if it would
 * go to a private address. `allow` names our own services as "host:port".
 */
export function onlyPublic<T>(fn: () => T, options: { allow?: string[] } = {}): T {
  return guard.run({ allow: new Set(options.allow ?? []) }, fn);
}

/** The database, for `allow`: it is only ever on this machine in local development. */
export function ourDatabase(env: Record<string, string | undefined> = process.env): string[] {
  const url = env.SUPABASE_URL ?? "";
  if (!URL.canParse(url)) return [];
  const { hostname, port, protocol } = new URL(url);
  return [`${hostname}:${port || (protocol === "http:" ? 80 : 443)}`];
}

/** For a call to a service of ours that runs beside us (ZAP), made from inside a guarded run. */
export function outsideGuard<T>(fn: () => T): T {
  return guard.run(null, fn);
}

/** fetch for an address someone else chose. */
export const publicFetch: typeof fetch = (input, init) => onlyPublic(() => fetch(input, init));
