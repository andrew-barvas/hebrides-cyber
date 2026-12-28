// Connections that can only reach public addresses.
//
// validateNoSsrf (ownership.ts) looks a name up before it is used, and the
// connection then looks it up again: the second answer can be different. Here
// the address checked is the address connected to.
import { lookup as dnsLookup } from "node:dns";
import { createServer, request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect, isIP, type AddressInfo, type LookupFunction, type Socket } from "node:net";
import { isRestrictedAddress } from "./restrictedAddress";

const refusal = (host: string) => new Error(`${host} leads to a restricted address`);

/** A name lookup that fails if any answer is restricted. */
export const publicLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, "", 0);
    if (!addresses.length || addresses.some((a) => isRestrictedAddress(a.address))) return callback(refusal(hostname), "", 0);
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
};

/** An address written as numbers is never looked up, so it is checked here. */
function assertNotRestricted(host: string) {
  const bare = host.replace(/^\[|\]$/g, "");
  if (isIP(bare) && isRestrictedAddress(bare)) throw refusal(host);
}

export type PublicReply = { status: number; text: string; tooLarge: boolean };

/** GET a public address. Redirects are returned, not followed; reading stops at maxBytes. */
export async function getPublic(url: string, options: { headers?: Record<string, string>; timeoutMs: number; maxBytes: number }): Promise<PublicReply> {
  const target = new URL(url);
  assertNotRestricted(target.hostname);
  const send = target.protocol === "https:" ? httpsRequest : httpRequest;
  const signal = AbortSignal.timeout(options.timeoutMs);
  return new Promise((resolve, reject) => {
    const req = send(target, { headers: options.headers, lookup: publicLookup, signal, agent: false }, (res: IncomingMessage) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const done = (tooLarge: boolean) => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8"), tooLarge });
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > options.maxBytes) {
          done(true);
          res.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => done(false));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}

/**
 * A gateway on this computer for a browser to use, which only connects to public
 * addresses. It covers redirects and everything a page loads; a browser's own
 * request filter misses redirects.
 */
export async function startPublicOnlyProxy(): Promise<{ url: string; close: () => void }> {
  const open = new Set<Socket>();
  const track = (socket: Socket) => {
    open.add(socket);
    socket.on("close", () => open.delete(socket));
    socket.on("error", () => socket.destroy());
    return socket;
  };
  const server = createServer((req, res) => {
    const refuse = () => {
      if (!res.headersSent) res.writeHead(403);
      res.end();
    };
    try {
      const target = new URL(req.url ?? "");
      if (target.protocol !== "http:") return refuse();
      assertNotRestricted(target.hostname);
      const onward = httpRequest(target, { method: req.method, headers: req.headers, lookup: publicLookup, agent: false }, (reply) => {
        res.writeHead(reply.statusCode ?? 502, reply.headers);
        reply.pipe(res);
      });
      onward.on("error", refuse);
      req.pipe(onward);
    } catch {
      refuse();
    }
  });
  server.on("connection", track);
  server.on("connect", (req, client: Socket, head: Buffer) => {
    const refuse = () => client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    try {
      const target = new URL(`http://${req.url}`);
      assertNotRestricted(target.hostname);
      const onward = track(connect({ host: target.hostname.replace(/^\[|\]$/g, ""), port: Number(target.port || 80), lookup: publicLookup }));
      let connected = false;
      onward.on("connect", () => {
        connected = true;
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) onward.write(head);
        onward.pipe(client);
        client.pipe(onward);
      });
      onward.on("error", () => (connected ? client.destroy() : refuse()));
      client.on("close", () => onward.destroy());
    } catch {
      refuse();
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => {
      server.close();
      for (const socket of open) socket.destroy();
    },
  };
}
