// A local web proxy that the autonomous tools (strix.ts, cairn.ts) are pointed at
// through their environment, and sqlmap and katana through their own proxy option.
// It passes on requests to the run's agreed hosts and refuses the rest, so an
// address the tool finds or makes up mid-run is refused before it's contacted.
//
// Also allowed: hosts the tool itself needs, such as its language model's API,
// listed in <PREFIX>EGRESS_HOSTS (comma separated).
import { AsyncLocalStorage } from "node:async_hooks";
import { createServer, request, type IncomingMessage, type OutgoingHttpHeaders } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";
import type { Duplex } from "node:stream";
import { currentHalt, hostAllowedInRun } from "../../lib/toolHalt";
import { agentEnv } from "./agentRun";

const bare = (host: string) => host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");

/** Runs `fn` with the tool's environment, its web traffic held to the run's hosts. */
export function withScopeProxy<T>(ownPrefix: string, fn: (env: NodeJS.ProcessEnv) => Promise<T>): Promise<T> {
  const extra = new Set((process.env[`${ownPrefix}EGRESS_HOSTS`] ?? "").split(",").map((h) => bare(h.trim())).filter(Boolean));
  const names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"].flatMap((n) => [n, n.toLowerCase()]);
  return behindProxy(ownPrefix.toLowerCase().replace(/_$/, ""), extra, (proxy) =>
    fn({ ...agentEnv(ownPrefix), ...Object.fromEntries(names.map((n) => [n, proxy])), NO_PROXY: "", no_proxy: "", NODE_USE_ENV_PROXY: "1" }),
  );
}

/**
 * Runs `fn` with the arguments that send a tool's web traffic through the proxy,
 * by the tool's own option for one. No arguments, and no proxy, unless this run
 * may only contact some hosts. Don't use it for a tool that needs an address of
 * its own as well, such as nuclei's callback server: it would be refused.
 */
export function withProxyOption<T>(tool: string, option: string, fn: (args: string[]) => Promise<T>): Promise<T> {
  return currentHalt()?.limitsHosts ? behindProxy(tool, new Set(), (proxy) => fn([option, proxy])) : fn([]);
}

async function behindProxy<T>(tool: string, extra: ReadonlySet<string>, fn: (proxy: string) => Promise<T>): Promise<T> {
  // The run's host list and stop state live in AsyncLocalStorage, which a server's own callbacks can't see.
  const inRun = AsyncLocalStorage.bind((host: string) => !currentHalt()?.halted && hostAllowedInRun(host));
  let stopped = false;
  let refused = 0;
  const allowed = (host: string) => {
    const ok = !stopped && Boolean(host) && (inRun(host) || extra.has(bare(host)));
    if (!ok) refused++;
    return ok;
  };

  const sockets = new Set<Duplex>();
  const track = (s: Duplex) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
    s.on("error", () => s.destroy());
  };
  const server = createServer((req: IncomingMessage, res) => {
    let url: URL;
    try {
      url = new URL(req.url ?? "");
    } catch {
      return void res.writeHead(400).end();
    }
    if (url.protocol !== "http:" || !allowed(url.hostname)) return void res.writeHead(403).end("Outside the agreed scope");
    const headers: OutgoingHttpHeaders = { ...req.headers, host: url.host };
    delete headers["proxy-connection"];
    const onward = request(url, { method: req.method, headers }, (reply) => {
      res.writeHead(reply.statusCode ?? 502, reply.headers);
      reply.pipe(res);
    });
    onward.on("socket", track);
    onward.on("error", () => (res.headersSent ? res.destroy() : res.writeHead(502).end()));
    req.pipe(onward);
  });
  server.on("connection", track);
  server.on("connect", (req: IncomingMessage, client: Duplex, head: Buffer) => {
    let to: URL | null = null;
    try {
      to = new URL(`https://${req.url}`);
    } catch {
      // refused below
    }
    if (!to || !allowed(to.hostname)) return void client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    const onward: Socket = connect(Number(to.port || 443), bare(to.hostname), () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) onward.write(head);
      onward.pipe(client).pipe(onward);
    });
    track(onward);
    onward.once("close", () => client.destroy());
    client.once("close", () => onward.destroy());
  });

  const close = () => {
    stopped = true;
    server.close();
    for (const s of sockets) s.destroy();
  };
  await new Promise<void>((ready, failed) => {
    server.once("error", failed);
    server.listen(0, "127.0.0.1", ready);
  });
  const forget = currentHalt()?.onHalt(close);
  try {
    return await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    forget?.();
    close();
    // A count only: worker logs are public.
    if (refused) console.warn(`[${tool}] refused ${refused} request(s) to hosts outside the run's agreed scope`);
  }
}
