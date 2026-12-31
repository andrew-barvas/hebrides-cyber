// What a host actually serves over TLS, read with a few plain handshakes.
//
// deepTls.ts uses it to check three testssl.sh verdicts that are easy to
// misread from one run:
//   - cert_trust_wildcard fires when the certificate served WITHOUT a server
//     name is a wildcard, even if the site's own certificate isn't. Every
//     browser sends the name, so only the certificate served with it counts.
//   - OCSP_stapling comes from one connection. Behind a load balancer each
//     node keeps its own cache, so a stapling site often answers without one.
//   - Protocol and cipher verdicts are Azure's to fix, not the customer's,
//     when Azure terminates TLS. Static Web Apps sends no header or cookie
//     that says so, but its default certificate does.
//
// A failed handshake is "don't know" (null), never evidence for or against.
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { pacedConnection } from "../testPace";
import { currentHalt } from "../toolHalt";

export const STAPLING_ATTEMPTS = 6;
const HANDSHAKE_TIMEOUT_MS = 8_000;

/** Azure App Service, and Static Web Apps, which runs on it. */
const AZURE_CERT_NAME = /(?:^|\.)(?:azurewebsites|azurestaticapps)\.net$/i;

export type CertRead = {
  /** DNS names, or the common name when there are none. */
  names: string[];
  /** The chain verifies against public roots (the host name isn't checked). */
  trusted: boolean;
  stapled: boolean;
};

export type TlsServing = {
  /** Azure's own certificate name, when Azure terminates TLS for this host; else null. */
  azurePlatform: string | null;
  /** Whether the certificate visitors get covers a wildcard name of the site's own (Azure's don't count); null when unknown. */
  servesWildcard: boolean | null;
  /** Whether any attempt got a stapled OCSP response; null when unknown or not asked. */
  ocspStapled: boolean | null;
};

export type ReadCert = (host: string, port: number, sendServerName: boolean) => Promise<CertRead | null>;

/** One handshake. Nothing is sent over the connection afterwards. */
export const readServedCert: ReadCert = async (host, port, sendServerName) => {
  // Asked first so that, with no limit, it connects at once as before.
  if (currentHalt()?.pace) await pacedConnection(host);
  return new Promise((resolve) => {
    let stapled = false;
    // requestOCSP is documented for tls.connect() but missing from its type.
    const options: ConnectionOptions & { requestOCSP: boolean } = {
      host,
      port,
      // Without this Node sends no server name (SNI) at all.
      ...(sendServerName ? { servername: host } : {}),
      rejectUnauthorized: false,
      checkServerIdentity: () => undefined,
      requestOCSP: true,
      timeout: HANDSHAKE_TIMEOUT_MS,
    };
    const socket = tlsConnect(
      options,
      () => {
        const cert = socket.getPeerCertificate();
        const altNames = (cert.subjectaltname ?? "").split(",").map((s) => s.trim()).filter((s) => s.startsWith("DNS:")).map((s) => s.slice(4));
        const names = altNames.length > 0 ? altNames : [cert.subject?.CN ?? []].flat();
        const trusted = socket.authorized;
        socket.destroy();
        resolve(names.length > 0 ? { names, trusted, stapled } : null);
      }
    );
    socket.on("OCSPResponse", (response: Buffer | null) => {
      stapled = Boolean(response && response.length > 0);
    });
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
};

/**
 * Reads the certificate served with and without a server name. With
 * `checkStapling` it repeats the first until one answer carries a stapled
 * response, up to STAPLING_ATTEMPTS.
 */
export async function readTlsServing(host: string, port: number, options: { checkStapling?: boolean; readCert?: ReadCert } = {}): Promise<TlsServing> {
  const readCert = options.readCert ?? readServedCert;
  const [named, unnamed] = await Promise.all([readCert(host, port, true), readCert(host, port, false)]);

  let ocspStapled: boolean | null = null;
  if (options.checkStapling && named) {
    ocspStapled = named.stapled;
    for (let attempt = 1; attempt < STAPLING_ATTEMPTS && !ocspStapled; attempt++) {
      const again = await readCert(host, port, true);
      if (!again) {
        ocspStapled = null;
        break;
      }
      ocspStapled = again.stapled;
    }
  }

  // Trusted only: anyone can put Azure's name in a self-signed certificate.
  const azureName = [unnamed, named].flatMap((c) => (c?.trusted ? c.names : [])).find((n) => AZURE_CERT_NAME.test(n));
  return {
    azurePlatform: azureName ?? null,
    servesWildcard: named ? named.names.some((n) => n.startsWith("*.") && !AZURE_CERT_NAME.test(n)) : null,
    ocspStapled,
  };
}
