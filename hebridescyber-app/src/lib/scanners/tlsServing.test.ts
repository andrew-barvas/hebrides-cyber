import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EventEmitter } from "node:events";

const { connectMock } = vi.hoisted(() => ({ connectMock: vi.fn() }));
vi.mock("node:tls", () => ({ default: { connect: connectMock }, connect: connectMock }));

import { readServedCert, readTlsServing, STAPLING_ATTEMPTS, type CertRead } from "./tlsServing";

const OWN: CertRead = { names: ["www.example.com"], trusted: true, stapled: false };
const AZURE: CertRead = { names: ["*.msha-slice-5-am2-1-ase.p.azurewebsites.net"], trusted: true, stapled: true };

/** Answers with the named certificates in turn (the last repeats) and one unnamed certificate. */
function reader(named: (CertRead | null)[], unnamed: CertRead | null) {
  let i = 0;
  return vi.fn(async (_host: string, _port: number, sni: boolean) => (sni ? named[Math.min(i++, named.length - 1)] : unnamed));
}

describe("readTlsServing", () => {
  it("recognises Azure by the certificate it serves when no name is asked for", async () => {
    const serving = await readTlsServing("www.example.com", 443, { readCert: reader([OWN], AZURE) });
    expect(serving).toEqual({ azurePlatform: AZURE.names[0], servesWildcard: false, ocspStapled: null });
  });

  it("recognises a site on its default *.azurestaticapps.net address", async () => {
    const own = { ...OWN, names: ["*.5.azurestaticapps.net"] };
    expect(await readTlsServing("a.5.azurestaticapps.net", 443, { readCert: reader([own], null) })).toMatchObject({ azurePlatform: "*.5.azurestaticapps.net", servesWildcard: false });
  });

  it.each([
    ["an ordinary server", { ...OWN }],
    ["an untrusted certificate carrying Azure's name", { ...AZURE, trusted: false }],
    ["a lookalike name", { ...AZURE, names: ["azurewebsites.net.example.com", "notazurewebsites.net"] }],
    ["a failed handshake", null],
  ])("doesn't call %s Azure", async (_name, unnamed) => {
    expect((await readTlsServing("www.example.com", 443, { readCert: reader([OWN], unnamed) })).azurePlatform).toBeNull();
  });

  it("reports a wildcard only from the certificate visitors get", async () => {
    const wild = { ...OWN, names: ["example.com", "*.example.com"] };
    expect((await readTlsServing("www.example.com", 443, { readCert: reader([wild], OWN) })).servesWildcard).toBe(true);
    expect((await readTlsServing("www.example.com", 443, { readCert: reader([null], AZURE) })).servesWildcard).toBeNull();
  });

  it("stops at the first stapled answer", async () => {
    const readCert = reader([OWN, OWN, { ...OWN, stapled: true }], OWN);
    expect((await readTlsServing("www.example.com", 443, { checkStapling: true, readCert })).ocspStapled).toBe(true);
    expect(readCert.mock.calls.filter((c) => c[2])).toHaveLength(3);
  });

  it("says never stapled only after every attempt answered without one", async () => {
    const readCert = reader([OWN], OWN);
    expect((await readTlsServing("www.example.com", 443, { checkStapling: true, readCert })).ocspStapled).toBe(false);
    expect(readCert.mock.calls.filter((c) => c[2])).toHaveLength(STAPLING_ATTEMPTS);
  });

  it("doesn't know when an attempt failed", async () => {
    expect((await readTlsServing("www.example.com", 443, { checkStapling: true, readCert: reader([OWN, null], OWN) })).ocspStapled).toBeNull();
    expect((await readTlsServing("www.example.com", 443, { checkStapling: true, readCert: reader([null], OWN) })).ocspStapled).toBeNull();
  });
});

describe("readServedCert", () => {
  let socket: EventEmitter & { authorized: boolean; destroy: () => void; getPeerCertificate: () => { subject?: { CN: string }; subjectaltname?: string } };
  let secure: () => void;
  beforeEach(() => {
    socket = Object.assign(new EventEmitter(), { authorized: true, destroy: vi.fn(), getPeerCertificate: vi.fn(() => ({ subject: { CN: "cn.example" }, subjectaltname: "DNS:a.example, IP Address:192.0.2.1, DNS:b.example" })) });
    connectMock.mockImplementation((_options: unknown, onSecure: () => void) => {
      secure = onSecure;
      return socket;
    });
  });
  afterEach(() => {
    connectMock.mockReset();
  });

  it("sends the server name only when asked, and reads names, trust and the staple", async () => {
    const read = readServedCert("a.example", 443, true);
    socket.emit("OCSPResponse", Buffer.from("x"));
    secure();
    expect(await read).toEqual({ names: ["a.example", "b.example"], trusted: true, stapled: true });
    expect(connectMock.mock.calls[0][0]).toMatchObject({ servername: "a.example", requestOCSP: true });
    expect(connectMock.mock.calls[0][0].checkServerIdentity()).toBeUndefined();

    const unnamed = readServedCert("a.example", 443, false);
    socket.emit("OCSPResponse", null);
    secure();
    expect(await unnamed).toMatchObject({ stapled: false });
    expect(connectMock.mock.calls[1][0]).not.toHaveProperty("servername");
  });

  it("falls back to the common name, and is null for a certificate with no name", async () => {
    socket.getPeerCertificate = () => ({ subject: { CN: "cn.example" } });
    const read = readServedCert("a.example", 443, true);
    secure();
    expect((await read)?.names).toEqual(["cn.example"]);
    socket.getPeerCertificate = () => ({});
    const none = readServedCert("a.example", 443, true);
    secure();
    expect(await none).toBeNull();
  });

  it("is null on an error or a timeout", async () => {
    const failed = readServedCert("a.example", 443, true);
    socket.emit("error", new Error("refused"));
    expect(await failed).toBeNull();
    const slow = readServedCert("a.example", 443, true);
    socket.emit("timeout");
    expect(await slow).toBeNull();
    expect(socket.destroy).toHaveBeenCalled();
  });
});
