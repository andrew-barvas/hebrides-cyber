import { describe, it, expect } from "vitest";
import { buildFindings, PLATFORM_TLS_TECHNOLOGIES, incompleteChecksFor, PQ_KEX_CHECK_ID, pqKeyExchangeEvaluated, scanProblemOf, testsslScopeArgs, type TestsslEntry } from "./deepTls";
import { DEEP_TLS_CERTIFICATE, DEEP_TLS_CIPHERS, DEEP_TLS_OCSP_STAPLING, DEEP_TLS_PLATFORM_MANAGED, DEEP_TLS_POST_QUANTUM, DEEP_TLS_WILDCARD_CERTIFICATE } from "./remediationText";
import type { TlsServing } from "./tlsServing";

describe("deepTls scan problems", () => {
  it("treats a file of only WARN/FATAL entries as a failed run", () => {
    expect(
      scanProblemOf([
        { id: "scanProblem", severity: "FATAL", finding: "Can't connect to '127.0.0.1:1'" },
        { id: "engine_problem", severity: "WARN", finding: "No engine or GOST support via engine with your /usr/bin/openssl" },
      ])
    ).toBe("Can't connect to '127.0.0.1:1'");
  });

  it("never treats an empty file as a failure: a healthy server writes nothing at LOW", () => {
    expect(scanProblemOf([])).toBeNull();
  });

  it("never treats a scanner-side WARN on its own as a failure", () => {
    expect(scanProblemOf([{ id: "engine_problem", severity: "WARN", finding: "No engine" }])).toBeNull();
  });

  it("keeps a run that rated at least one check", () => {
    expect(
      scanProblemOf([
        { id: "engine_problem", severity: "WARN", finding: "No engine" },
        { id: "TLS1", severity: "LOW", finding: "offered (deprecated)" },
      ])
    ).toBeNull();
  });
});

describe("deepTls scope under a non-intrusive profile", () => {
  const intrusive = ["--heartbleed", "--ccs-injection", "--ticketbleed", "--robot"];

  it("runs every probe by default", () => {
    expect(testsslScopeArgs()).toEqual(expect.arrayContaining(intrusive));
  });

  it("drops only the probes that send crafted input to trigger a flaw", () => {
    const narrowed = testsslScopeArgs(true);
    for (const flag of intrusive) expect(narrowed).not.toContain(flag);
    expect(narrowed).toEqual(testsslScopeArgs().filter((a) => !intrusive.includes(a)));
    // The configuration checks Lookout sells stay in.
    expect(narrowed).toEqual(expect.arrayContaining(["--protocols", "--std", "--fs", "--server-defaults", "--sweet32", "--drown"]));
  });
});

const platformEntries: TestsslEntry[] = [
  { id: "cipherlist_OBSOLETED", severity: "LOW", finding: "offered" },
  { id: "FS_TLS12_sig_algs", severity: "LOW", finding: "RSA+SHA1 RSA+SHA256" },
];

function severities(entries: TestsslEntry[], platformManagedTls?: boolean) {
  return buildFindings(entries, platformManagedTls === undefined ? undefined : { platformManagedTls }).findings.map((f) => f.severity);
}

describe("deepTls platform demotion", () => {
  it("keeps testssl's severity by default — on a self-hosted server these are the operator's own config", () => {
    const s = severities(platformEntries);
    expect(s.length).toBeGreaterThan(0);
    expect(s).not.toContain("info");
    expect(s).toContain("low");
  });

  it("keeps it when the target is explicitly not platform-managed", () => {
    expect(severities(platformEntries, false)).toContain("low");
  });

  it("demotes to info only when TLS is terminated by Azure's platform", () => {
    const s = severities(platformEntries, true);
    expect(s.length).toBeGreaterThan(0);
    expect(s.every((x) => x === "info")).toBe(true);
  });

  it("never demotes checks outside the platform list, even on Azure", () => {
    const s = severities([{ id: "SSLv3", severity: "HIGH", finding: "offered (NOT ok)" }], true);
    expect(s).toContain("high");
  });

  it("recognises both Azure fingerprints", () => {
    expect([...PLATFORM_TLS_TECHNOLOGIES]).toEqual(["Azure CDN", "Azure App Service"]);
  });
});

describe("deepTls with what plain handshakes saw", () => {
  const unknown: TlsServing = { azurePlatform: null, servesWildcard: null, ocspStapled: null };
  const azure: TlsServing = { ...unknown, azurePlatform: "*.p.azurewebsites.net" };
  const wildcard: TestsslEntry = { id: "cert_trust_wildcard", severity: "LOW", finding: "trust is via wildcard" };
  const stapling: TestsslEntry = { id: "OCSP_stapling", severity: "LOW", finding: "not offered" };
  const find = (entries: TestsslEntry[], serving: TlsServing | null) => buildFindings(entries, { serving }).findings;

  it("puts all four platform verdicts down to Azure: info, and no web-server advice", () => {
    const findings = find([...platformEntries, wildcard, stapling], azure);
    expect(findings).toHaveLength(4);
    for (const f of findings) {
      expect(f.severity, f.checkId).toBe("info");
      expect(f.remediation, f.checkId).toBe(DEEP_TLS_PLATFORM_MANAGED);
    }
    expect(DEEP_TLS_PLATFORM_MANAGED).not.toMatch(/nginx|reissue/i);
  });

  it("keeps a customer's own wildcard certificate theirs, on Azure too", () => {
    expect(find([wildcard], { ...azure, servesWildcard: true })[0]).toMatchObject({ severity: "low", remediation: DEEP_TLS_WILDCARD_CERTIFICATE });
  });

  it("keeps the cipher list advice on Azure when a category Azure doesn't explain is offered", () => {
    const [f] = find([...platformEntries.slice(0, 1), { id: "cipherlist_3DES_IDEA", severity: "MEDIUM", finding: "offered" }], azure);
    expect(f).toMatchObject({ severity: "medium", remediation: DEEP_TLS_CIPHERS });
  });

  it("drops the wildcard verdict when the certificate visitors get has no wildcard", () => {
    expect(find([wildcard], { ...unknown, servesWildcard: false })).toEqual([]);
    expect(find([wildcard], { ...unknown, servesWildcard: true })[0].severity).toBe("low");
  });

  it("drops the stapling verdict when any connection was stapled, else advises on stapling, not the certificate", () => {
    expect(find([stapling], { ...unknown, ocspStapled: true })).toEqual([]);
    const [f] = find([stapling], { ...unknown, ocspStapled: false });
    expect(f).toMatchObject({ severity: "low", remediation: DEEP_TLS_OCSP_STAPLING });
    expect(f.remediation).not.toBe(DEEP_TLS_CERTIFICATE);
  });

  it("keeps testssl's verdicts when the handshakes failed", () => {
    for (const serving of [unknown, null]) {
      expect(find([wildcard, stapling, ...platformEntries], serving).every((f) => f.severity === "low")).toBe(true);
    }
  });

  it("disproves nothing when the host serves several certificates, as only one was read", () => {
    const serving = { ...unknown, servesWildcard: false, ocspStapled: true };
    const findings = find([{ ...wildcard, id: "cert_trust_wildcard <hostCert#2>" }, { ...stapling, id: "OCSP_stapling <hostCert#1>" }], serving);
    expect(findings).toHaveLength(2);
  });
});

describe("deepTls post-quantum key exchange (FS_KEMs)", () => {
  const noKems: TestsslEntry = { id: "FS_KEMs", severity: "LOW", finding: "No KEMs offered" };

  it("reports 'not quantum-ready' as an info finding with its own id and remediation", () => {
    const { findings } = buildFindings([noKems]);
    expect(findings).toHaveLength(1);
    const [f] = findings;
    expect(f.checkId).toBe(PQ_KEX_CHECK_ID);
    expect(f.checkId).toBe("deep-tls.finding:FS_KEMs");
    expect(f.severity).toBe("info");
    expect(f.title).toMatch(/not quantum-ready/i);
    expect(f.detail).toContain("No KEMs offered");
    expect(f.remediation).toBe(DEEP_TLS_POST_QUANTUM);
  });

  it("is info on a self-hosted server too: a readiness gap, never a vulnerability", () => {
    expect(buildFindings([noKems], { platformManagedTls: false }).findings[0].severity).toBe("info");
    expect(buildFindings([noKems], { platformManagedTls: true }).findings[0].severity).toBe("info");
  });

  it("reports nothing when the server offers ML-KEM (testssl rates that OK)", () => {
    const offered: TestsslEntry = { id: "FS_KEMs", severity: "OK", finding: "X25519MLKEM768 " };
    expect(buildFindings([offered]).findings).toEqual([]);
  });

  it("survives the findings cap on a busy host", () => {
    const many: TestsslEntry[] = Array.from({ length: 20 }, (_, i) => ({ id: `check_${String(i).padStart(2, "0")}`, severity: "HIGH", finding: "x" }));
    const { findings, truncated } = buildFindings([...many, noKems]);
    expect(truncated).toBe(true);
    expect(findings.map((f) => f.checkId)).toContain(PQ_KEX_CHECK_ID);
  });

  it("counts as evaluated when testssl wrote a verdict, whatever the exit", () => {
    expect(pqKeyExchangeEvaluated([noKems], true)).toBe(true);
    expect(pqKeyExchangeEvaluated([noKems], false)).toBe(true);
  });

  it("reads silence after a clean exit as evaluated: ML-KEM offered (OK is filtered at LOW)", () => {
    expect(pqKeyExchangeEvaluated([], true)).toBe(true);
    expect(pqKeyExchangeEvaluated([{ id: "TLS1", severity: "LOW", finding: "offered" }], true)).toBe(true);
  });

  it("never reads silence from a killed or failed run as evaluated (rule 7)", () => {
    expect(pqKeyExchangeEvaluated([{ id: "TLS1", severity: "LOW", finding: "offered" }], false)).toBe(false);
    expect(pqKeyExchangeEvaluated([], false)).toBe(false);
  });

  it("never reads silence as evaluated when testssl skipped its forward-secrecy section", () => {
    const skipped: TestsslEntry = { id: "FS", severity: "WARN", finding: "tests skipped as you only have 3 FS ciphers on the client site. (70 are required)" };
    expect(pqKeyExchangeEvaluated([skipped], true)).toBe(false);
  });
});

describe("deepTls incompleteChecks", () => {
  it("vouches for nothing in a run that was cut short, except the post-quantum check when it was reached", () => {
    const cutShort = ["deep-tls.finding", "deep-tls.weak-cipher-suites"];
    expect(incompleteChecksFor([], true)).toEqual({});
    expect(incompleteChecksFor([], false)).toEqual({ incompleteChecks: [PQ_KEX_CHECK_ID, ...cutShort] });
    expect(incompleteChecksFor([{ id: "FS_KEMs", severity: "LOW", finding: "No KEMs offered" }], false)).toEqual({ incompleteChecks: cutShort });
  });
});
