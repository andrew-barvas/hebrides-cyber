import { describe, it, expect, vi } from "vitest";
import {
  toIndexEntry,
  criteriaFromConfigurations,
  parseNvdPage,
  fetchNvdPage,
  nvdPageUrl,
  nvdDate,
  incrementalWindows,
  syncCveIndex,
  NVD_MAX_RANGE_DAYS,
  type NvdCve,
  type CveIndexWriter,
  type CveSyncState,
  type CveIndexEntry,
  type FetchLike,
  chunkForWrite,
  MAX_ROWS_PER_WRITE, parseSyncArgs } from "./cveIndexFeed";
import { MAKER_DATA_VERSION } from "./cveIndex";

// Trimmed from NVD's CVE API 2.0 record for CVE-2024-6387: its OpenSSH
// criteria, one AND configuration pairing a vulnerable firmware with a
// non-vulnerable appliance, and both CVSS 3.1 entries (Secondary first).
const REGRESSHION: NvdCve = {
  id: "CVE-2024-6387",
  vulnStatus: "Modified",
  published: "2024-07-01T13:15:01.677",
  lastModified: "2025-09-30T14:19:23.457",
  descriptions: [
    { lang: "en", value: "A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). " + "x".repeat(400) },
    { lang: "es", value: "Una regresión" },
  ],
  metrics: {
    cvssMetricV31: [
      { type: "Secondary", cvssData: { baseScore: 8.1, vectorString: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
      { type: "Primary", cvssData: { baseScore: 8.1, vectorString: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
    ],
  },
  configurations: [
    {
      nodes: [
        {
          operator: "OR",
          negate: false,
          cpeMatch: [
            { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding: "4.4" },
            { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:4.4:-:*:*:*:*:*:*" },
            { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*" },
            { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionStartIncluding: "8.6", versionEndIncluding: "9.8" },
            // Every version, no bound: not evidence, never stored.
            { vulnerable: true, criteria: "cpe:2.3:o:redhat:enterprise_linux:8.0:*:*:*:*:*:*:*" },
            { vulnerable: true, criteria: "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*" },
          ],
        },
      ],
    },
    {
      operator: "AND",
      nodes: [
        { operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:o:sonicwall:sma_100_firmware:*:*:*:*:*:*:*:*", versionEndExcluding: "10.2.1.13" }] },
        { operator: "OR", cpeMatch: [{ vulnerable: false, criteria: "cpe:2.3:h:sonicwall:sma_200:-:*:*:*:*:*:*:*" }] },
      ],
    },
  ],
};

describe("toIndexEntry", () => {
  it("keeps the best score, a short summary and only version-bounded vulnerable criteria", () => {
    const entry = toIndexEntry(REGRESSHION);
    expect(entry?.rejected).toBe(false);
    if (!entry || entry.rejected) return;
    expect(entry.record).toMatchObject({
      cve_id: "CVE-2024-6387",
      cvss_score: 8.1,
      cvss_version: "3.1",
      cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
      published_at: "2024-07-01T13:15:01.677Z",
      last_modified_at: "2025-09-30T14:19:23.457Z",
      vuln_status: "Modified",
    });
    expect(entry.record.summary!.length).toBe(300);
    expect(entry.record.summary!.endsWith("…")).toBe(true);
    expect(entry.matches.map((m) => [m.vendor, m.product, m.exact_version, m.any_update, m.start_including, m.end_including, m.end_excluding, m.conditional])).toEqual([
      ["openbsd", "openssh", null, false, null, null, "4.4", false],
      ["openbsd", "openssh", "4.4", false, null, null, null, false],
      ["openbsd", "openssh", "8.5p1", false, null, null, null, false],
      ["openbsd", "openssh", null, false, "8.6", "9.8", null, false],
      ["redhat", "enterprise_linux", "8.0", true, null, null, null, false],
      ["sonicwall", "sma_100_firmware", null, false, null, null, "10.2.1.13", true],
    ]);
  });

  it("marks a rejected CVE for deletion and skips records it can't key", () => {
    expect(toIndexEntry({ id: "CVE-2023-9999", vulnStatus: "Rejected" })).toEqual({ cve_id: "CVE-2023-9999", rejected: true });
    expect(toIndexEntry({ id: "not-a-cve", lastModified: "2025-01-01T00:00:00.000" })).toBeNull();
    expect(toIndexEntry({ id: "CVE-2023-0001" })).toBeNull();
    expect(toIndexEntry({ id: "CVE-2023-0001", lastModified: "garbage" })).toBeNull();
  });

  it("falls back through CVSS versions and copes with no score or summary", () => {
    const v2 = toIndexEntry({ id: "CVE-2010-0001", lastModified: "2020-01-01T00:00:00.000Z", metrics: { cvssMetricV2: [{ cvssData: { baseScore: 7.5 } }] } });
    expect(v2 && !v2.rejected && v2.record).toMatchObject({ cvss_score: 7.5, cvss_version: "2.0", cvss_vector: null, summary: null, published_at: null });
    const v40 = toIndexEntry({ id: "CVE-2025-0001", lastModified: "2025-01-01T00:00:00.000", metrics: { cvssMetricV30: [{ cvssData: {} }], cvssMetricV40: [{ cvssData: { baseScore: 9.3 } }] } });
    expect(v40 && !v40.rejected && v40.record.cvss_version).toBe("4.0");
    const none = toIndexEntry({ id: "CVE-2025-0002", lastModified: "2025-01-01T00:00:00.000+00:00", descriptions: [{ lang: "en", value: "Short." }] });
    expect(none && !none.rejected && none.record).toMatchObject({ cvss_score: null, summary: "Short." });
  });
});

// CVE-2026-161271 as NVD served it on 2027-01-02: the maker's versions, and no
// configurations, because NVD hadn't analysed it.
const UNANALYSED: NvdCve = {
  id: "CVE-2026-161271",
  vulnStatus: "Received",
  published: "2026-12-28T22:19:30.823",
  lastModified: "2026-12-29T16:19:58.433",
  descriptions: [{ lang: "en", value: "sshd in OpenSSH before 10.7 does not properly set a rate limit for potentially unwanted log data." }],
  affected: [
    {
      source: "cve@mitre.org",
      affectedData: [{ vendor: "OpenBSD", product: "OpenSSH", defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "10.7", versionType: "custom", status: "affected" }] }],
    },
  ],
};

describe("the maker's versions", () => {
  const matchesOf = (c: NvdCve) => {
    const e = toIndexEntry(c);
    return e && !e.rejected ? e.matches : [];
  };

  it("are read when NVD has no versions of its own", () => {
    expect(matchesOf(UNANALYSED)).toEqual([expect.objectContaining({ vendor: "openbsd", product: "openssh", end_excluding: "10.7", source: "cve@mitre.org" })]);
  });

  it("are left out once NVD gives versions, and NVD's rows carry no source", () => {
    const rows = matchesOf({ ...UNANALYSED, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding: "10.6" }] }] }] });
    expect(rows).toEqual([expect.objectContaining({ end_excluding: "10.6" })]);
    expect(rows[0]).not.toHaveProperty("source");
  });

  it("are read when NVD names the product but no versions", () => {
    const rows = matchesOf({ ...UNANALYSED, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" }] }] }] });
    expect(rows).toEqual([expect.objectContaining({ end_excluding: "10.7", source: "cve@mitre.org" })]);
  });
});

describe("criteriaFromConfigurations", () => {
  it("skips negated nodes and configurations, unparseable criteria and duplicates", () => {
    const rows = criteriaFromConfigurations([
      { negate: true, nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*" }] }] },
      {
        nodes: [
          { negate: true, cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:x:y:2.0:*:*:*:*:*:*:*" }] },
          {
            operator: "AND",
            cpeMatch: [
              { vulnerable: true, criteria: "cpe:2.3:a:x:y:3.0:-:*:*:*:*:*:*" },
              { vulnerable: true, criteria: "garbage" },
              { criteria: "cpe:2.3:a:x:z:1.0:*:*:*:*:*:*:*" },
            ],
          },
          { cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:x:y:3.0:-:*:*:*:*:*:*" }] },
        ],
      },
    ]);
    // The AND node's 3.0 is conditional; the same criterion unconditionally wins.
    expect(rows).toEqual([expect.objectContaining({ exact_version: "3.0", any_update: false, conditional: false })]);
    expect(criteriaFromConfigurations(undefined)).toEqual([]);
  });
});

describe("NVD client", () => {
  it("builds page URLs with lastMod windows in NVD's offset form", () => {
    expect(nvdDate(new Date("2026-11-01T00:00:00Z"))).toBe("2026-11-01T00:00:00.000+00:00");
    expect(nvdPageUrl(2000)).toBe("https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=2000&resultsPerPage=2000");
    const url = new URL(nvdPageUrl(0, { start: new Date("2026-10-01T00:00:00Z"), end: new Date("2026-11-01T00:00:00Z") }));
    expect(url.searchParams.get("lastModStartDate")).toBe("2026-10-01T00:00:00.000+00:00");
    expect(url.searchParams.get("lastModEndDate")).toBe("2026-11-01T00:00:00.000+00:00");
  });

  it("parses a CVE API page and rejects anything else", () => {
    expect(parseNvdPage({ totalResults: 1, startIndex: 0, resultsPerPage: 1, vulnerabilities: [{ cve: REGRESSHION }, {}] })).toEqual({
      totalResults: 1,
      startIndex: 0,
      resultsPerPage: 1,
      cves: [REGRESSHION],
    });
    expect(parseNvdPage({ totalResults: 0, vulnerabilities: [] })).toEqual({ totalResults: 0, startIndex: 0, resultsPerPage: 0, cves: [] });
    expect(parseNvdPage({ message: "oops" })).toBeNull();
    expect(parseNvdPage(null)).toBeNull();
  });

  it("sends the API key and retries when NVD throttles", async () => {
    const sleep = vi.fn(async () => {});
    const fetchImpl = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(new Response("", { status: 403 }))
      .mockRejectedValueOnce(new Error("socket hang up"))
      .mockResolvedValueOnce(new Response(JSON.stringify({ unexpected: true }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), { status: 200 }));
    const page = await fetchNvdPage("https://nvd.test/page", { apiKey: "k", fetchImpl, sleep });
    expect(page.totalResults).toBe(0);
    expect(fetchImpl).toHaveBeenCalledTimes(4);
    const headers = fetchImpl.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers.apiKey).toBe("k");
    expect(sleep.mock.calls.map((c) => (c as unknown[])[0])).toEqual([6000, 12000, 24000]);
  });

  it("gives up at once on a non-retryable status, and after its attempts otherwise", async () => {
    const notFound = vi.fn<FetchLike>().mockResolvedValue(new Response("", { status: 404 }));
    await expect(fetchNvdPage("https://nvd.test", { fetchImpl: notFound, sleep: async () => {} })).rejects.toThrow("NVD answered HTTP 404");
    expect(notFound).toHaveBeenCalledTimes(1);
    const busy = vi.fn<FetchLike>().mockResolvedValue(new Response("", { status: 503 }));
    await expect(fetchNvdPage("https://nvd.test", { fetchImpl: busy, sleep: async () => {}, attempts: 2 })).rejects.toThrow("HTTP 503");
    expect(busy).toHaveBeenCalledTimes(2);
  });

  it("splits a long gap into windows NVD accepts, with an hour's overlap", () => {
    const now = new Date("2026-11-01T00:00:00Z");
    const windows = incrementalWindows(new Date("2026-04-01T00:00:00Z"), now);
    expect(windows).toHaveLength(2);
    expect(windows[0].start.toISOString()).toBe("2026-03-31T23:00:00.000Z");
    expect(windows[0].end.getTime() - windows[0].start.getTime()).toBe(NVD_MAX_RANGE_DAYS * 86_400_000);
    expect(windows[1].end).toEqual(now);
  });
});

// ---- syncCveIndex ----------------------------------------------------------------------

function memoryWriter(initial: CveSyncState | null) {
  let state: CveSyncState | null = initial;
  const written: CveIndexEntry[][] = [];
  const patches: Array<Record<string, unknown>> = [];
  const writer: CveIndexWriter = {
    async readState() {
      return state;
    },
    async writeEntries(entries) {
      written.push(entries);
    },
    async writeState(patch) {
      patches.push(patch);
      state = { ...(state ?? { backfill_started_at: null, backfill_next_index: null, backfill_completed_at: null, last_success_at: null, last_modified_through: null, cve_count: null }), ...patch } as CveSyncState;
    },
    async countRecords() {
      return 42;
    },
  };
  return { writer, written, patches, getState: () => state };
}

function pageResponse(startIndex: number, total: number, cves: NvdCve[]): Response {
  return new Response(JSON.stringify({ totalResults: total, startIndex, resultsPerPage: cves.length, vulnerabilities: cves.map((cve) => ({ cve })) }), { status: 200 });
}

const cve = (n: number): NvdCve => ({ ...REGRESSHION, id: `CVE-2024-${String(n).padStart(5, "0")}` });
const NOW = new Date("2026-11-01T02:50:00Z");

describe("syncCveIndex", () => {
  it("backfills every page, then records completion and where incremental runs start", async () => {
    const { writer, written, getState } = memoryWriter(null);
    const fetchImpl = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(pageResponse(0, 4, [cve(1), cve(2), cve(2)]))
      .mockResolvedValueOnce(pageResponse(3, 4, [{ id: "CVE-2024-00003", vulnStatus: "Rejected" }]));
    const sleep = vi.fn(async () => {});
    const summary = await syncCveIndex(writer, { now: NOW, fetchImpl, sleep });
    expect(summary).toEqual({ mode: "backfill", pages: 2, cves: 3, rejected: 1, criteria: 12, maker: 0, completed: true });
    expect(written[0].map((e) => e.cve_id)).toEqual(["CVE-2024-00001", "CVE-2024-00002"]); // deduplicated
    expect(sleep).toHaveBeenCalledWith(6500); // no key: NVD's anonymous pace
    expect(getState()).toMatchObject({
      backfill_completed_at: NOW.toISOString(),
      backfill_next_index: null,
      last_modified_through: NOW.toISOString(),
      last_success_at: NOW.toISOString(),
      cve_count: 42,
      last_error: null,
    });
  });

  it("pauses a backfill at maxPages and resumes from that index next run", async () => {
    const first = memoryWriter(null);
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(0, 4, [cve(1), cve(2)]));
    const paused = await syncCveIndex(first.writer, { now: NOW, fetchImpl, sleep: async () => {}, maxPages: 1 });
    expect(paused.completed).toBe(false);
    expect(first.getState()).toMatchObject({ backfill_next_index: 2, backfill_completed_at: null, backfill_started_at: NOW.toISOString() });

    const later = new Date("2026-11-02T02:50:00Z");
    const resume = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(2, 4, [cve(3), cve(4)]));
    const second = memoryWriter(first.getState());
    const done = await syncCveIndex(second.writer, { now: later, fetchImpl: resume, sleep: async () => {}, apiKey: "k" });
    expect(done.completed).toBe(true);
    expect(new URL(resume.mock.calls[0][0]).searchParams.get("startIndex")).toBe("2");
    // Changes since the backfill began are the next incremental run's job.
    expect(second.getState()?.last_modified_through).toBe(NOW.toISOString());
  });

  it("runs incrementally from the last successful run once backfilled", async () => {
    const { writer, getState } = memoryWriter({
      backfill_started_at: "2026-10-01T00:00:00Z",
      backfill_next_index: null,
      backfill_completed_at: "2026-10-01T01:00:00Z",
      last_success_at: "2026-10-31T02:50:00Z",
      last_modified_through: "2026-10-31T02:50:00Z",
      cve_count: 1,
    });
    const fetchImpl = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(pageResponse(0, 2001, Array.from({ length: 2000 }, (_, i) => cve(i))))
      .mockResolvedValueOnce(pageResponse(2000, 2001, [cve(9999)]));
    const sleep = vi.fn(async () => {});
    const summary = await syncCveIndex(writer, { now: NOW, fetchImpl, sleep, apiKey: "k" });
    expect(summary).toMatchObject({ mode: "incremental", pages: 2, cves: 2001, completed: true });
    const url = new URL(fetchImpl.mock.calls[0][0]);
    expect(url.searchParams.get("lastModStartDate")).toBe("2026-10-31T01:50:00.000+00:00");
    expect(sleep).toHaveBeenCalledWith(700);
    expect(getState()).toMatchObject({ last_modified_through: NOW.toISOString(), last_success_at: NOW.toISOString() });
  });

  it("records the error and leaves the window unmoved when NVD fails", async () => {
    const before = {
      backfill_started_at: "2026-10-01T00:00:00Z",
      backfill_next_index: null,
      backfill_completed_at: "2026-10-01T01:00:00Z",
      last_success_at: "2026-10-31T02:50:00Z",
      last_modified_through: "2026-10-31T02:50:00Z",
      cve_count: 1,
    };
    const { writer, getState } = memoryWriter(before);
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValue(new Response("", { status: 404 }));
    await expect(syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {} })).rejects.toThrow("HTTP 404");
    expect(getState()).toMatchObject({ last_modified_through: before.last_modified_through, last_success_at: before.last_success_at, last_error: "NVD answered HTTP 404" });
  });

  it("still throws the original error when recording it fails too", async () => {
    const { writer } = memoryWriter(null);
    writer.writeState = async () => {
      throw new Error("db down");
    };
    await expect(syncCveIndex(writer, { now: NOW, fetchImpl: vi.fn<FetchLike>(), sleep: async () => {} })).rejects.toThrow("db down");
    const w2 = memoryWriter(null).writer;
    let calls = 0;
    w2.writeState = async () => {
      if (calls++ > 0) throw new Error("state write failed");
    };
    await expect(
      syncCveIndex(w2, { now: NOW, fetchImpl: vi.fn<FetchLike>().mockResolvedValue(new Response("", { status: 400 })), sleep: async () => {} })
    ).rejects.toThrow("HTTP 400");
  });
});

describe("syncCveIndex rebuild", () => {
  const complete: CveSyncState = {
    backfill_started_at: "2026-10-01T00:00:00Z",
    backfill_next_index: null,
    backfill_completed_at: "2026-10-01T01:00:00Z",
    last_success_at: "2026-10-31T02:50:00Z",
    last_modified_through: "2026-10-31T02:50:00Z",
    cve_count: 1,
  };

  it("re-reads every CVE in one go, marks the maker data complete, and only then touches the state", async () => {
    const { writer, patches, getState } = memoryWriter(complete);
    const fetchImpl = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(pageResponse(0, 3, [cve(1), cve(2)]))
      .mockResolvedValueOnce(pageResponse(2, 3, [UNANALYSED]));
    const summary = await syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {}, rebuild: true });
    expect(summary).toMatchObject({ mode: "rebuild", pages: 2, cves: 3, maker: 1, completed: true });
    expect(new URL(fetchImpl.mock.calls[0][0]).searchParams.has("lastModStartDate")).toBe(false);
    expect(patches).toHaveLength(1);
    // Changes NVD made while it ran are the next nightly run's.
    expect(getState()).toMatchObject({ backfill_completed_at: complete.backfill_completed_at, last_modified_through: NOW.toISOString(), last_success_at: NOW.toISOString(), maker_data_version: MAKER_DATA_VERSION });
  });

  it("leaves the index as it was when a page fails, even one already part-read", async () => {
    const { writer, getState } = memoryWriter(complete);
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(0, 3, [cve(1)])).mockResolvedValue(new Response("", { status: 404 }));
    await expect(syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {}, rebuild: true })).rejects.toThrow("HTTP 404");
    expect(getState()).toEqual(complete);
  });

  it("stops if NVD returns an empty page before the end, instead of calling it complete", async () => {
    const { writer, getState } = memoryWriter(complete);
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(0, 3, [cve(1)])).mockResolvedValue(pageResponse(1, 3, []));
    await expect(syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {}, rebuild: true })).rejects.toThrow(/stopped at 1 of 3/);
    expect(getState()).toEqual(complete);
  });

  it("is an ordinary first build when there is no finished index, and that build has the maker data", async () => {
    const { writer, getState } = memoryWriter(null);
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(0, 1, [UNANALYSED]));
    expect(await syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {}, rebuild: true })).toMatchObject({ mode: "backfill", completed: true });
    expect(getState()).toMatchObject({ maker_data_version: MAKER_DATA_VERSION });
  });

  it("doesn't claim the maker data is complete after a nightly run", async () => {
    const { writer, getState } = memoryWriter(complete);
    await syncCveIndex(writer, { now: NOW, fetchImpl: vi.fn<FetchLike>().mockResolvedValue(pageResponse(0, 1, [UNANALYSED])), sleep: async () => {} });
    expect(getState()).not.toHaveProperty("maker_data_version");
  });
});

describe("chunkForWrite", () => {
  const entry = (n: number, criteria: number): CveIndexEntry => ({
    cve_id: `CVE-2024-${String(n).padStart(5, "0")}`,
    rejected: false,
    record: { cve_id: `CVE-2024-${String(n).padStart(5, "0")}`, cvss_score: null, cvss_version: null, cvss_vector: null, summary: null, published_at: null, last_modified_at: "2024-01-01T00:00:00Z", vuln_status: null },
    matches: Array.from({ length: criteria }, () => ({ part: "a", vendor: "v", product: "p", exact_version: "1", any_update: false, start_including: null, start_excluding: null, end_including: null, end_excluding: null, conditional: false, criteria: "cpe:2.3:a:v:p:1" })),
  });

  it("keeps a small page in one write", () => {
    expect(chunkForWrite([entry(1, 3), entry(2, 3)])).toHaveLength(1);
    expect(chunkForWrite([])).toEqual([]);
  });

  it("splits on rows (a record plus its criteria) without splitting a CVE", () => {
    const chunks = chunkForWrite([entry(1, 4), entry(2, 4), entry(3, 4)], { maxRows: 10, maxCves: 100 });
    expect(chunks.map((c) => c.map((e) => e.cve_id))).toEqual([["CVE-2024-00001", "CVE-2024-00002"], ["CVE-2024-00003"]]);
  });

  it("splits on CVE count, and gives an oversized CVE a write of its own", () => {
    expect(chunkForWrite([entry(1, 0), entry(2, 0), entry(3, 0)], { maxRows: 100, maxCves: 2 }).map((c) => c.length)).toEqual([2, 1]);
    const big = chunkForWrite([entry(1, 1), entry(2, 50), entry(3, 1)], { maxRows: 10, maxCves: 100 });
    expect(big.map((c) => c.map((e) => e.cve_id))).toEqual([["CVE-2024-00001"], ["CVE-2024-00002"], ["CVE-2024-00003"]]);
  });

  it("counts a rejected CVE as one row", () => {
    const rejected = (n: number): CveIndexEntry => ({ cve_id: `CVE-2024-${n}0000`, rejected: true });
    expect(chunkForWrite([rejected(1), rejected(2), rejected(3)], { maxRows: 2, maxCves: 100 }).map((c) => c.length)).toEqual([2, 1]);
  });

  it("is what syncCveIndex uses: a heavy page becomes several writes, each CVE whole", async () => {
    const { writer, written } = memoryWriter(null);
    // REGRESSHION carries 6 criteria, so 400 of them is 2,800 rows: over one write's cap.
    const cves = Array.from({ length: 400 }, (_, i) => cve(i + 1));
    const fetchImpl = vi.fn<FetchLike>().mockResolvedValueOnce(pageResponse(0, 400, cves));
    await syncCveIndex(writer, { now: NOW, fetchImpl, sleep: async () => {} });
    expect(written.length).toBeGreaterThan(1);
    expect(written.flat()).toHaveLength(400);
    for (const chunk of written) expect(chunk.reduce((n, e) => n + 1 + (e.rejected ? 0 : e.matches.length), 0)).toBeLessThanOrEqual(MAX_ROWS_PER_WRITE);
  });
});

describe("parseSyncArgs", () => {
  it("reads the page limit and the rebuild switch", () => {
    expect(parseSyncArgs([])).toEqual({});
    expect(parseSyncArgs(["--max-pages", "200"])).toEqual({ maxPages: 200 });
    expect(parseSyncArgs(["--rebuild"])).toEqual({ rebuild: true });
  });
  it("refuses a bad limit, an unknown option, and a limit on a rebuild, which can't be resumed", () => {
    for (const argv of [["--max-pages"], ["--max-pages", "0"], ["--max-pages", "x"], ["--rebuld"], ["--rebuild", "--max-pages", "5"]]) expect(() => parseSyncArgs(argv)).toThrow();
  });
});
