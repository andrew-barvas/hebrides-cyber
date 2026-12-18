import { describe, expect, it } from "vitest";
import {
  activeFilterCount,
  describeFilters,
  EXPOSURE_COLUMNS_ALL,
  exposureWorkStatus,
  filtersToParams,
  FILTER_KEYS,
  MAX_FILTER_VALUES,
  parseExposureQuery,
  parseFilters,
  STARTER_VIEWS,
  storedStatuses,
  toSqlFilters,
  WORK_STATUS_FILTERS,
  type ExposureFilterSet,
} from "./filters";
import { EXPOSURE_STATUSES } from "./transitions";

const ID = "aaaaaaaa-0000-4000-8000-00000000000a";
const ME = "bbbbbbbb-0000-4000-8000-00000000000b";

/** Every filter at once, as a URL holds them. */
const EVERYTHING: Record<string, string> = {
  threat: "nemesiis,big-one",
  verdict: "exposed,possibly_exposed",
  confidence: "high",
  status: "open,mitigated",
  asset_kind: "device,kit_item",
  asset: ID,
  tag: `${ID},none`,
  criticality: "high",
  environment: "production,none",
  assignee: "me",
  deadline: "overdue,due_soon",
  kev: "yes",
  min_epss: "0.5",
  first_seen_from: "2026-12-01",
  first_seen_to: "2026-12-31",
  q: "shop",
};
const parsed = (q: Record<string, string | string[] | undefined>) => {
  const r = parseExposureQuery(q);
  if (!r.ok) throw new Error(r.error);
  return r;
};

describe("exposureWorkStatus", () => {
  it("uses the finding workflow's words, with the two choices made here", () => {
    expect(Object.fromEntries(EXPOSURE_STATUSES.map((s) => [s, exposureWorkStatus(s, false)]))).toEqual({
      open: "open",
      in_progress: "in_progress",
      patched_unverified: "awaiting_validation",
      verified_fixed: "resolved",
      no_longer_seen: "resolved",
      risk_requested: "open",
      risk_accepted: "accepted_risk",
      not_affected: "not_applicable",
    });
    expect(storedStatuses(["not_applicable"])).toEqual(["not_affected"]);
    expect(storedStatuses(["resolved"])).not.toContain("not_affected");
    expect(exposureWorkStatus("open", true)).toBe("mitigated");
    expect(exposureWorkStatus(null, true)).toBeNull();
  });

  it("a mitigation never reads as fixed, accepted or done", () => {
    for (const s of EXPOSURE_STATUSES) if (s !== "open") expect(exposureWorkStatus(s, true)).toBe(exposureWorkStatus(s, false));
  });

  it("turns the words back into exactly the stored statuses that read that way", () => {
    for (const word of WORK_STATUS_FILTERS) {
      const tokens = new Set(storedStatuses([word]));
      for (const s of EXPOSURE_STATUSES) {
        for (const mitigated of [false, true]) {
          // As threat_exposure_matches() names a row.
          const token = s === "open" && mitigated ? "open+mitigated" : s;
          expect([word, token, tokens.has(token)]).toEqual([word, token, exposureWorkStatus(s, mitigated) === word]);
        }
      }
    }
  });
});

describe("the filter schema", () => {
  it("reads every filter from a query string, and writes the same one back", () => {
    const { filters } = parsed(EVERYTHING);
    expect(Object.keys(filters).sort()).toEqual([...FILTER_KEYS].sort());
    expect(filters).toMatchObject({ kev: true, min_epss: 0.5, tag: [ID, "none"], assignee: "me" });
    expect(Object.fromEntries(filtersToParams(filters))).toEqual(EVERYTHING);
    expect(parseFilters(JSON.parse(JSON.stringify(filters)))).toEqual({ ok: true, filters });
    expect(activeFilterCount(filters)).toBe(FILTER_KEYS.length);
  });

  it("takes repeats and lists alike, ignores empty values and drops duplicates", () => {
    expect(parsed({ verdict: ["exposed", "error,exposed"], q: "", kev: undefined }).filters).toEqual({ verdict: ["exposed", "error"] });
    expect(parsed({})).toEqual({ ok: true, filters: {}, sort: "priority", group: null });
    expect(parsed({ sort: "due", group: "tag", kev: "no" })).toMatchObject({ sort: "due", group: "tag", filters: { kev: false } });
  });

  it.each([
    [{ colour: "red" }, /Unknown filter: colour/],
    [{ verdict: "safe" }, /verdict/],
    [{ status: "verified_fixed" }, /status/],
    [{ q: "someone@example.test" }, /email/],
    [{ asset: "1" }, /asset/],
    [{ assignee: "bob" }, /assignee/],
    [{ kev: "maybe" }, /kev/],
    [{ min_epss: "50" }, /min_epss/],
    [{ min_epss: "half" }, /min_epss/],
    [{ first_seen_from: "2026-02-30" }, /first_seen_from/],
    [{ first_seen_from: "2026-12-02", first_seen_to: "2026-12-01" }, /first_seen_to/],
    [{ threat: "../etc" }, /threat/],
    [{ threat: Array.from({ length: MAX_FILTER_VALUES + 1 }, (_, i) => `threat-${i}`).join(",") }, /threat/],
    [{ sort: "size" }, /sort/],
    [{ group: "colour" }, /group/],
  ])("refuses %j rather than ignoring it", (query, message) => {
    const r = parseExposureQuery(query);
    expect(r.ok ? "accepted" : r.error).toMatch(message);
  });

  it("lets a route keep its own parameters", () => {
    expect(parseExposureQuery({ account: ID, cursor: "x" }, ["account", "cursor"]).ok).toBe(true);
    expect(parseExposureQuery({ account: ID }).ok).toBe(false);
    expect(parseFilters(undefined)).toEqual({ ok: true, filters: {} });
  });
});

describe("toSqlFilters", () => {
  it("hands Postgres stored statuses, a person, whole days and a safe pattern", () => {
    const sql = toSqlFilters(parsed(EVERYTHING).filters, ME);
    expect(sql).toEqual({
      threat: ["nemesiis", "big-one"],
      verdict: ["exposed", "possibly_exposed"],
      confidence: ["high"],
      status: ["open", "risk_requested", "open+mitigated"],
      asset_kind: ["device", "kit_item"],
      asset: ID,
      tag: [ID, "none"],
      criticality: ["high"],
      environment: ["production", "none"],
      assignee: ME,
      deadline: ["overdue", "due_soon"],
      kev: true,
      min_epss: 0.5,
      first_seen_from: "2026-12-01T00:00:00Z",
      // The last day counts to its end.
      first_seen_to: "2027-01-01T00:00:00.000Z",
      q: "shop%",
    });
    expect(toSqlFilters({ q: "50%_Off\\" }, ME)).toEqual({ q: "50\\%\\_off\\\\%" });
    expect(toSqlFilters({ assignee: "unassigned" }, ME)).toEqual({ assignee: "unassigned" });
    expect(toSqlFilters({}, ME)).toEqual({});
  });
});

describe("starter views", () => {
  it("are the five in the design, and each is a set of filters the schema takes", () => {
    expect(STARTER_VIEWS.map((v) => v.name)).toEqual(["My open items", "Overdue", "KEV only", "Production", "Couldn't check"]);
    for (const v of STARTER_VIEWS) {
      expect(parseFilters(v.filters)).toEqual({ ok: true, filters: v.filters });
      expect(v.columns.every((c) => EXPOSURE_COLUMNS_ALL.includes(c))).toBe(true);
    }
  });
});

describe("describeFilters", () => {
  const names = { threats: new Map([["nemesiis", "NemesIIS"]]), tags: new Map([[ID, "Finance"]]), people: new Map([[ID, "sam@example.test"]]), assets: new Map([[ID, "shop.example"]]) };
  it("has one line for every filter, in words", () => {
    const chips = describeFilters(parsed(EVERYTHING).filters, names);
    expect(chips.map((c) => c.key).sort()).toEqual([...FILTER_KEYS].sort());
    expect(chips.map((c) => c.text)).toEqual(
      expect.arrayContaining(["Threat: NemesIIS, big-one", "Status: Open, Mitigated", "Tag: Finance, No tags", "Environment: Production, Not set", "Owner: Me", "Deadline: Overdue, Due in 7 days", "KEV listed", "EPSS 50% or more", "First seen to 2026-12-31", 'Asset starts with "shop"', "Asset: shop.example"])
    );
  });

  it("says when it can't name something, and never leaves the filter out", () => {
    const none = { threats: new Map(), tags: new Map(), people: new Map(), assets: new Map() };
    const f: ExposureFilterSet = { tag: [ID], assignee: ID, asset: ID, kev: false };
    expect(describeFilters(f, none).map((c) => c.text)).toEqual(["Asset: one asset", "Tag: a deleted tag", "Owner: someone no longer on the team", "Not KEV listed"]);
    expect(describeFilters({ assignee: "unassigned" }, none)[0].text).toBe("Owner: Unassigned");
    expect(describeFilters({ assignee: ID }, names)[0].text).toBe("Owner: sam@example.test");
  });
});
