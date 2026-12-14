import { describe, expect, it } from "vitest";
import {
  cursorFilter,
  cursorFor,
  decodeCursor,
  effectiveStatuses,
  encodeCursor,
  internetFacingFilter,
  likePrefix,
  parseRegisterQuery,
  quoteValue,
  sortOrder,
} from "./filters";

const id = "11111111-1111-4111-8111-111111111111";

describe("parseRegisterQuery", () => {
  it("accepts every phase 1 filter, single or repeated", () => {
    const r = parseRegisterQuery({
      kind: ["web_host", "device", "web_host"],
      status: "retired",
      criticality: "high",
      environment: ["production", "none"],
      internet_facing: "yes",
      responsible: "unassigned",
      seen_by: "easm",
      last_seen_before: "2026-12-01",
      q: " www ",
      sort: "criticality",
    });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.query).toMatchObject({ kind: ["web_host", "device"], status: ["retired"], criticality: ["high"], environment: ["production", "none"], q: "www", sort: "criticality" });
  });

  it("defaults to name order and hides retired", () => {
    const r = parseRegisterQuery({});
    expect(r.ok && r.query.sort).toBe("name");
    expect(r.ok && effectiveStatuses(r.query)).toEqual(["active", "unknown"]);
  });

  it("drops unknown keys and refuses unknown values", () => {
    const r = parseRegisterQuery({ evil: "x" });
    expect(r.ok && "evil" in r.query).toBe(false);
    expect(parseRegisterQuery({ kind: "cloud" })).toEqual({ ok: false, error: "Invalid filter: kind." });
    expect(parseRegisterQuery({ responsible: "someone@example.com" })).toEqual({ ok: false, error: "Invalid filter: responsible." });
    expect(parseRegisterQuery({ last_seen_before: "1 Dec" })).toEqual({ ok: false, error: "Invalid filter: last_seen_before." });
    expect(parseRegisterQuery({ sort: "open_findings" })).toEqual({ ok: false, error: "Invalid filter: sort." });
    expect(parseRegisterQuery({ q: "x".repeat(101) }).ok).toBe(false);
  });

  it("accepts a team member's id and 'me' for responsible", () => {
    expect(parseRegisterQuery({ responsible: id }).ok).toBe(true);
    expect(parseRegisterQuery({ responsible: "me" }).ok).toBe(true);
  });

  it("refuses a cursor that doesn't decode for its sort", () => {
    expect(parseRegisterQuery({ cursor: "not-a-cursor" })).toEqual({ ok: false, error: "Invalid filter: cursor." });
    const nameCursor = encodeCursor({ s: null, l: "a", i: id });
    expect(parseRegisterQuery({ cursor: nameCursor }).ok).toBe(true);
    expect(parseRegisterQuery({ cursor: nameCursor, sort: "criticality" }).ok).toBe(false);
  });
});

describe("cursors", () => {
  it("round-trip, and validate per sort", () => {
    const c = { s: 2, l: "a, b (c)", i: id };
    expect(decodeCursor(encodeCursor(c), "criticality")).toEqual(c);
    expect(decodeCursor(encodeCursor({ s: 7, l: "a", i: id }), "criticality")).toBeNull();
    expect(decodeCursor(encodeCursor({ s: "2026-12-01T00:00:00Z", l: "a", i: id }), "last_seen")).not.toBeNull();
    expect(decodeCursor(encodeCursor({ s: null, l: "a", i: id }), "last_seen")).not.toBeNull();
    expect(decodeCursor(encodeCursor({ s: "yesterday", l: "a", i: id }), "last_seen")).toBeNull();
    expect(decodeCursor(encodeCursor({ s: null, l: "a", i: "not-a-uuid" }), "name")).toBeNull();
  });

  it("builds the next page's keyset condition for each sort, quoting labels", () => {
    expect(cursorFilter("name", { s: null, l: 'a,"b"', i: id })).toBe(`label.gt."a,\\"b\\"",and(label.eq."a,\\"b\\"",id.gt.${id})`);
    expect(cursorFilter("criticality", { s: 1, l: "x", i: id })).toBe(
      `criticality_rank.lt.1,and(criticality_rank.eq.1,label.gt."x"),and(criticality_rank.eq.1,label.eq."x",id.gt.${id})`
    );
    expect(cursorFilter("last_seen", { s: "2026-12-01T00:00:00Z", l: "x", i: id })).toBe(
      `last_seen_at.lt."2026-12-01T00:00:00Z",last_seen_at.is.null,and(last_seen_at.eq."2026-12-01T00:00:00Z",id.gt.${id})`
    );
    expect(cursorFilter("last_seen", { s: null, l: "x", i: id })).toBe(`and(last_seen_at.is.null,id.gt.${id})`);
  });

  it("takes the cursor from the page's last row", () => {
    const row = { id, label: "a.example", criticality: "high", last_seen_at: "2026-12-01T00:00:00Z" };
    expect(decodeCursor(cursorFor("criticality", row), "criticality")).toEqual({ s: 2, l: "a.example", i: id });
    expect(decodeCursor(cursorFor("last_seen", row), "last_seen")).toEqual({ s: "2026-12-01T00:00:00Z", l: "a.example", i: id });
    expect(decodeCursor(cursorFor("name", row), "name")).toEqual({ s: null, l: "a.example", i: id });
  });

  it("always ends the order on id", () => {
    for (const s of ["name", "criticality", "last_seen"] as const) expect(sortOrder(s).at(-1)?.column).toBe("id");
  });
});

describe("text helpers", () => {
  it("escapes LIKE wildcards in a prefix search", () => {
    expect(likePrefix("50%_off\\")).toBe("50\\%\\_off\\\\%");
  });

  it("quotes a PostgREST value", () => {
    expect(quoteValue('a"b\\c')).toBe('"a\\"b\\\\c"');
  });
});

describe("internetFacingFilter", () => {
  const now = new Date("2026-12-15T00:00:00Z");
  it("matches effectiveInternetFacing's three outcomes", () => {
    expect(internetFacingFilter("yes", now)).toBe(
      'and(internet_facing_derived.is.true,internet_facing_derived_at.gte."2026-12-01T00:00:00.000Z"),internet_facing_manual.is.true'
    );
    expect(internetFacingFilter("no", now)).toBe(
      'and(internet_facing_manual.is.false,or(internet_facing_derived.is.null,internet_facing_derived_at.is.null,internet_facing_derived_at.lt."2026-12-01T00:00:00.000Z"))'
    );
    expect(internetFacingFilter("unknown", now)).toMatch(/^and\(internet_facing_manual\.is\.null,or\(/);
  });
});
