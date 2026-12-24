import { describe, expect, it } from "vitest";
import { effectiveInternetFacing, freshEvidence, internetFacingText } from "./internetFacing";

const now = new Date("2026-12-14T12:00:00Z");
const fresh = "2026-12-03T09:00:00Z";
const stale = "2026-11-20T09:00:00Z";

describe("effectiveInternetFacing (§4.3)", () => {
  it("fresh evidence is yes, whatever the manual value", () => {
    expect(effectiveInternetFacing({ derived: true, derivedAt: fresh, manual: null }, now)).toEqual({ value: "yes", basis: "evidence", conflict: false, evidenceAt: fresh });
    expect(effectiveInternetFacing({ derived: true, derivedAt: fresh, manual: true }, now).conflict).toBe(false);
  });

  it("shows a conflict when a person said no but fresh evidence says yes", () => {
    const e = effectiveInternetFacing({ derived: true, derivedAt: fresh, manual: false }, now);
    expect(e).toMatchObject({ value: "yes", basis: "evidence", conflict: true });
    expect(internetFacingText(e)).toBe("Yes. You marked this as not internet-facing, but our scan on 3 December reached it from the internet.");
  });

  it("stale evidence no longer counts, so the manual value decides", () => {
    expect(effectiveInternetFacing({ derived: true, derivedAt: stale, manual: false }, now)).toMatchObject({ value: "no", basis: "manual", conflict: false });
    expect(effectiveInternetFacing({ derived: true, derivedAt: stale, manual: true }, now)).toMatchObject({ value: "yes", basis: "manual" });
    expect(effectiveInternetFacing({ derived: true, derivedAt: stale, manual: null }, now)).toMatchObject({ value: "unknown", basis: "none" });
  });

  it("derived without a date is not evidence", () => {
    expect(effectiveInternetFacing({ derived: true, derivedAt: null, manual: null }, now).value).toBe("unknown");
  });

  it("is unknown with neither, and derived is never read as no", () => {
    expect(effectiveInternetFacing({ derived: null, derivedAt: null, manual: null }, now)).toEqual({ value: "unknown", basis: "none", conflict: false, evidenceAt: null });
    expect(effectiveInternetFacing({ derived: false, derivedAt: fresh, manual: null }, now).value).toBe("unknown");
  });
});

describe("freshEvidence", () => {
  it("is 14 days inclusive, and refuses junk dates", () => {
    expect(freshEvidence("2026-11-30T12:00:00Z", now)).toBe(true);
    expect(freshEvidence("2026-11-30T11:59:59Z", now)).toBe(false);
    expect(freshEvidence("not a date", now)).toBe(false);
    expect(freshEvidence(null, now)).toBe(false);
  });
});

describe("internetFacingText", () => {
  it("says each case in words", () => {
    expect(internetFacingText(effectiveInternetFacing({ derived: true, derivedAt: fresh, manual: null }, now))).toBe("Yes: our scan on 3 December reached it from the internet.");
    expect(internetFacingText({ value: "yes", basis: "evidence", conflict: false, evidenceAt: null })).toBe("Yes: our scan reached it from the internet.");
    expect(internetFacingText(effectiveInternetFacing({ derived: null, derivedAt: null, manual: true }, now))).toBe("Yes: you marked this as internet-facing.");
    expect(internetFacingText(effectiveInternetFacing({ derived: null, derivedAt: null, manual: false }, now))).toBe("No: you marked this as not internet-facing.");
    expect(internetFacingText(effectiveInternetFacing({ derived: null, derivedAt: null, manual: null }, now))).toMatch(/^Unknown:/);
  });
});
