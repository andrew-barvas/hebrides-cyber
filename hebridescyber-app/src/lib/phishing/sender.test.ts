import { describe, expect, it } from "vitest";
import {
  authorizationProblem,
  buildFromAddress,
  campaignWindowProblem,
  cleanDisplayName,
  decideSend,
  emailDomain,
  normaliseEmail,
  pickSimulationDomain,
  REFUSAL_MESSAGES,
  validateSenderLocalPart,
  type AuthorizationWindow,
  type SendDecisionInput,
} from "./sender";

const NOW = new Date("2026-12-12T12:00:00Z");
const AUTH: AuthorizationWindow = {
  domains: ["acme.test"],
  window_start: "2026-12-01T00:00:00Z",
  window_end: "2026-12-31T00:00:00Z",
  expires_at: "2027-01-31T00:00:00Z",
  revoked_at: null,
};
const live = (over: Partial<Extract<SendDecisionInput, { mode: "live" }>> = {}): SendDecisionInput => ({
  mode: "live",
  to: "staff@acme.test",
  config: { enabled: true, simulationDomains: ["sim.example"] },
  authorization: AUTH,
  templateStatus: "approved",
  campaign: { status: "sending", window_start: "2026-12-10T00:00:00Z", window_end: "2026-12-20T00:00:00Z" },
  now: NOW,
  ...over,
});

describe("emails", () => {
  it("normalises and validates", () => {
    expect(normaliseEmail("  Ann@Acme.TEST ")).toBe("ann@acme.test");
    for (const bad of ["", "ann", "ann@", "@acme.test", "a b@acme.test", "ann@acme", "a<b>@acme.test", null, undefined]) expect(normaliseEmail(bad)).toBeNull();
    expect(emailDomain("ann@Sub.Acme.test")).toBe("sub.acme.test");
    expect(emailDomain("nope")).toBeNull();
  });
});

describe("sender address", () => {
  it("validates the part before the @", () => {
    expect(validateSenderLocalPart("it-servicedesk")).toBeNull();
    expect(validateSenderLocalPart("hr.team_1")).toBeNull();
    for (const bad of ["", "-x", "x-", "Upper", "a b", "a@b", "a..b", "a-_b", "x".repeat(65)]) expect(validateSenderLocalPart(bad)).not.toBeNull();
  });

  it("cleans the display name of header-breaking characters", () => {
    expect(cleanDisplayName('IT "Desk" <x@y>\r\nBcc: z')).toBe("IT Desk x y Bcc: z");
  });

  it("only builds a From on a configured simulation domain, never ours", () => {
    expect(buildFromAddress("IT Desk", "it-desk", "sim.example", ["sim.example"])).toBe('"IT Desk" <it-desk@sim.example>');
    expect(buildFromAddress("", "it-desk", "SIM.example", ["sim.example"])).toBe('"Notifications" <it-desk@sim.example>');
    expect(() => buildFromAddress("x", "it-desk", "other.example", ["sim.example"])).toThrow();
    expect(() => buildFromAddress("x", "it-desk", "hebridescyber.co.uk", ["hebridescyber.co.uk"])).toThrow();
    expect(() => buildFromAddress("x", "Bad Part", "sim.example", ["sim.example"])).toThrow();
  });

  it("picks a stable simulation domain per campaign", () => {
    const d = ["a.example", "b.example"];
    expect(pickSimulationDomain(d, "c1")).toBe(pickSimulationDomain(d, "c1"));
    expect(d).toContain(pickSimulationDomain(d, "c2"));
    expect(pickSimulationDomain([], "c1")).toBeNull();
  });
});

describe("decideSend: test sends", () => {
  it("only ever goes to the signed-in author's own address", () => {
    expect(decideSend({ mode: "test", to: "Me@Acme.test", callerEmail: "me@acme.test" })).toEqual({ ok: true, to: "me@acme.test" });
    expect(decideSend({ mode: "test", to: "someone@acme.test", callerEmail: "me@acme.test" })).toEqual({ ok: false, reason: "test_recipient_not_caller" });
    expect(decideSend({ mode: "test", to: "me@acme.test", callerEmail: null })).toEqual({ ok: false, reason: "test_recipient_not_caller" });
    expect(decideSend({ mode: "test", to: "nope", callerEmail: "nope" })).toEqual({ ok: false, reason: "invalid_recipient" });
  });
});

describe("decideSend: live sends", () => {
  it("allows a covered recipient when everything is in place", () => {
    expect(decideSend(live())).toEqual({ ok: true, to: "staff@acme.test" });
  });

  it("refuses while the flag is off or no simulation domain is set", () => {
    expect(decideSend(live({ config: { enabled: false, simulationDomains: ["sim.example"] } }))).toEqual({ ok: false, reason: "disabled" });
    expect(decideSend(live({ config: { enabled: true, simulationDomains: [] } }))).toEqual({ ok: false, reason: "no_simulation_domain" });
  });

  it("refuses without a current authorisation", () => {
    expect(decideSend(live({ authorization: null }))).toMatchObject({ reason: "no_authorization" });
    expect(decideSend(live({ authorization: { ...AUTH, revoked_at: "2026-12-11T00:00:00Z" } }))).toMatchObject({ reason: "authorization_revoked" });
    expect(decideSend(live({ authorization: { ...AUTH, expires_at: "2026-12-12T11:00:00Z" } }))).toMatchObject({ reason: "authorization_expired" });
    expect(decideSend(live({ authorization: { ...AUTH, window_start: "2026-12-13T00:00:00Z" } }))).toMatchObject({ reason: "outside_authorized_window" });
  });

  it("refuses anyone outside the authorising customer's own domains", () => {
    expect(decideSend(live({ to: "someone@other.test" }))).toMatchObject({ reason: "recipient_outside_authorization" });
    expect(decideSend(live({ to: "someone@sub.acme.test" }))).toMatchObject({ reason: "recipient_outside_authorization" });
  });

  it("refuses an unapproved template or a campaign that isn't sending in its window", () => {
    expect(decideSend(live({ templateStatus: "in_review" }))).toMatchObject({ reason: "template_not_approved" });
    expect(decideSend(live({ campaign: { status: "paused", window_start: "2026-12-10T00:00:00Z", window_end: "2026-12-20T00:00:00Z" } }))).toMatchObject({ reason: "campaign_not_sending" });
    expect(decideSend(live({ campaign: { status: "sending", window_start: "2026-12-13T00:00:00Z", window_end: "2026-12-20T00:00:00Z" } }))).toMatchObject({ reason: "outside_campaign_window" });
  });

  it("has a message for every refusal", () => {
    for (const m of Object.values(REFUSAL_MESSAGES)) expect(m.length).toBeGreaterThan(10);
  });
});

describe("authorisation and campaign windows", () => {
  it("reports authorisation problems", () => {
    expect(authorizationProblem(AUTH, NOW)).toBeNull();
    expect(authorizationProblem(AUTH, new Date("2027-01-15T00:00:00Z"))).toBe("outside_authorized_window");
  });

  it("keeps a campaign inside its authorisation", () => {
    const w = (s: string, e: string) => ({ window_start: new Date(s), window_end: new Date(e) });
    expect(campaignWindowProblem(w("2026-12-10T00:00:00Z", "2026-12-20T00:00:00Z"), AUTH)).toBeNull();
    expect(campaignWindowProblem(w("2026-12-20T00:00:00Z", "2026-12-10T00:00:00Z"), AUTH)).toMatch(/end after/);
    expect(campaignWindowProblem(w("2026-11-20T00:00:00Z", "2026-12-10T00:00:00Z"), AUTH)).toMatch(/inside the authorised/);
    expect(campaignWindowProblem(w("2026-12-10T00:00:00Z", "2026-12-20T00:00:00Z"), { ...AUTH, expires_at: "2026-12-15T00:00:00Z" })).toMatch(/expires/);
    expect(campaignWindowProblem(w("2026-12-10T00:00:00Z", "2026-12-20T00:00:00Z"), { ...AUTH, revoked_at: "x" })).toMatch(/revoked/);
  });
});
