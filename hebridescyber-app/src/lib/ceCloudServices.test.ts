import { describe, expect, it } from "vitest";
import { cloudGap, cloudNotes, cloudServicesSchema, type CloudService } from "./ceCloudServices";

const list = (...services: Array<[string, CloudService["mfa"]]>): CloudService[] => services.map(([name, mfa]) => ({ name, mfa }));

describe("cloud services and two-step sign-in", () => {
  it("finds no gap when every service has it on for everyone, or nothing is listed", () => {
    expect(cloudGap(list(["Microsoft 365", "everyone"]), "user-access.mfa")).toBeNull();
    expect(cloudGap([], "user-access.mfa")).toBeNull();
    expect(cloudGap(null, "user-access.mfa")).toBeNull();
  });

  it("counts a service where only administrators have it against everyone, not against administrators", () => {
    const services = list(["Xero", "admins"], ["Dropbox", "everyone"]);
    expect(cloudGap(services, "user-access.mfa")).toBe("MFA isn't on for everyone who uses Xero");
    expect(cloudGap(services, "user-access.mfa-admins")).toBeNull();
  });

  it("counts a service with it off against both", () => {
    const services = list(["Xero", "off"], ["Acme CRM", "off"]);
    expect(cloudGap(services, "user-access.mfa")).toBe("MFA isn't on for everyone who uses Xero and Acme CRM");
    expect(cloudGap(services, "user-access.mfa-admins")).toBe("MFA isn't on for the administrators of Xero and Acme CRM");
  });

  it("only counts them for a document that goes to someone else", () => {
    const counted = (...args: Parameters<typeof list>) => cloudGap(list(...args), "user-access.mfa", { names: false });
    expect(counted(["Xero", "off"], ["Slack", "everyone"])).toBe("MFA isn't on for everyone who uses 1 of the 2 cloud services listed");
    expect(counted(["Xero", "off"])).toBe("MFA isn't on for everyone who uses the one cloud service listed");
    expect(counted(["Xero", "not_offered"])).toBe("A service on the list does offer MFA, so it can't be listed as one that doesn't");
  });

  it("names a few and counts the rest", () => {
    const services = list(["A", "off"], ["B", "off"], ["C", "off"], ["D", "off"], ["E", "off"]);
    expect(cloudGap(services, "user-access.mfa")).toBe("MFA isn't on for everyone who uses A, B, C and 2 more");
  });

  it("doesn't accept that a well-known service has no MFA, however it's typed", () => {
    expect(cloudGap(list(["microsoft 365 Business", "not_offered"]), "user-access.mfa")).toBe("Microsoft 365 does offer MFA, so it can't be listed as one that doesn't");
    expect(cloudGap(list(["Old Booking Tool", "not_offered"]), "user-access.mfa")).toBeNull();
    // A name that only contains one is someone else's product.
    expect(cloudGap(list(["Slackline Bookings", "not_offered"]), "user-access.mfa")).toBeNull();
  });

  it("says nothing about other questions", () => {
    expect(cloudGap(list(["Xero", "off"]), "malware.protection")).toBeNull();
    expect(cloudNotes(list(["Xero", "unknown"]), "malware.protection")).toEqual([]);
  });

  it("asks for what isn't known, without calling it a gap", () => {
    const services = list(["Xero", "unknown"], ["Old Tool", "not_offered"]);
    expect(cloudGap(services, "user-access.mfa")).toBeNull();
    expect(cloudNotes(services, "user-access.mfa")).toEqual(["Find out whether MFA is on for Xero.", "You say Old Tool doesn't offer MFA. Check, because listing a service that does offer it fails the assessment."]);
  });
});

describe("what can be saved", () => {
  it("trims names and refuses blanks, repeats and too many", () => {
    expect(cloudServicesSchema.parse([{ name: " Xero ", mfa: "off" }])).toEqual([{ name: "Xero", mfa: "off" }]);
    expect(cloudServicesSchema.safeParse([{ name: " ", mfa: "off" }]).success).toBe(false);
    expect(cloudServicesSchema.safeParse(list(["Xero", "off"], ["xero", "everyone"])).success).toBe(false);
    expect(cloudServicesSchema.safeParse(Array.from({ length: 101 }, (_, i) => ({ name: `s${i}`, mfa: "off" }))).success).toBe(false);
    expect(cloudServicesSchema.safeParse([{ name: "Xero", mfa: "maybe" }]).success).toBe(false);
  });
});
