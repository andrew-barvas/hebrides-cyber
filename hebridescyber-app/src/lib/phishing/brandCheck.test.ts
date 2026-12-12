import { describe, expect, it } from "vitest";
import { BRAND_LIST, checkTemplateBrands, describeBrandMatch, findBrands, foldForBrandCheck } from "./brandCheck";

describe("foldForBrandCheck", () => {
  it("folds look-alikes, accents and invisible characters", () => {
    expect(foldForBrandCheck("Micr0s0ft")).toBe("microsoft");
    expect(foldForBrandCheck("Pay​Pal")).toBe("paypal");
    expect(foldForBrandCheck("Bärclays")).toBe("barclays");
    expect(foldForBrandCheck("P a y P a l")).toBe("paypal");
    expect(foldForBrandCheck("H.M.R.C")).toBe("hmrc");
  });
});

describe("findBrands", () => {
  it("finds brands, government bodies and banks", () => {
    expect(findBrands("Your HMRC tax refund", "subject").map((m) => m.brand)).toEqual(["HMRC"]);
    expect(findBrands("Sign in to your Micr0soft 365 account", "body").map((m) => m.brand)).toEqual(["Microsoft"]);
    expect(findBrands("Your DHL parcel", "subject")[0]).toEqual({ brand: "DHL", field: "subject", term: "dhl" });
    expect(findBrands("barclays security team", "sender name").map((m) => m.brand)).toEqual(["Barclays"]);
    expect(findBrands("visit login.paypal.com now", "body").map((m) => m.brand)).toEqual(["PayPal"]);
    expect(findBrands("see gov.uk", "body").map((m) => m.brand)).toEqual(["GOV.UK"]);
  });

  it("matches everyday words only when written as the brand", () => {
    expect(findBrands("A clear sky and wise words about sage", "body")).toEqual([]);
    expect(findBrands("Your Sky bill", "body").map((m) => m.brand)).toEqual(["Sky"]);
    expect(findBrands("the outlook for next year", "body")).toEqual([]);
    expect(findBrands("Open Outlook", "body").map((m) => m.brand)).toEqual(["Microsoft"]);
    expect(findBrands("Your EE bill", "body").map((m) => m.brand)).toEqual(["EE"]);
    expect(findBrands("feel free", "body")).toEqual([]);
  });

  it("doesn't match inside longer words", () => {
    expect(findBrands("the laws of nature", "body")).toEqual([]);
    expect(findBrands("evrything", "body")).toEqual([]);
  });

  it("ignores the customer's own company name", () => {
    expect(findBrands("Message from Tesco Stores Ltd", "body", "Tesco Stores Ltd")).toEqual([]);
    expect(findBrands("Message from Tesco", "body", "Ac")).toHaveLength(1);
  });

  it("returns nothing for empty text", () => {
    expect(findBrands("", "body")).toEqual([]);
  });
});

describe("checkTemplateBrands", () => {
  it("checks every field staff would see, including the sender address", () => {
    const m = checkTemplateBrands({ subject: "Invoice", senderName: "Accounts", senderLocalPart: "paypal-billing", bodyText: "Hi from NatWest" });
    expect(m.map((x) => `${x.field}:${x.brand}`)).toEqual(["sender address:PayPal", "body:NatWest"]);
    expect(describeBrandMatch(m[0])).toContain("can't imitate real brands");
  });

  it("passes a generic internal email", () => {
    expect(checkTemplateBrands({ subject: "Updated holiday policy", senderName: "HR Team", senderLocalPart: "hr-team", bodyText: "Please read the policy." })).toEqual([]);
  });

  it("has a curated list with no empty entries", () => {
    for (const b of BRAND_LIST) expect(b.terms.length + (b.exact?.length ?? 0)).toBeGreaterThan(0);
  });
});
