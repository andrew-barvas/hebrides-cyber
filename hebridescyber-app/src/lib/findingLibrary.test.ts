import { describe, expect, it } from "vitest";
import { customerDetails, withoutCustomer } from "./findingLibrary";

const HOSTS = ["portal.example.com", "192.0.2.10", "acme.azurewebsites.net"];

describe("taking the customer out of a finding's wording", () => {
  it.each([
    ["https://portal.example.com/orders?id=4 lets anyone in.", "[the system] lets anyone in."],
    ["PORTAL.example.com and mail.example.com", "[the system] and [the system]"],
    ["Anyone at example.com.", "Anyone at [the system]."],
    ["Reach 192.0.2.10:8443 or 10.4.4.4", "Reach [the system] or [the system]"],
    ["Ask jo.bloggs@example.org first", "Ask [an email address] first"],
    ["Open acme.azurewebsites.net", "Open [the system]"],
  ])("%s", (before, after) => {
    expect(withoutCustomer(before, HOSTS)).toBe(after);
    expect(customerDetails([before], HOSTS)).toBe(true);
    expect(customerDetails([after], HOSTS)).toBe(false);
  });

  it.each(["%", "a", "a.", "1.", "a@", "http://"])("stays quick on very long text made of %s", (bit) => {
    const text = bit.repeat(100_000 / bit.length);
    const started = performance.now();
    withoutCustomer(text, HOSTS);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("leaves ordinary advice alone", () => {
    const advice = "Bind it to 127.0.0.1, block 169.254.169.254, use TLS 1.2.3, see https://owasp.org/x and *.azurewebsites.net, notexample.com.";
    expect(withoutCustomer(advice, HOSTS)).toBe(advice);
    expect(customerDetails([advice], HOSTS)).toBe(false);
  });
});
