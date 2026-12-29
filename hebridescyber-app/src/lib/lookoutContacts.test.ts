import { describe, expect, it } from "vitest";
import { changedFields, checkContact, freePlaces, ordinal, sortContacts, urgentLabel, type LookoutContact } from "./lookoutContacts";

const contact = (over: Partial<LookoutContact> = {}): LookoutContact => ({ id: "a", name: "Mairi", role: "", email: "mairi@firm.test", phone: "01851 700 000", gets_reports: false, urgent_order: null, ...over });
const error = (over: Record<string, unknown>) => {
  const r = checkContact({ ...contact(), ...over });
  return r.ok ? null : r.error;
};

describe("checkContact", () => {
  it("tidies what was typed and keeps nothing else", () => {
    expect(checkContact({ id: "x", owner: "someone", name: "  Mairi \n Macleod ", email: " mairi@firm.test ", phone: "", gets_reports: true })).toEqual({
      ok: true,
      contact: { name: "Mairi Macleod", role: "", email: "mairi@firm.test", phone: null, gets_reports: true, urgent_order: null },
    });
  });

  it("needs a name, and a way to reach them that fits what they're for", () => {
    expect(error({ name: " " })).toMatch(/name/);
    expect(error({ email: "", phone: "" })).toMatch(/email address or a phone/);
    expect(error({ email: "", gets_reports: true })).toMatch(/Add an email/);
    expect(error({ phone: null, urgent_order: 1 })).toMatch(/Add a phone/);
    expect(error({ urgent_order: 1, gets_reports: true })).toBeNull();
  });

  it.each(["nobody", "a@b", "a@b.test,c@d.test", "A <a@b.test>", "a@b.test c@d.test", "a@.test", "a@b..test", `${"a".repeat(250)}@b.test`])("refuses the email %s", (email) => {
    expect(error({ email })).toMatch(/email address/);
  });

  it.each(["01851 700000", "+44 (0)1851 700-000", "020 7946 0000 ext 12", "02079460000x3"])("takes the phone number %s", (phone) => {
    expect(error({ phone })).toBeNull();
  });
  it.each(["123", "ring reception", "01851 700000; 01851 700001", "ext 1234567", "0".repeat(41)])("refuses the phone number %s", (phone) => {
    expect(error({ phone })).toMatch(/phone number/);
  });

  it("refuses the wrong kind of value, and a place off the list", () => {
    expect(checkContact(null).ok).toBe(false);
    expect(checkContact("Mairi").ok).toBe(false);
    expect(error({ name: 5 })).toMatch(/right form/);
    expect(error({ gets_reports: "yes" })).toMatch(/right form/);
    for (const urgent_order of [0, 11, 1.5, "1"]) expect(error({ urgent_order })).toMatch(/call order/);
    expect(error({ name: "a".repeat(121) })).toMatch(/120/);
    expect(error({ role: "a".repeat(121) })).toMatch(/120/);
  });
});

describe("the call order", () => {
  const list = [contact({ id: "z", name: "Zoe" }), contact({ id: "b", name: "Bob", urgent_order: 2 }), contact({ id: "c", name: "Cat" }), contact({ id: "a", name: "Ann", urgent_order: 1 })];

  it("puts the call list first, in order, then everyone else by name", () => {
    expect(sortContacts(list).map((c) => c.name)).toEqual(["Ann", "Bob", "Cat", "Zoe"]);
    expect(list[0].name).toBe("Zoe"); // the caller's own list is left alone
  });

  it("offers only the places nobody else has", () => {
    expect(freePlaces(list)).toEqual([3, 4, 5, 6, 7, 8, 9, 10]);
    expect(freePlaces(list, "b")[0]).toBe(2);
  });

  it("says each place in words", () => {
    expect([1, 2, 3, 4, 11, 12, 13, 21].map(ordinal)).toEqual(["1st", "2nd", "3rd", "4th", "11th", "12th", "13th", "21st"]);
    expect(urgentLabel(1)).toBe("Ring 1st");
    expect(urgentLabel(null)).toBe("Not on the call list");
  });
});

it("names what changed, without the details", () => {
  expect(changedFields(contact(), contact({ email: "new@firm.test", urgent_order: 1 }))).toEqual(["email", "urgent_order"]);
});
