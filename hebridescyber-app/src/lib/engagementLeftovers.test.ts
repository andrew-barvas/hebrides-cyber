import { describe, expect, it } from "vitest";
import { leftBehind, leftBehindText, leftoverOutcome, type Leftover } from "./engagementLeftovers";

const one = (over: Partial<Leftover> = {}): Leftover => ({ id: "l1", host: "shop.example", kind: "account", what: "the account test-1", how_to_remove: "Users, then Delete", status: "removed", status_at: "2027-01-03T10:00:00Z", created_at: "2027-01-02T10:00:00Z", ...over });

describe("what a report keeps", () => {
  it("is null for an empty list, so no report says nothing was left", () => {
    expect(leftBehind([])).toBeNull();
    expect(leftBehindText(null)).toEqual([]);
    expect(leftBehindText(undefined)).toEqual([]);
  });

  it("leaves out ids and how to remove it", () => {
    expect(leftBehind([one()])).toEqual([{ host: "shop.example", kind: "account", what: "the account test-1", status: "removed", status_at: "2027-01-03T10:00:00Z" }]);
  });

  it("says what each was, where, and what became of it", () => {
    expect(leftBehindText([one(), one({ kind: "file", what: "test.txt in /uploads.", status: "asked" }), one({ kind: "data", what: "order 1002", status: "customer_removed" })])).toEqual([
      "Test account on shop.example: the account test-1. We removed it on 3 Jan 2027.",
      "Uploaded file on shop.example: test.txt in /uploads. We asked you to remove it on 3 Jan 2027.",
      "Test data on shop.example: order 1002. You told us you removed it on 3 Jan 2027.",
    ]);
  });
});

it("never calls something removed while it is still there", () => {
  expect(leftoverOutcome(one({ status: "there" }))).toMatch(/^Still there/);
});
