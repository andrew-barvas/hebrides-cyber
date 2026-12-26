import { describe, expect, it } from "vitest";
import { cancelReason, countCancelReasons } from "./cancelReasons";

describe("cancelReason", () => {
  it.each([
    [{ feedback: "too_expensive", reason: "cancellation_requested" }, "too_expensive"],
    [{ feedback: "something_new", reason: null }, "other"],
    [{ feedback: null, reason: "payment_failed" }, "payment_failed"],
    [{ feedback: null, reason: "cancellation_requested" }, "not_given"],
    [null, "not_given"],
    [undefined, "not_given"],
  ])("%j is %s", (details, expected) => expect(cancelReason(details)).toBe(expected));
});

it("counts reasons, most common first", () => {
  expect(countCancelReasons([{ cancel_reason: "unused" }, null, { cancel_reason: "unused" }, {}, { cancel_reason: "unused" }])).toEqual([
    { reason: "unused", count: 3 },
    { reason: "not_recorded", count: 2 },
  ]);
});
