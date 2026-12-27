import { expect, it } from "vitest";
import { supportReference } from "./support";

it("gives an enquiry the same short reference every time", () => {
  expect(supportReference("1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")).toBe("HC-1A2B3C4D");
});
