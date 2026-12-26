import { describe, expect, it, vi } from "vitest";
import { saveForSure } from "./saveForSure";

const noWait = async () => {};
const answers = (...errors: Array<string | null>) => {
  const write = vi.fn(async () => {
    const message = errors.length > 1 ? errors.shift() : errors[0];
    return { error: message ? { message } : null };
  });
  return write;
};

describe("saveForSure", () => {
  it("writes once when that works", async () => {
    const write = answers(null);
    await saveForSure("it", write, noWait);
    expect(write).toHaveBeenCalledTimes(1);
  });
  it("tries again after a passing fault", async () => {
    const write = answers("down", "down", null);
    await saveForSure("it", write, noWait);
    expect(write).toHaveBeenCalledTimes(3);
  });
  it("throws, saying what was lost, when it never works", async () => {
    const write = answers("down");
    await expect(saveForSure("that the scan finished", write, noWait)).rejects.toThrow("could not save that the scan finished: down");
    expect(write).toHaveBeenCalledTimes(3);
  });
});
