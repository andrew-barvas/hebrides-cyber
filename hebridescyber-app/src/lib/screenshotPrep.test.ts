// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fitWithin, pastedPicture, prepareScreenshot } from "./screenshotPrep";

const close = vi.fn();
let encoded: (quality: number) => string;
const draw = { fillStyle: "", fillRect: vi.fn(), drawImage: vi.fn() };

beforeEach(() => {
  encoded = () => "data:image/jpeg;base64,AAAA";
  vi.stubGlobal("createImageBitmap", vi.fn(async () => ({ width: 4000, height: 1000, close })));
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(draw as never);
  vi.spyOn(HTMLCanvasElement.prototype, "toDataURL").mockImplementation((_type, q) => encoded(q as number));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("fitWithin", () => {
  it("shrinks to the longest side and never enlarges", () => {
    expect(fitWithin(4000, 1000)).toEqual({ width: 2000, height: 500 });
    expect(fitWithin(1000, 4000)).toEqual({ width: 500, height: 2000 });
    expect(fitWithin(640, 480)).toEqual({ width: 640, height: 480 });
    expect(fitWithin(9000, 1)).toEqual({ width: 2000, height: 1 });
  });
});

describe("prepareScreenshot", () => {
  it("redraws the picture smaller, on white", async () => {
    expect(await prepareScreenshot(new Blob(["x"]))).toEqual({ ok: true, dataUrl: "data:image/jpeg;base64,AAAA" });
    expect(draw.fillRect).toHaveBeenCalledWith(0, 0, 2000, 500);
    expect(draw.drawImage).toHaveBeenCalledWith(expect.anything(), 0, 0, 2000, 500);
  });

  it("lowers the quality until it is under 1 MB, and says so when it never is", async () => {
    const big = `data:image/jpeg;base64,${"A".repeat(1_500_000)}`;
    encoded = (q) => (q > 0.7 ? big : "data:image/jpeg;base64,BBBB");
    expect(await prepareScreenshot(new Blob(["x"]))).toMatchObject({ dataUrl: "data:image/jpeg;base64,BBBB" });
    encoded = () => big;
    expect(await prepareScreenshot(new Blob(["x"]))).toMatchObject({ ok: false, error: expect.stringContaining("1 MB") });
  });

  it("refuses what isn't a picture, and a browser that can't redraw one", async () => {
    vi.stubGlobal("createImageBitmap", vi.fn(async () => Promise.reject(new Error("bad"))));
    expect(await prepareScreenshot(new Blob(["x"]))).toMatchObject({ ok: false, error: expect.stringContaining("PNG or JPEG") });
    vi.stubGlobal("createImageBitmap", vi.fn(async () => ({ width: 1, height: 1, close })));
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    expect(await prepareScreenshot(new Blob(["x"]))).toMatchObject({ ok: false });
  });
});

it("takes the picture from what was pasted, and nothing else", () => {
  const png = { type: "image/png" };
  expect(pastedPicture([{ type: "text/plain" }, png])).toBe(png);
  expect(pastedPicture([{ type: "text/plain" }])).toBeNull();
  expect(pastedPicture(null)).toBeNull();
});
