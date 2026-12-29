// @vitest-environment node
import { inflateRawSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { jpeg, jpegDataUrl } from "@/__tests__/helpers/screenshots";
import { renderEngagementReportHtml, type EngagementPdfInput, type EngagementPdfItem } from "./engagementReportPdf";
import { pictureSize, renderHtmlDocx, xmlText } from "./htmlDocx";
import { parseHtml } from "./htmlPdf";
import { crc32, zip } from "./zipWrite";

/** Reads a zip back through its central directory, checking every size and checksum. */
function unzip(file: Buffer): Record<string, Buffer> {
  const end = file.length - 22;
  expect(file.readUInt32LE(end)).toBe(0x06054b50);
  const out: Record<string, Buffer> = {};
  let at = file.readUInt32LE(end + 16);
  for (let i = 0; i < file.readUInt16LE(end + 10); i++) {
    expect(file.readUInt32LE(at)).toBe(0x02014b50);
    const [crc, packed, size, nameLength, local] = [file.readUInt32LE(at + 16), file.readUInt32LE(at + 20), file.readUInt32LE(at + 24), file.readUInt16LE(at + 28), file.readUInt32LE(at + 42)];
    const name = file.toString("utf8", at + 46, at + 46 + nameLength);
    expect(file.readUInt32LE(local)).toBe(0x04034b50);
    const from = local + 30 + file.readUInt16LE(local + 26);
    const data = inflateRawSync(file.subarray(from, from + packed));
    expect([data.length, crc32(data)]).toEqual([size, crc]);
    out[name] = data;
    at += 46 + nameLength;
  }
  expect(at).toBe(end);
  return out;
}
const docOf = async (html: string, opts = {}) => {
  const files = unzip(await renderHtmlDocx(html, opts));
  return { files, xml: files["word/document.xml"].toString("utf8") };
};
/** The words of each paragraph. */
const words = (xml: string) => [...xml.matchAll(/<w:p>(.*?)<\/w:p>/gs)].map((p) => [...p[1].matchAll(/<w:t [^>]*>([^<]*)<\/w:t>|(<w:br\/>)/g)].map((t) => (t[2] ? "\n" : t[1])).join("")).filter(Boolean);

const item = (over: Partial<EngagementPdfItem> = {}): EngagementPdfItem => ({
  host: "a.example", check_id: "headers.hsts", severity: "medium", title: "Missing HSTS", priority: 1, outcome: "confirmed", exploitability_band: "likely", evidence: "Line one\nLine two",
  business_impact: "Visitors can be downgraded.", remediation: "Send the header.", analyst_note: "", attack_refs: [], retest_status: "not_retested", retested_at: null, ...over,
});
const input = (over: Partial<EngagementPdfInput> = {}): EngagementPdfInput => ({
  engagement: { reference: "ENG-1", customer_name: "Acme & Sons", window_start: "2026-12-01T09:00:00Z", window_end: "2026-12-05T17:00:00Z", roe_document_ref: "RoE v2", roe_signed_at: "2026-11-28T10:00:00Z" },
  report: { status: "published", summary: "First.\n\nSecond.", published_at: "2026-12-10T10:00:00Z", acknowledged_at: null },
  items: [item()], inScope: ["a.example"], outOfScope: [], now: new Date("2026-12-18T00:00:00Z"), ...over,
});

describe("zip", () => {
  it("writes files that read back exactly, the same way each time", () => {
    const files = [{ name: "a.txt", data: "hello £" }, { name: "dir/b.bin", data: new Uint8Array(5000).fill(7) }, { name: "empty", data: "" }];
    const got = unzip(zip(files));
    expect(got["a.txt"].toString("utf8")).toBe("hello £");
    expect(got["dir/b.bin"].length).toBe(5000);
    expect(got.empty.length).toBe(0);
    expect(zip(files).equals(zip(files))).toBe(true);
    expect(crc32(Buffer.from("123456789"))).toBe(0xcbf43926);
  });
});

describe("renderHtmlDocx", () => {
  it("says everything the PDF's HTML says", async () => {
    const html = renderEngagementReportHtml(input({ items: [item(), item({ priority: 2, title: "Second <b>finding</b>", severity: "high", attack_refs: [{ id: "T1190", name: "Exploit" }] })] }));
    const { xml } = await docOf(html);
    const squash = (s: string) => s.replace(/\s+/g, "");
    const plain = (n: ReturnType<typeof parseHtml>): string => n.children.map((c) => ("text" in c ? c.text : ["style", "title"].includes(c.tag) ? "" : plain(c))).join("");
    expect(squash(words(xml).join(""))).toBe(squash(xmlText(plain(parseHtml(html)))));
  });

  it("uses real headings, header rows, bullets and line breaks", async () => {
    const { xml } = await docOf(renderEngagementReportHtml(input()));
    expect(xml).toMatch(/<w:pStyle w:val="Title"\/>.*?Security testing report/);
    expect(xml).toMatch(/<w:pStyle w:val="Heading1"\/>.*?Executive summary/);
    expect(xml).toMatch(/<w:pStyle w:val="Heading2"\/>.*?Missing HSTS/);
    expect(xml).toContain("<w:tblHeader/>");
    expect(xml).toMatch(/<w:pStyle w:val="ListBullet"\/><\/w:pPr><w:r><w:t xml:space="preserve">a\.example/);
    expect(words(xml)).toContain("Evidence: Line one\nLine two");
  });

  it("treats text from a tested system as text", async () => {
    const { xml, files } = await docOf(renderEngagementReportHtml(input({ items: [item({ title: "</w:t><w:instrText>", evidence: 'a\u0000b\u000b & "c" <script>x</script>' })] })), { note: "Ours & yours" });
    expect(xml).not.toContain("<w:instrText>");
    expect(xml).not.toContain("<script>");
    expect(xml).toContain("&lt;/w:t&gt;&lt;w:instrText&gt;");
    expect(xml).toContain("ab &amp; &quot;c&quot;");
    expect(xml).toContain("Ours &amp; yours");
    expect(files["docProps/core.xml"].toString()).toContain("Hebrides Cyber security testing report ENG-1");
    // Every tag that opens closes, in order.
    const open: string[] = [];
    for (const [, close, name, self] of xml.matchAll(/<(\/?)([a-zA-Z0-9]+:[a-zA-Z0-9]+)(?:\s[^<>]*?)?(\/?)>/g)) {
      if (close) expect(open.pop()).toBe(name);
      else if (!self) open.push(name);
    }
    expect(open).toEqual([]);
  });

  it("puts a screenshot in with its caption as its description, and says when one couldn't be loaded", async () => {
    const shot = { id: "s", caption: "Login & error", sha256: "x", width: 8, height: 5, created_at: "2026-12-10T00:00:00Z", deleted_at: null };
    const withShot = (src: string | null) => renderEngagementReportHtml(input({ items: [item({ screenshots: [{ ...shot, src } as never] })] }));
    const src = jpegDataUrl(jpeg());
    const { xml, files } = await docOf(withShot(src));
    expect(files["word/media/picture1.jpeg"]).toEqual(Buffer.from(src.split(",")[1], "base64"));
    expect(xml).toContain('descr="Login &amp; error"');
    expect(files["word/_rels/document.xml.rels"].toString()).toContain('Target="media/picture1.jpeg"');
    const without = await docOf(withShot(null));
    expect(without.xml).toContain("could not be loaded");
    expect(without.files).not.toHaveProperty("word/media/picture1.jpeg");
  });

  it("fetches a logo, and leaves out one it can't use", async () => {
    const branding = { name: "Agency Ltd", logoUrl: "https://example.test/logo.png" };
    const png = new Uint8Array(30);
    png.set([0x89, 0x50, 0x4e, 0x47]);
    new DataView(png.buffer).setUint32(16, 320);
    new DataView(png.buffer).setUint32(20, 80);
    const good = await docOf(renderEngagementReportHtml(input({ branding })), { fetchImage: vi.fn(async () => png) });
    // 320 by 80 fits the 160 by 40 logo space at half size.
    expect(good.xml).toContain(`cx="${160 * 9525}" cy="${40 * 9525}"`);
    expect(good.xml).not.toContain("Hebrides Cyber");
    for (const bytes of [null, new TextEncoder().encode("<svg xmlns='x'>not a picture</svg>")]) {
      const { xml } = await docOf(renderEngagementReportHtml(input({ branding })), { fetchImage: async () => bytes });
      expect(xml).not.toContain("<w:drawing>");
      expect(xml).toContain("Agency Ltd");
    }
  });
});

describe("pictureSize", () => {
  it("reads only what it knows", () => {
    expect(pictureSize(new Uint8Array(jpeg()))).toMatchObject({ type: "jpeg", w: expect.any(Number), h: expect.any(Number) });
    expect(pictureSize(new Uint8Array(0))).toBeNull();
    expect(pictureSize(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]))).toBeNull();
  });
});
