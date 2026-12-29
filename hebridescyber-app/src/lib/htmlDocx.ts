// A report's HTML as a Word document (.docx), beside htmlPdf.ts, which prints
// the same HTML as a PDF. The report templates stay the one source of what a
// report says, so the Word copy can't say something the PDF doesn't.
//
// It writes the parts our engagement report uses: headings, paragraphs, bold,
// line breaks, lists, tables with a header row, the severity label and
// pictures. Real Word headings, header rows and picture descriptions, so a
// screen reader and Word's own navigation work. No macros, links or fields
// other than the page number.
//
// Report text comes from an engineer and from the systems tested, so every
// piece of it is escaped, and characters XML can't hold are dropped.
import { fetchReportImage, isElement, parseHtml, type HtmlElement, type HtmlNode } from "./htmlPdf";
import { zip } from "./zipWrite";

/** A4 with the PDF's margins, in twentieths of a point. */
const PAGE = { w: 11906, h: 16838, marginY: 1020, marginX: 907 };
const CONTENT_W = PAGE.w - PAGE.marginX * 2;
const TWIPS_PER_PX = 15;
const EMU_PER_PX = 9525;
const MAX_IMAGE_PX = Math.floor(CONTENT_W / TWIPS_PER_PX);
const LOGO_PX = { w: 160, h: 40 };

export function xmlText(text: string): string {
  return text
    .replace(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type Picture = { bytes: Uint8Array; type: "jpeg" | "png"; w: number; h: number };

/** The size a JPEG or PNG says it is; null for anything else, which is left out. */
export function pictureSize(b: Uint8Array): Pick<Picture, "type" | "w" | "h"> | null {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (b.length > 24 && v.getUint32(0) === 0x89504e47) return { type: "png", w: v.getUint32(16), h: v.getUint32(20) };
  if (b.length < 4 || v.getUint16(0) !== 0xffd8) return null;
  let at = 2;
  while (at + 9 < b.length) {
    if (b[at] !== 0xff) return null;
    const marker = b[at + 1];
    if (marker === 0xff) {
      at++;
      continue;
    }
    // Start-of-frame markers hold the size; C4, C8 and CC are other things.
    if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) return { type: "jpeg", h: v.getUint16(at + 5), w: v.getUint16(at + 7) };
    at += 2 + v.getUint16(at + 2);
  }
  return null;
}

type Style = { bold?: boolean; colour?: string; label?: string; small?: boolean };
type Ctx = { pictures: Map<string, Picture>; used: Picture[]; /** Pictures placed so far: Word wants a number for each. */ placed: number };

const classes = (el: HtmlElement) => (el.attrs.class ?? "").split(/\s+/);
const BLOCKS = new Set(["html", "body", "div", "p", "h1", "h2", "h3", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td"]);
const SKIPPED = new Set(["head", "style", "script", "title", "meta", "link"]);

function styleOf(el: HtmlElement, from: Style): Style {
  const c = classes(el);
  const s = { ...from };
  if (["b", "strong", "th"].includes(el.tag) || c.includes("draft") || c.includes("brand")) s.bold = true;
  if (c.includes("muted") || c.includes("brand") || c.includes("foot")) s.colour = "475569";
  if (c.includes("draft")) s.colour = "B45309";
  if (c.includes("foot")) s.small = true;
  if (c.includes("sev")) {
    s.bold = true;
    s.colour = "FFFFFF";
    s.label = /#([0-9a-f]{6})/i.exec(el.attrs.style ?? "")?.[1].toUpperCase() ?? "475569";
  }
  return s;
}

function runProps(s: Style): string {
  const p = [s.bold && "<w:b/>", s.label && "<w:caps/>", s.colour && `<w:color w:val="${s.colour}"/>`, (s.small || s.label) && '<w:sz w:val="18"/>', s.label && `<w:shd w:val="clear" w:color="auto" w:fill="${s.label}"/>`].filter(Boolean).join("");
  return p ? `<w:rPr>${p}</w:rPr>` : "";
}

type Run = { text: string; s: Style } | { raw: string } | "break";

function collect(nodes: readonly HtmlNode[], s: Style, ctx: Ctx, out: Run[]): void {
  for (const n of nodes) {
    if (!isElement(n)) out.push({ text: n.text.replace(/\s+/g, " "), s });
    else if (n.tag === "br") out.push("break");
    else if (n.tag === "img") out.push(picture(n, ctx));
    else collect(n.children, styleOf(n, s), ctx, out);
  }
}

function picture(el: HtmlElement, ctx: Ctx): Run {
  const p = ctx.pictures.get(el.attrs.src ?? "");
  if (!p || p.w < 1 || p.h < 1) return { text: "", s: {} };
  const asked = Number(/(?:^|;)\s*width:\s*(\d+)px/.exec(el.attrs.style ?? "")?.[1] ?? 0);
  const logo = classes(el).includes("logo");
  const scale = logo ? Math.min(LOGO_PX.w / p.w, LOGO_PX.h / p.h, 1) : Math.min(asked || p.w, MAX_IMAGE_PX) / p.w;
  const cx = Math.max(1, Math.round(p.w * scale * EMU_PER_PX));
  const cy = Math.max(1, Math.round(p.h * scale * EMU_PER_PX));
  if (!ctx.used.includes(p)) ctx.used.push(p);
  const id = ctx.used.indexOf(p) + 1;
  const n = ++ctx.placed;
  const alt = xmlText(el.attrs.alt ?? "");
  return {
    raw:
      `<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="${cx}" cy="${cy}"/><wp:docPr id="${n}" name="Picture ${n}" descr="${alt}"/>` +
      `<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="${n}" name="Picture ${n}" descr="${alt}"/><pic:cNvPicPr/></pic:nvPicPr>` +
      `<pic:blipFill><a:blip r:embed="picture${id}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
      `<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${cx}" cy="${cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>`,
  };
}

/** One paragraph, or "" when it would be empty. Spaces are collapsed across runs as a browser would. */
function paragraph(nodes: readonly HtmlNode[], s: Style, ctx: Ctx, props = "", keepEmpty = false): string {
  const runs: Run[] = [];
  collect(nodes, s, ctx, runs);
  let atStart = true; // nothing yet on this line, so a space would be stray
  let xml = "";
  for (const [i, r] of runs.entries()) {
    if (r === "break") {
      xml += "<w:r><w:br/></w:r>";
      atStart = true;
    } else if ("raw" in r) {
      xml += r.raw;
      atStart = false;
    } else {
      let text: string = atStart ? r.text.replace(/^ /, "") : r.text;
      const next = runs.slice(i + 1).find((x) => x === "break" || "raw" in x || x.text.trim() !== "");
      if (next === undefined || next === "break") text = text.replace(/ $/, "");
      if (!text) continue;
      if (r.s.label) text = ` ${text} `;
      xml += `<w:r>${runProps(r.s)}<w:t xml:space="preserve">${xmlText(text)}</w:t></w:r>`;
      atStart = text.endsWith(" ") && !r.s.label;
    }
  }
  if (!xml && !keepEmpty) return "";
  return `<w:p>${props ? `<w:pPr>${props}</w:pPr>` : ""}${xml}</w:p>`;
}

const HEADINGS: Record<string, string> = { h1: "Title", h2: "Heading1", h3: "Heading2" };

/** Block content, in order. Text that sits directly in a block becomes its own paragraph. */
function blocks(nodes: readonly HtmlNode[], s: Style, ctx: Ctx): string {
  let xml = "";
  let loose: HtmlNode[] = [];
  const flush = () => {
    xml += paragraph(loose, s, ctx);
    loose = [];
  };
  for (const n of nodes) {
    if (!isElement(n) || !BLOCKS.has(n.tag)) {
      if (!isElement(n) || !SKIPPED.has(n.tag)) loose.push(n);
      continue;
    }
    flush();
    const own = styleOf(n, s);
    if (HEADINGS[n.tag]) xml += paragraph(n.children, own, ctx, `<w:pStyle w:val="${HEADINGS[n.tag]}"/>`);
    else if (n.tag === "li") xml += paragraph(n.children, own, ctx, '<w:pStyle w:val="ListBullet"/>');
    else if (n.tag === "table") xml += table(n, own, ctx);
    else xml += blocks(n.children, own, ctx);
  }
  flush();
  return xml;
}

function rowsOf(el: HtmlElement): HtmlElement[] {
  return el.children.filter(isElement).flatMap((c) => (c.tag === "tr" ? [c] : ["thead", "tbody"].includes(c.tag) ? rowsOf(c) : []));
}

function table(el: HtmlElement, s: Style, ctx: Ctx): string {
  const rows = rowsOf(el).map((r) => r.children.filter(isElement).filter((c) => c.tag === "td" || c.tag === "th"));
  const columns = Math.max(0, ...rows.map((r) => r.length));
  if (columns === 0) return "";
  const width = Math.floor(CONTENT_W / columns);
  const cell = (c: HtmlElement | undefined) => {
    const content = c ? blocks(c.children, styleOf(c, s), ctx) : "";
    // Word calls a cell without a paragraph a damaged file.
    return `<w:tc><w:tcPr><w:tcW w:w="${width}" w:type="dxa"/></w:tcPr>${content || "<w:p/>"}</w:tc>`;
  };
  const row = (cells: HtmlElement[]) => {
    const header = cells.length > 0 && cells.every((c) => c.tag === "th");
    return `<w:tr><w:trPr><w:cantSplit/>${header ? "<w:tblHeader/>" : ""}</w:trPr>${Array.from({ length: columns }, (_, i) => cell(cells[i])).join("")}</w:tr>`;
  };
  return `<w:tbl><w:tblPr><w:tblStyle w:val="ReportTable"/><w:tblW w:w="${width * columns}" w:type="dxa"/><w:tblLayout w:type="fixed"/><w:tblLook w:firstRow="1"/></w:tblPr><w:tblGrid>${`<w:gridCol w:w="${width}"/>`.repeat(columns)}</w:tblGrid>${rows.map(row).join("")}</w:tbl><w:p/>`;
}

function findAll(el: HtmlElement, tag: string): HtmlElement[] {
  return el.children.filter(isElement).flatMap((c) => [...(c.tag === tag ? [c] : []), ...findAll(c, tag)]);
}

const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

const heading = (id: string, name: string, size: number, level: number, before: number) =>
  `<w:style w:type="paragraph" w:styleId="${id}"><w:name w:val="${name}"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="${before}" w:after="80"/>${level < 0 ? "" : `<w:outlineLvl w:val="${level}"/>`}</w:pPr><w:rPr><w:b/><w:color w:val="0B3D5B"/><w:sz w:val="${size}"/></w:rPr></w:style>`;
const STYLES = `${XML}<w:styles ${W}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:eastAsia="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="100" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>${heading("Title", "Title", 40, -1, 0)}${heading("Heading1", "heading 1", 28, 0, 320)}${heading("Heading2", "heading 2", 22, 1, 200)}<w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/><w:pPr><w:numPr><w:numId w:val="1"/></w:numPr><w:spacing w:after="40"/></w:pPr></w:style><w:style w:type="table" w:styleId="ReportTable"><w:name w:val="Report Table"/><w:pPr><w:spacing w:after="0"/></w:pPr><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="D5DDE5"/><w:bottom w:val="single" w:sz="4" w:color="D5DDE5"/><w:insideH w:val="single" w:sz="4" w:color="D5DDE5"/></w:tblBorders><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>`;
const NUMBERING = `${XML}<w:numbering ${W}><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="400" w:hanging="260"/></w:pPr></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>`;
const FOOTER = `${XML}<w:ftr ${W}><w:p><w:pPr><w:jc w:val="right"/></w:pPr><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t xml:space="preserve">Page </w:t></w:r><w:fldSimple w:instr=" PAGE "><w:r><w:rPr><w:sz w:val="16"/></w:rPr><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>`;

export type HtmlDocxOptions = {
  /** A line of our own, under the title block. */
  note?: string;
  /** Fetches an https image (an Agency logo). Null leaves it out. */
  fetchImage?: (url: string) => Promise<Uint8Array | null>;
};

export async function renderHtmlDocx(html: string, opts: HtmlDocxOptions = {}): Promise<Buffer> {
  const root = parseHtml(html);
  const ctx: Ctx = { pictures: new Map(), used: [], placed: 0 };
  for (const src of new Set(findAll(root, "img").map((i) => i.attrs.src ?? ""))) {
    const data = /^data:image\/(?:jpeg|png);base64,(.+)$/.exec(src);
    const bytes = data ? new Uint8Array(Buffer.from(data[1], "base64")) : /^https:\/\//i.test(src) ? await (opts.fetchImage ?? fetchReportImage)(src) : null;
    const size = bytes ? pictureSize(bytes) : null;
    if (bytes && size) ctx.pictures.set(src, { bytes, ...size });
  }

  const titleEl = findAll(root, "title")[0];
  const title = titleEl?.children.map((c) => (isElement(c) ? "" : c.text)).join("").trim() || "Report";
  const [body] = findAll(root, "body");
  const top = (body ?? root).children;
  const headAt = top.findIndex((n) => isElement(n) && classes(n).includes("head"));
  const note = opts.note ? `<w:p><w:r><w:rPr><w:i/></w:rPr><w:t xml:space="preserve">${xmlText(opts.note)}</w:t></w:r></w:p>` : "";
  const content = blocks(top.slice(0, headAt + 1), {}, ctx) + note + blocks(top.slice(headAt + 1), {}, ctx);

  const document =
    `${XML}<w:document ${W} xmlns:r="${REL}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>${content}` +
    `<w:sectPr><w:footerReference w:type="default" r:id="footer"/><w:pgSz w:w="${PAGE.w}" w:h="${PAGE.h}"/><w:pgMar w:top="${PAGE.marginY}" w:right="${PAGE.marginX}" w:bottom="${PAGE.marginY}" w:left="${PAGE.marginX}" w:header="500" w:footer="500" w:gutter="0"/></w:sectPr></w:body></w:document>`;
  const wordType = "application/vnd.openxmlformats-officedocument.wordprocessingml";
  const part = (name: string, type: string) => `<Override PartName="/word/${name}.xml" ContentType="${wordType}.${type}+xml"/>`;
  const rel = (id: string, type: string, target: string) => `<Relationship Id="${id}" Type="${REL}/${type}" Target="${target}"/>`;
  const rels = (inner: string) => `${XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${inner}</Relationships>`;
  const media = ctx.used.map((p, i) => ({ id: `picture${i + 1}`, name: `media/picture${i + 1}.${p.type}`, bytes: p.bytes }));

  return zip([
    { name: "[Content_Types].xml", data: `${XML}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="jpeg" ContentType="image/jpeg"/><Default Extension="png" ContentType="image/png"/>${part("document", "document.main")}${part("styles", "styles")}${part("numbering", "numbering")}${part("footer", "footer")}<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>` },
    { name: "_rels/.rels", data: rels(`${rel("document", "officeDocument", "word/document.xml")}<Relationship Id="core" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>`) },
    { name: "docProps/core.xml", data: `${XML}<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>${xmlText(title)}</dc:title><dc:language>en-GB</dc:language></cp:coreProperties>` },
    { name: "word/document.xml", data: document },
    { name: "word/_rels/document.xml.rels", data: rels(rel("styles", "styles", "styles.xml") + rel("numbering", "numbering", "numbering.xml") + rel("footer", "footer", "footer.xml") + media.map((m) => rel(m.id, "image", m.name)).join("")) },
    { name: "word/styles.xml", data: STYLES },
    { name: "word/numbering.xml", data: NUMBERING },
    { name: "word/footer.xml", data: FOOTER },
    ...media.map((m) => ({ name: `word/${m.name}`, data: m.bytes })),
  ]);
}
