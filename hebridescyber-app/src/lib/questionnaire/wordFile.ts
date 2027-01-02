// Questionnaires in Word (.docx): finding the questions, and writing accepted
// answers back into the sender's own file. Server-only.
//
// We don't keep the file. To fill it in, the customer picks it again, and it is
// used only if it holds exactly the questions we drafted from.
//
// A .docx is a zip, and its text is word/document.xml. Answers are inserted at
// places in that text and everything else is left as it was, so the sender's
// layout, logo and wording come back unchanged. Nothing in the file is run or
// fetched, and a file that unpacks to too much is refused before it is unpacked.
import { strFromU8, strToU8, unzipSync, zipSync } from "fflate";
import { detectQuestionColumn, headerIndex, looksLikeQuestion, MAX_COLUMNS, MAX_ROWS, MAX_UPLOAD_BYTES, type SheetTable } from "./spreadsheet";

const MAIN = "word/document.xml";
const MAX_MAIN_BYTES = 20 * 1024 * 1024;
const MAX_TOTAL_BYTES = 60 * 1024 * 1024;
const MAX_ENTRIES = 2000;
const MAX_QUESTION_CHARS = 4000;

export const WORD_HEADERS = ["Question", "Where it is"];
export const NOT_THIS_FILE = "That isn't the file this questionnaire came from, or it has changed since. Choose the original, or upload the new one as another questionnaire.";

type Result<T> = ({ ok: true } & T) | { ok: false; error: string };
/** `end` is where its closing tag starts and `after` where it stops. `empty`: it is one self-closing tag, `<w:p/>`. */
type Paragraph = { text: string; start: number; end: number; after: number; empty: boolean };
type Cell = { paragraphs: Paragraph[]; text: string; start: number; close: number; box?: Box };
/** A merged cell takes its first column, and the rest of its width is null. */
type Row = Array<Cell | null>;
type Block = { kind: "paragraph"; paragraph: Paragraph } | { kind: "table"; rows: Row[] };
/** A box Word shows "Click or tap here to enter text" in. `block`: it holds whole paragraphs, not
 *  part of one. `cell`: it holds a whole table cell, whose opening this is. */
type Box = { from: number; to: number; block: boolean; cell?: string };
/** Where an answer goes: in place of a box's prompt, into an empty paragraph, or as a new paragraph at a place in the text. */
type Target = { box: Box } | { into: Paragraph } | { at: number };
type Found = { question: string; where: string; target: Target };

const NOT_WORD = "That isn't a Word file (.docx). In Word, choose Save As and pick Word Document (.docx).";
const UNREADABLE = "The Word file couldn't be read. Open it in Word, save it again as .docx and try once more.";

function unpack(bytes: Uint8Array, want: (name: string) => boolean): Result<{ files: Record<string, Uint8Array> }> {
  if (bytes.byteLength === 0) return { ok: false, error: "The file is empty." };
  if (bytes.byteLength > MAX_UPLOAD_BYTES) return { ok: false, error: "The file is larger than 5 MB." };
  // A password-protected .docx isn't a zip either.
  if (bytes[0] !== 0x50 || bytes[1] !== 0x4b) return { ok: false, error: `${NOT_WORD} If it has a password, remove that first.` };
  let total = 0;
  let entries = 0;
  let tooBig = false;
  try {
    // Each entry is unpacked into the size it says it has, so that is the size that counts.
    const files = unzipSync(bytes, {
      filter: (f) => {
        total += f.originalSize;
        if (++entries > MAX_ENTRIES || total > MAX_TOTAL_BYTES || (f.name === MAIN && f.originalSize > MAX_MAIN_BYTES)) tooBig = true;
        return !tooBig && want(f.name);
      },
    });
    if (tooBig) return { ok: false, error: "The Word file is too large once unpacked. Remove large pictures and try again." };
    return files[MAIN] ? { ok: true, files } : { ok: false, error: NOT_WORD };
  } catch {
    return { ok: false, error: UNREADABLE };
  }
}

const ENTITY: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const unescape = (s: string) =>
  s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(amp|lt|gt|quot|apos));/gi, (whole, hex?: string, dec?: string, named?: string) => {
    if (named) return ENTITY[named.toLowerCase()];
    const code = hex ? parseInt(hex, 16) : Number(dec);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
/** Text that can go in a document: escaped, and without the characters XML can't hold. */
const escape = (s: string) =>
  s
    .replace(/[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

const TAG = /<(\/?)w:(tbl|tr|tc|p|t|tab|br|cr|gridSpan|txbxContent|sdt|showingPlcHdr)(?=[\s/>])([^<>]*?)(\/?)>/g;

/** The document's paragraphs, tables and unfilled boxes, in order. A box's prompt isn't counted as text. Null when its tags don't nest as Word writes them. */
function readBlocks(xml: string): { blocks: Block[]; prompts: Box[] } | null {
  const blocks: Block[] = [];
  const prompts: Box[] = [];
  const controls: Array<{ from: number; unfilled: boolean }> = [];
  const open: string[] = [];
  const paragraphs: Paragraph[] = [];
  let rows: Row[] = [];
  let row: Row = [];
  let cell: Cell = { paragraphs: [], text: "", start: 0, close: 0 };
  let span = 1;
  let tables = 0;
  /** Inside a text box, whose words Word writes twice. */
  let boxes = 0;
  let textFrom = -1;
  const finish = (p: Paragraph) => {
    p.text = p.text.replace(/\u00a0/g, " ").trim();
    if (boxes > 0) return;
    if (tables > 0) cell.paragraphs.push(p);
    else blocks.push({ kind: "paragraph", paragraph: p });
  };

  for (const m of xml.matchAll(TAG)) {
    const [whole, slash, name, attributes, selfClosing] = m;
    const at = m.index;
    const inner = paragraphs.at(-1);
    if (name === "tab" || name === "br" || name === "cr") {
      // <w:tab> also sits in a paragraph's settings, where it isn't text.
      if (!slash && inner && open.at(-1) === "p") inner.text += name === "tab" ? " " : "\n";
      continue;
    }
    if (name === "showingPlcHdr") {
      const control = controls.at(-1);
      if (control) control.unfilled = true;
      continue;
    }
    if (name === "sdt") {
      if (selfClosing) continue;
      if (!slash) {
        controls.push({ from: at, unfilled: false });
        continue;
      }
      const control = controls.pop();
      if (!control) return null;
      const inside = xml.slice(control.from, at);
      if (!control.unfilled || boxes > 0 || inside.indexOf("<w:sdt>", 1) > 0) continue;
      const box: Box = { from: control.from, to: at + whole.length, block: /<w:p[\s>]/.test(inside) };
      const cells = inside.match(/<w:tc[\s>]/g)?.length ?? 0;
      if (cells === 0) prompts.push(box);
      // When the box fills a table cell, Word puts it round the cell.
      else if (cells === 1 && tables === 1 && open.at(-1) === "tr") cell.box = { ...box, cell: /<w:tc(?:\s[^<>]*)?>(?:<w:tcPr>[^]*?<\/w:tcPr>|<w:tcPr\/>)?/.exec(inside)![0] };
      continue;
    }
    if (name === "gridSpan") {
      const n = Number(/w:val="(\d{1,3})"/.exec(attributes)?.[1] ?? 1);
      if (tables === 1 && open.at(-1) === "tc") span = Math.min(Math.max(n, 1), MAX_COLUMNS);
      continue;
    }
    if (selfClosing) {
      if (name === "p") finish({ text: "", start: at, end: at + whole.length, after: at + whole.length, empty: true });
      continue;
    }
    if (!slash) {
      open.push(name);
      if (name === "tbl" && boxes === 0 && ++tables === 1) rows = [];
      else if (name === "tr" && boxes === 0 && tables === 1) row = [];
      else if (name === "tc" && boxes === 0 && tables === 1) {
        cell = { paragraphs: [], text: "", start: at, close: 0 };
        span = 1;
      } else if (name === "p") paragraphs.push({ text: "", start: at, end: 0, after: 0, empty: false });
      else if (name === "t") textFrom = at + whole.length;
      else if (name === "txbxContent") boxes++;
      continue;
    }
    if (open.pop() !== name) return null;
    if (name === "t") {
      if (inner && !controls.some((c) => c.unfilled)) inner.text += unescape(xml.slice(textFrom, at));
    } else if (name === "p") {
      const p = paragraphs.pop()!;
      p.end = at;
      p.after = at + whole.length;
      finish(p);
    } else if (name === "txbxContent") boxes--;
    else if (boxes > 0) continue;
    else if (name === "tc" && tables === 1) {
      cell.close = at;
      cell.text = cell.paragraphs.map((p) => p.text).filter(Boolean).join("\n").slice(0, MAX_QUESTION_CHARS);
      row.push(cell, ...Array<null>(span - 1).fill(null));
    } else if (name === "tr" && tables === 1) rows.push(row.slice(0, MAX_COLUMNS));
    else if (name === "tbl" && --tables === 0) blocks.push({ kind: "table", rows });
  }
  return open.length === 0 && controls.length === 0 ? { blocks, prompts } : null;
}

/** Outside a table of questions, only words that plainly ask for something count: a form is also full of instructions. */
const TELLS = /^(\(?(\d[\d.]*|[a-z]{1,3}(?=[.)]))[.)]?\s*)?(please\s+)?(describe|explain|provide|list|state|confirm|outline|detail|specify|summarise|summarize|give|tell us|indicate)\b/i;
const ABOUT_THE_FORM = /\b(this (form|questionnaire|document)|return (it|this|the))\b/i;
const asks = (text: string) => looksLikeQuestion(text) && (text.endsWith("?") || (TELLS.test(text) && !ABOUT_THE_FORM.test(text)));
const ANSWER_HEADER = /\b(answer|response|reply|your comments?|supplier comments?|vendor comments?)\b/i;

const boxIn = (prompts: Box[], from: number, to: number) => prompts.find((b) => b.from >= from && b.to <= to);

function inTable(rows: Row[], name: string, prompts: Box[]): Found[] {
  const width = Math.max(0, ...rows.map((r) => r.length));
  const text = rows.map((r) => Array.from({ length: width }, (_, i) => r[i]?.text ?? ""));
  let head = headerIndex(text);
  if (head < 0) return [];
  // No header row: the first row with two filled cells is already a question.
  if (text.slice(0, head + 1).some((r) => r.some((c) => asks(c)))) head = -1;
  const headers = head < 0 ? text[0].map(() => "") : text[head];
  const body = text.slice(head + 1);
  const { column, confident } = detectQuestionColumn({ headers, rows: body });
  const answers = headers.findIndex((h, i) => i !== column && ANSWER_HEADER.test(h));
  return body.flatMap((r, i) => {
    const row = rows[head + 1 + i];
    const cell = row[column];
    if (!cell || !(confident ? looksLikeQuestion(cell.text) : asks(cell.text))) return [];
    const right = row.slice(column + 1).filter((c): c is Cell => c !== null);
    const into = (answers >= 0 ? row[answers] : null) ?? right.find((c) => c.text === "") ?? cell;
    const box = into.box ?? boxIn(prompts, into.start, into.close);
    const blank = into.text === "" ? into.paragraphs.at(-1) : undefined;
    return [{ question: cell.text, where: `${name}, row ${head + 2 + i}`, target: box ? { box } : blank ? { into: blank } : { at: into.close } }];
  });
}

function findQuestions(xml: string): Found[] | null {
  const read = readBlocks(xml);
  if (!read) return null;
  const { blocks, prompts } = read;
  const found: Found[] = [];
  let tables = 0;
  blocks.forEach((b, i) => {
    if (b.kind === "table") {
      found.push(...inTable(b.rows, `Table ${++tables}`, prompts));
      return;
    }
    const p = b.paragraph;
    if (!asks(p.text)) return;
    const below = blocks[i + 1]?.kind === "paragraph" ? (blocks[i + 1] as { paragraph: Paragraph }).paragraph : undefined;
    const own = boxIn(prompts, p.start, p.after);
    // A box on the question's line or under it, or the blank line under it, is where its answer goes.
    const box = own ?? (below && !asks(below.text) ? prompts.find((b) => b.from >= p.after && b.from < below.after) : undefined);
    const blank = below?.text === "" && !/<w:(drawing|pict|object|sectPr)\b/.test(xml.slice(below.start, below.end)) ? below : undefined;
    found.push({ question: p.text.slice(0, MAX_QUESTION_CHARS), where: "In the text", target: box ? { box } : blank ? { into: blank } : { at: p.after } });
  });
  return found.slice(0, MAX_ROWS);
}

function read(files: Record<string, Uint8Array>): Result<{ xml: string; found: Found[] }> {
  const xml = strFromU8(files[MAIN]);
  // Word never writes either, and both would let text mean something else than it says.
  if (/<!(DOCTYPE|ENTITY|\[CDATA\[)/i.test(xml)) return { ok: false, error: UNREADABLE };
  const found = findQuestions(xml);
  if (!found) return { ok: false, error: UNREADABLE };
  if (found.length === 0) return { ok: false, error: "We found no questions in that Word file. We look for questions in tables, and for lines that end with a question mark or ask you to describe or confirm something." };
  return { ok: true, xml, found };
}

/** The questions in a Word file, as one table. Never throws: a broken file is `ok: false`. */
export function parseWordQuestionnaire(bytes: Uint8Array): Result<{ sheet: SheetTable }> {
  const unpacked = unpack(bytes, (name) => name === MAIN);
  if (!unpacked.ok) return unpacked;
  const got = read(unpacked.files);
  return got.ok ? { ok: true, sheet: { name: null, headers: WORD_HEADERS, rows: got.found.map((f) => [f.question, f.where]) } } : got;
}

const run = (answer: string) => `<w:r>${answer.split(/\r\n|\r|\n/).map((line) => `<w:t xml:space="preserve">${escape(line)}</w:t>`).join("<w:br/>")}</w:r>`;

/**
 * The same file with `answers` (by row) written in. `rows` is what we read from
 * it at upload: a file that reads differently now isn't filled in, because an
 * answer could land beside another question.
 */
export function fillWordQuestionnaire(bytes: Uint8Array, rows: string[][], answers: Map<number, string>): Result<{ file: Uint8Array; filled: number }> {
  const unpacked = unpack(bytes, () => true);
  if (!unpacked.ok) return unpacked;
  const got = read(unpacked.files);
  if (!got.ok) return got.error === UNREADABLE ? got : { ok: false, error: NOT_THIS_FILE };
  const { xml, found } = got;
  if (found.length !== rows.length || found.some((f, i) => f.question !== rows[i][0] || f.where !== rows[i][1])) return { ok: false, error: NOT_THIS_FILE };

  const edits: Array<{ from: number; to: number; text: string }> = [];
  found.forEach(({ target }, i) => {
    const answer = answers.get(i)?.trim();
    if (!answer) return;
    if ("box" in target) {
      const { from, to, block, cell } = target.box;
      const text = block ? `<w:p>${run(answer)}</w:p>` : run(answer);
      edits.push({ from, to, text: cell ? `${cell}${text}</w:tc>` : text });
    } else if ("at" in target) edits.push({ from: target.at, to: target.at, text: `<w:p>${run(answer)}</w:p>` });
    else if (target.into.empty) edits.push({ from: target.into.start, to: target.into.end, text: `<w:p>${run(answer)}</w:p>` });
    else edits.push({ from: target.into.end, to: target.into.end, text: run(answer) });
  });
  edits.sort((a, b) => a.from - b.from);
  let out = "";
  let from = 0;
  for (const e of edits) {
    out += xml.slice(from, e.from) + e.text;
    from = e.to;
  }
  return { ok: true, filled: edits.length, file: zipSync({ ...unpacked.files, [MAIN]: strToU8(out + xml.slice(from)) }) };
}
