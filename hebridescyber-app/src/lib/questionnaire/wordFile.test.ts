// @vitest-environment node
import { randomBytes } from "node:crypto";
import { strFromU8, strToU8, unzipSync, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { questionRows } from "./spreadsheet";
import { fillWordQuestionnaire, NOT_THIS_FILE, parseWordQuestionnaire } from "./wordFile";

const p = (text: string) => `<w:p w:rsidR="00A1"><w:pPr><w:tabs><w:tab w:val="left"/></w:tabs></w:pPr>${text ? `<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">${text}</w:t></w:r>` : ""}</w:p>`;
const cell = (content: string, span = 1) => `<w:tc><w:tcPr><w:tcW w:w="100"/>${span > 1 ? `<w:gridSpan w:val="${span}"/>` : ""}</w:tcPr>${content}</w:tc>`;
const row = (...cells: string[]) => `<w:tr><w:trPr/>${cells.join("")}</w:tr>`;
const table = (...rows: string[]) => `<w:tbl><w:tblPr/><w:tblGrid/>${rows.join("")}</w:tbl>`;
const doc = (...body: string[]) => `<?xml version="1.0"?><w:document xmlns:w="w"><w:body>${body.join("")}<w:sectPr/></w:body></w:document>`;
const docx = (xml: string, more: Record<string, Uint8Array> = {}) => zipSync({ "[Content_Types].xml": strToU8("<Types/>"), "word/document.xml": strToU8(xml), "word/media/logo.png": new Uint8Array([1, 2, 3]), ...more });
const questions = (xml: string) => {
  const r = parseWordQuestionnaire(docx(xml));
  return r.ok ? r.sheet.rows : r.error;
};
const filled = (xml: string, answers: Array<[number, string]>) => {
  const r = fillWordQuestionnaire(docx(xml), questions(xml) as string[][], new Map(answers));
  if (!r.ok) throw new Error(r.error);
  return { ...r, files: unzipSync(r.file), xml: strFromU8(unzipSync(r.file)["word/document.xml"]) };
};

const FORM = doc(
  p("Supplier security questionnaire"),
  p("Please complete this form and return it within ten days."),
  table(
    row(cell(p("Ref")), cell(p("Question")), cell(p("Response"))),
    row(cell(p("Access control"), 3)),
    row(cell(p("1.1")), cell(p("Is multi-factor authentication enforced?")), cell(p(""))),
    row(cell(p("1.2")), cell(p("Do you keep backups &amp; test them?")), cell(p("Yes / No"))),
  ),
  p("2. Describe how you manage your suppliers."),
  p(""),
  p("Do you hold cyber insurance?"),
  p("We will treat your answers as confidential."),
);

describe("finding the questions in a Word file", () => {
  it("reads tables and the lines between them, and leaves headings and instructions out", () => {
    expect(questions(FORM)).toEqual([
      ["Is multi-factor authentication enforced?", "Table 1, row 3"],
      ["Do you keep backups & test them?", "Table 1, row 4"],
      ["2. Describe how you manage your suppliers.", "In the text"],
      ["Do you hold cyber insurance?", "In the text"],
    ]);
  });

  it("gives every question its own row, as the drafting step reads them", () => {
    const rows = questions(FORM) as string[][];
    expect(questionRows(rows, 0).map((q) => q.rowIndex)).toEqual([0, 1, 2, 3]);
  });

  it("finds questions in a table with no heading row", () => {
    expect(questions(doc(table(row(cell(p("Do you train your staff?")), cell(p(""))), row(cell(p("Do you patch within 14 days?")), cell(p(""))))))).toEqual([
      ["Do you train your staff?", "Table 1, row 1"],
      ["Do you patch within 14 days?", "Table 1, row 2"],
    ]);
  });

  it("joins a question Word has split up, and ignores text boxes and tables inside cells", () => {
    const split = `<w:p><w:r><w:t>Do you encrypt</w:t></w:r><w:r><w:tab/><w:t>laptops</w:t></w:r><w:r><w:t>?</w:t><w:txbxContent>${p("Is this a text box question?")}</w:txbxContent></w:r></w:p>`;
    expect(questions(doc(split, table(row(cell(p("Question")), cell(p("Answer"))), row(cell(p("Is every laptop encrypted?")), cell(table(row(cell(p("Is this one nested here?")))) + p(""))))))).toEqual([
      ["Do you encrypt laptops?", "In the text"],
      ["Is every laptop encrypted?", "Table 1, row 2"],
    ]);
  });

  it("says why a file can't be used", () => {
    expect(questions(doc(p("Terms and conditions of supply apply.")))).toMatch(/found no questions/);
    expect(questions("<w:document><w:body><w:p></w:body>")).toMatch(/couldn't be read/);
    expect(questions(`<!DOCTYPE x [<!ENTITY a "b">]>${FORM}`)).toMatch(/couldn't be read/);
    for (const bytes of [strToU8("%PDF-1.7"), zipSync({ "xl/workbook.xml": strToU8("<x/>") })]) expect(parseWordQuestionnaire(bytes)).toEqual({ ok: false, error: expect.stringContaining("isn't a Word file") });
    expect(parseWordQuestionnaire(new Uint8Array())).toEqual({ ok: false, error: "The file is empty." });
    expect(parseWordQuestionnaire(new Uint8Array([0x50, 0x4b, 3, 4, 9]))).toEqual({ ok: false, error: expect.stringContaining("couldn't be read") });
  });

  it("refuses a small file that unpacks to a huge one", () => {
    const big = docx(FORM, { "word/media/a.bin": randomBytes(64 * 1024) });
    // What the last entry says it unpacks to: about 1000 times its size, the most a zip can. Really zipping 61 MB takes seconds.
    new DataView(big.buffer, big.byteOffset).setUint32(Buffer.from(big).lastIndexOf("PK\x01\x02") + 24, 61 * 1024 * 1024, true);
    expect(parseWordQuestionnaire(big)).toEqual({ ok: false, error: expect.stringContaining("too large once unpacked") });
  });
});

describe("writing answers back into the Word file", () => {
  it("puts each answer where the form wants it and changes nothing else", () => {
    const out = filled(FORM, [[0, "Yes, for everyone"], [1, "Yes\nTested monthly"], [2, "We keep a register"], [3, "Yes"]]);
    expect(out.filled).toBe(4);
    const run = (t: string) => `<w:r><w:t xml:space="preserve">${t}</w:t></w:r>`;
    const blank = p("");
    const expected = FORM.replace(blank, blank.replace("</w:p>", `${run("Yes, for everyone")}</w:p>`))
      .replace(p("Yes / No"), `${p("Yes / No")}<w:p><w:r><w:t xml:space="preserve">Yes</w:t><w:br/><w:t xml:space="preserve">Tested monthly</w:t></w:r></w:p>`)
      .replace(`${p("2. Describe how you manage your suppliers.")}${blank}`, `${p("2. Describe how you manage your suppliers.")}${blank.replace("</w:p>", `${run("We keep a register")}</w:p>`)}`)
      .replace(p("Do you hold cyber insurance?"), `${p("Do you hold cyber insurance?")}<w:p>${run("Yes")}</w:p>`);
    expect(out.xml).toBe(expected);
    expect(Object.keys(out.files)).toEqual(["[Content_Types].xml", "word/document.xml", "word/media/logo.png"]);
    expect([...out.files["word/media/logo.png"]]).toEqual([1, 2, 3]);
  });

  it("leaves an unanswered question alone, and fills an empty cell written as one tag", () => {
    const xml = doc(table(row(cell(p("Question")), cell(p("Answer"))), row(cell(p("Do you patch your servers?")), cell("<w:p/>")), row(cell(p("Do you scan your servers?")), cell("<w:p/>"))));
    expect(filled(xml, [[1, "Weekly"]]).xml).toBe(xml.replace(/<w:p\/>(?![^]*<w:p\/>)/, '<w:p><w:r><w:t xml:space="preserve">Weekly</w:t></w:r></w:p>'));
  });

  it("replaces the prompt in a box, wherever the form puts one", () => {
    const box = (content: string, unfilled = true) => `<w:sdt><w:sdtPr>${unfilled ? "<w:showingPlcHdr/>" : ""}<w:text/></w:sdtPr><w:sdtContent>${content}</w:sdtContent></w:sdt>`;
    const prompt = "<w:r><w:t>Click or tap here to enter text.</w:t></w:r>";
    const answer = (n: number) => `<w:r><w:t xml:space="preserve">A${n}</w:t></w:r>`;
    const form = (a: string, b: string, c: string, d: string) =>
      doc(
        table(row(cell(p("Question")), cell(p("Answer"))), row(cell(p("Do you patch your servers?")), cell(a)), row(cell(p("Do you scan your servers?")), cell(box(p("Already answered"), false)))),
        `<w:p><w:r><w:t xml:space="preserve">Do you train your staff? </w:t></w:r>${b}</w:p>`,
        p("Do you hold cyber insurance?"),
        c,
        p("Do you keep offline backups?"),
        `<w:p><w:r><w:t>Answer: </w:t></w:r>${d}</w:p>`,
      );
    const xml = form(box(`<w:p>${prompt}</w:p>`), box(prompt), box(`<w:p>${prompt}</w:p>`), box(prompt));
    expect((questions(xml) as string[][]).map((r) => r[0])).toEqual(["Do you patch your servers?", "Do you scan your servers?", "Do you train your staff?", "Do you hold cyber insurance?", "Do you keep offline backups?"]);
    expect(filled(xml, [[0, "A0"], [2, "A2"], [3, "A3"], [4, "A4"]]).xml).toBe(form(`<w:p>${answer(0)}</w:p>`, answer(2), `<w:p>${answer(3)}</w:p>`, answer(4)));
  });

  it("replaces the prompt when Word has put the box round the whole cell", () => {
    const wrapped = (inner: string) => `<w:sdt><w:sdtPr><w:showingPlcHdr/><w:text/></w:sdtPr><w:sdtContent>${inner}</w:sdtContent></w:sdt>`;
    const form = (a: string) => doc(table(row(cell(p("Question")), cell(p("Answer"))), row(cell(p("Do you patch your servers?")), a)));
    const xml = form(wrapped(cell(p("Click or tap here to enter text."))));
    expect(filled(xml, [[0, "Weekly"]]).xml).toBe(form(cell('<w:p><w:r><w:t xml:space="preserve">Weekly</w:t></w:r></w:p>')));
  });

  it("writes an answer as text, never as part of the document", () => {
    const out = filled(FORM, [[0, '</w:t><w:instrText>INCLUDEPICTURE "x"</w:instrText> & \u0007\ud800']]).xml;
    expect(out).toContain('&lt;/w:t&gt;&lt;w:instrText&gt;INCLUDEPICTURE "x"&lt;/w:instrText&gt; &amp; </w:t>');
    expect(out).not.toContain("<w:instrText>");
  });

  it("refuses a file whose questions have changed or moved", () => {
    const rows = questions(FORM) as string[][];
    for (const other of [FORM.replace("enforced?", "optional?"), FORM.replace(p("Do you hold cyber insurance?"), ""), FORM.replace(row(cell(p("Access control"), 3)), ""), doc(p("Hello there."))])
      expect(fillWordQuestionnaire(docx(other), rows, new Map([[0, "Yes"]]))).toEqual({ ok: false, error: NOT_THIS_FILE });
  });
});
