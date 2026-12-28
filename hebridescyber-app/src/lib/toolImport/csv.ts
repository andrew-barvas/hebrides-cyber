// A plain spreadsheet, for any tool without a reader of its own. The columns are
// CSV_COLUMNS, in any order: Title and Severity are needed, the rest can be left
// out or empty. Commas, semicolons or tabs between cells; quotes round a cell
// that holds one of those, a quote mark or a line break (RFC 4180).
import { csvCell } from "../csv";
import type { FindingSeverity } from "../findingsView";
import type { ToolEntry } from "./read";
import { FileProblem, checkCount, hostIn, oneLine, stableKey, text, wordsOnly, type Read } from "./shared";

export const CSV_COLUMNS = ["System", "Title", "Severity", "CVSS vector", "Description", "Fix", "Evidence"] as const;
const MAX_CELLS = 100;
const SEVERITY = new Map<string, FindingSeverity>([["critical", "critical"], ["high", "high"], ["medium", "medium"], ["low", "low"], ["info", "info"], ["information", "info"], ["informational", "info"]]);
const nameOf = (header: string) => header.trim().toLowerCase().replace(/[\s_]+/g, " ");
const KNOWN: ReadonlySet<string> = new Set(CSV_COLUMNS.map(nameOf));

/** Rows as CSV text. The mark at the start tells Excel the letters are UTF-8. */
export const csvText = (rows: readonly (readonly string[])[]): string =>
  `\uFEFF${rows.map((r) => r.map((c) => (c.includes(";") && !/[",\r\n]/.test(c) ? `"${csvCell(c)}"` : csvCell(c))).join(",")).join("\r\n")}\r\n`;
export const csvTemplate = (): string => csvText([CSV_COLUMNS]);

type Row = { cells: string[]; closed: boolean };

function* rowsOf(file: string, separator: string): Generator<Row> {
  const plainEnd = new RegExp(`[${separator}\\r\\n]`, "g");
  let cells: string[] = [];
  let i = 0;
  while (i < file.length) {
    let cell = "";
    if (file[i] === '"') {
      let end = file.indexOf('"', i + 1);
      const parts: string[] = [];
      let from = i + 1;
      while (end !== -1 && file[end + 1] === '"') {
        parts.push(file.slice(from, end + 1));
        from = end + 2;
        end = file.indexOf('"', from);
      }
      if (end === -1) {
        yield { cells, closed: false };
        return;
      }
      parts.push(file.slice(from, end));
      cell = parts.join("");
      i = end + 1;
    }
    plainEnd.lastIndex = i;
    const stop = plainEnd.exec(file)?.index ?? file.length;
    cell += file.slice(i, stop);
    cells.push(cell);
    if (cells.length > MAX_CELLS) throw new FileProblem(`That spreadsheet has more than ${MAX_CELLS} columns, so it wasn't read. Start from the template.`);
    i = stop + 1;
    if (file[stop] === separator) {
      if (i >= file.length) cells.push("");
      else continue;
    }
    if (file[stop] === "\r" && file[i] === "\n") i++;
    yield { cells, closed: true };
    cells = [];
  }
}

/** The separator that makes sense of the first row, or null when this isn't one of our spreadsheets. */
function separatorOf(file: string): string | null {
  const end = file.search(/[\r\n]/);
  // Every column name is short, so a long first line is something else.
  const first = file.slice(0, Math.min(end === -1 ? file.length : end, 10_000));
  for (const s of [",", ";", "\t"]) {
    const [row] = rowsOf(first, s);
    const names = row?.cells.map(nameOf) ?? [];
    if (names.includes("title") && names.some((n) => n !== "title" && KNOWN.has(n))) return s;
  }
  return null;
}

/** Null when the first row isn't a row of our column names. */
export function readCsv(whole: string): Read | null {
  const file = whole.replace(/^sep=[^\r\n]?\r?\n/i, "");
  const separator = separatorOf(file);
  if (!separator) return null;
  if (file.includes("\uFFFD")) throw new FileProblem('Some letters in that spreadsheet can\'t be read. Save it again as "CSV UTF-8" and try once more.');
  const entries: (ToolEntry | null)[] = [];
  const badRows: number[] = [];
  let names: string[] = [];
  let n = 0;
  for (const { cells, closed } of rowsOf(file, separator)) {
    n++;
    checkCount(n - 1);
    if (!closed) throw new FileProblem(`A quote mark opened in row ${n} is never closed, so the spreadsheet wasn't read.`);
    if (n === 1) {
      names = cells.map(nameOf);
      const twice = names.find((c, i) => KNOWN.has(c) && names.indexOf(c) !== i);
      if (twice) throw new FileProblem(`That spreadsheet has the column "${twice}" twice.`);
      if (!names.includes("severity")) throw new FileProblem('That spreadsheet has no "severity" column. Start from the template.');
      continue;
    }
    if (cells.every((c) => !c.trim())) continue;
    const cell = (name: string) => text(names.includes(name) ? cells[names.indexOf(name)] : "");
    const title = oneLine(cell("title"));
    const severity = SEVERITY.get(cell("severity").toLowerCase());
    // More cells than columns means a comma without quotes, so nothing after it can be trusted.
    if (!title || !severity || cells.slice(names.length).some((c) => c.trim())) {
      entries.push(null);
      badRows.push(n);
      continue;
    }
    const system = cell("system");
    entries.push({
      // Something we can't make a system of is still shown, as one that isn't in scope.
      hosts: system ? [hostIn(system) || system.slice(0, 100)] : [],
      key: stableKey(title.toLowerCase()),
      title,
      severity,
      cvss: cell("cvss vector"),
      about: wordsOnly(cell("description")),
      fix: wordsOnly(cell("fix")),
      places: [],
      output: wordsOnly(cell("evidence")),
    });
  }
  const others = names.filter((c) => c && !KNOWN.has(c)).map((c) => c.slice(0, 40));
  return {
    entries,
    notes: [
      badRows.length && `Rows that couldn't be read: ${badRows.slice(0, 20).join(", ")}${badRows.length > 20 ? ` and ${badRows.length - 20} more` : ""}. Each needs a title and a severity of critical, high, medium, low or info.`,
      others.length && `Columns not brought in: ${others.slice(0, 10).join(", ")}${others.length > 10 ? ` and ${others.length - 10} more` : ""}.`,
    ].filter((x): x is string => Boolean(x)),
  };
}
