// Runs a customer's own nuclei templates (see src/lib/customNucleiTemplates.ts)
// against the one target being scanned.
//
// Every template is re-validated here, not only when it was saved: a row
// written before a rule was tightened, or by any route that skipped the
// validator, must still not reach nuclei. The flags are a second fence: no
// out-of-band server, no code or headless templates (nuclei leaves both off
// unless asked), no local file access, no update check, and a low request rate.
import { SpeedLimitError } from "../../lib/pace";
import { currentHalt } from "../../lib/toolHalt";
import { execTool } from "../../lib/execTool";
import { currentLeftOut } from "../../lib/leftOut";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { validateCustomTemplate, withDefaultAuthor } from "../../lib/customNucleiTemplates";
import { nucleiTarget, parseNucleiOutput } from "./nuclei";

const TIMEOUT_MS = 90_000;

export type CustomTemplateRow = { template_id: string; yaml: string };

export type CustomNucleiFinding = {
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  detail: string;
  templateId: string;
};

export type CustomNucleiResult =
  /** `ran`: templates whose every request the site answered; only their silence means anything. `skipped`: the rest. */
  | { status: "completed"; findings: CustomNucleiFinding[]; ran: string[]; skipped: string[] }
  | { status: "not_configured"; findings: []; skipped: string[] }
  | { status: "error"; findings: []; skipped: string[]; note: string };

export function buildCustomNucleiArgs(targetUrl: string, templateDir: string, outFile: string, traceFile: string): string[] {
  return [
    "-target", nucleiTarget(targetUrl),
    "-t", templateDir,
    "-json-export", outFile,
    // One line per request with its template and error. nuclei exits 0 without a
    // word when it won't load a template or the site doesn't answer.
    "-trace-log", traceFile,
    // Identical requests are otherwise sent once and logged under one template.
    "-disable-clustering",
    "-max-host-error", String(MAX_HOST_ERRORS),
    "-silent",
    "-timeout", "10",
    "-retries", "0",
    "-rl", "5",
    "-c", "3",
    // No out-of-band server: a template cannot make the target call anyone.
    "-ni",
    "-duc",
    "-no-color",
  ];
}

/** After this many errors nuclei stops sending to the site, for every template and without logging it. Its own default. */
const MAX_HOST_ERRORS = 30;

/** The templates that sent requests and had every one answered. Throws when the log is missing or damaged. */
async function templatesAnswered(traceFile: string): Promise<Set<string>> {
  const sent = new Set<string>();
  const failed = new Set<string>();
  let errors = 0;
  for (const line of (await readFile(traceFile, "utf8")).split("\n")) {
    if (!line.trim()) continue;
    const entry = JSON.parse(line) as { template?: unknown; error?: unknown };
    const id = String(entry.template ?? "").split(/[\\/]/).pop()?.replace(/\.yaml$/, "") ?? "";
    sent.add(id);
    if (entry.error !== "none") {
      failed.add(id);
      errors++;
    }
  }
  if (errors >= MAX_HOST_ERRORS) return new Set();
  return new Set([...sent].filter((id) => !failed.has(id)));
}

export async function runCustomNuclei(targetUrl: string, templates: CustomTemplateRow[]): Promise<CustomNucleiResult> {
  const skipped: string[] = [];
  const valid: CustomTemplateRow[] = [];
  for (const t of templates) {
    // nuclei refuses a template with no author. Validated again with one, so
    // that what was checked is exactly what nuclei is given.
    const yaml = validateCustomTemplate(t.yaml).ok ? withDefaultAuthor(t.yaml) : t.yaml;
    const check = validateCustomTemplate(yaml);
    // The id inside the YAML is what nuclei reports, so it must be the row's.
    if (check.ok && check.id === t.template_id) valid.push({ template_id: t.template_id, yaml });
    else skipped.push(t.template_id);
  }
  if (valid.length === 0) return { status: "completed", findings: [], ran: [], skipped };
  if (currentLeftOut()) return { status: "error", findings: [], skipped, note: "nuclei can't keep to the site's list of pages never to visit, so your own templates weren't run." };

  let dir: string | null = null;
  try {
    dir = await mkdtemp(path.join(tmpdir(), "custom-nuclei-"));
    for (const t of valid) await writeFile(path.join(dir, `${t.template_id}.yaml`), t.yaml, { encoding: "utf8", mode: 0o600 });
    const outFile = path.join(dir, "results.json");
    const traceFile = path.join(dir, "trace.log");
    await execTool("nuclei", buildCustomNucleiArgs(targetUrl, dir, outFile, traceFile), { timeout: TIMEOUT_MS });

    let raw = "";
    try {
      raw = await readFile(outFile, "utf8");
    } catch (err) {
      // No file: nuclei ran and matched nothing. Any other failure is not "nothing found".
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw new Error("could not read the results file");
    }
    // parseNucleiOutput() reads a damaged file as no findings; here that would pass for a fix.
    if (raw.trim().startsWith("[")) JSON.parse(raw);
    // Without a readable log nothing is vouched for, but what was found still counts.
    const answered = await templatesAnswered(traceFile).catch(() => new Set<string>());
    const ids = new Set(valid.map((t) => t.template_id));
    // Only results from the customer's own templates count: the directory holds nothing else, but this keeps that true by construction.
    const findings = parseNucleiOutput(raw, targetUrl).filter((f) => ids.has(f.templateId));
    const ran = [...ids].filter((id) => answered.has(id));
    if (ran.length === 0 && findings.length === 0) throw new Error("nuclei ran no template to the end against this site");
    skipped.push(...[...ids].filter((id) => !answered.has(id)));
    return { status: "completed", findings: findings.map(({ severity, title, detail, templateId }) => ({ severity, title, detail, templateId })), ran, skipped };
  } catch (err) {
    const error = err as NodeJS.ErrnoException;
    // It shares its program with the built-in templates, which are listed separately.
    if (err instanceof SpeedLimitError) currentHalt()?.pace?.refuse("customNuclei");
    if (error.code === "ENOENT") return { status: "not_configured", findings: [], skipped };
    return { status: "error", findings: [], skipped, note: `custom nuclei checks failed: ${error.message}` };
  } finally {
    if (dir) rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}
