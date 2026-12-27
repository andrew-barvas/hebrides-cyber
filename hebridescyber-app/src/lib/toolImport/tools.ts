// The tools whose results can be brought in. Kept apart from read.ts so a page
// can name them without loading the file readers.
export const TOOL_NAMES = { nessus: "Nessus", burp: "Burp Suite", zap: "OWASP ZAP", nmap: "Nmap" } as const;
export type ToolId = keyof typeof TOOL_NAMES;
export const MAX_FILE_BYTES = 30 * 1024 * 1024;

/** `import:<tool>:<the tool's own id>`. The same file always gives the same ids. */
export const IMPORT_CHECK_ID = /^import:(?:nessus|burp|zap|nmap):[A-Za-z0-9._-]{1,80}$/;

/** The tool a finding was brought in from, or null. */
export function toolOf(checkId: string): string | null {
  return IMPORT_CHECK_ID.test(checkId) ? TOOL_NAMES[checkId.split(":")[1] as ToolId] : null;
}
