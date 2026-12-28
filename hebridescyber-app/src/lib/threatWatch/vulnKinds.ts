// What kind of flaw a vulnerability is, worked out from its official name, and
// what that means in plain English. Fixed wording, so an automatic page can
// explain itself without anyone (or any AI) writing about that CVE. Pure, and
// safe to import in the browser.

export type VulnKind = { id: string; label: string; meaning: string | null; also: string; match: RegExp };

// First match wins, so the specific ones come before the general ones.
export const VULN_KINDS: VulnKind[] = [
  { id: "sql-injection", label: "SQL injection", meaning: "It could let an attacker read or change the database behind it.", also: "sqli", match: /sql (?:injection|command)/i },
  { id: "command-injection", label: "Command injection", meaning: "It could let an attacker run their own commands on the affected system.", also: "", match: /command injection|os command/i },
  { id: "xss", label: "Cross-site scripting", meaning: "It could let an attacker run their own code in another user's browser.", also: "xss", match: /cross-?site scripting/i },
  { id: "ssrf", label: "Request forgery", meaning: "It could let an attacker make the server send requests to places it shouldn't.", also: "ssrf csrf", match: /request forgery/i },
  { id: "path-traversal", label: "Path traversal", meaning: "It could let an attacker reach files they shouldn't.", also: "directory", match: /path traversal|directory traversal|search path/i },
  { id: "file-upload", label: "Unsafe file upload", meaning: "It could let an attacker upload a harmful file.", also: "", match: /upload/i },
  { id: "credentials", label: "Built-in password or key", meaning: "A password or key is built into the software, so anyone who learns it could get in.", also: "", match: /hard-?coded/i },
  { id: "code-execution", label: "Code execution", meaning: "It could let an attacker run their own code on the affected system.", also: "rce remote", match: /code execution|code injection|deseriali[sz]ation|unsafe reflection|run (?:their|its) own code/i },
  { id: "memory", label: "Memory error", meaning: "It could let an attacker crash the software, or run their own code.", also: "corruption", match: /overflow|out-of-bounds|use[- ]after[- ]free|type confusion|memory corruption|double free|race condition/i },
  { id: "privilege", label: "Extra access", meaning: "It could let someone who already has some access gain more.", also: "elevation privilege escalation eop", match: /privilege/i },
  { id: "authentication", label: "Sign-in bypass", meaning: "It could let an attacker in without a valid sign-in.", also: "auth login", match: /authentication/i },
  { id: "authorization", label: "Missing access check", meaning: "It could let someone see or do things they shouldn't be allowed to.", also: "auth authorisation permission", match: /authori[sz]ation|access control|permission/i },
  { id: "spoofing", label: "Spoofing", meaning: "It could let an attacker pass something off as genuine when it isn't.", also: "", match: /spoofing|signature|data authenticity/i },
  { id: "disclosure", label: "Information leak", meaning: "It could let an attacker read information they shouldn't see.", also: "disclosure exposure", match: /information disclosure|observable|exposure|sensitive information/i },
  { id: "redirect", label: "Open redirect", meaning: "It could let an attacker send people from a trusted link to a harmful site.", also: "", match: /open redirect/i },
  { id: "dos", label: "Denial of service", meaning: "It could let an attacker stop the software working.", also: "ddos", match: /denial of service|resource consumption/i },
];
export const OTHER_KIND: VulnKind = { id: "other", label: "Other", meaning: null, also: "", match: /$^/ };

export const kindOf = (name: string | null): VulnKind => VULN_KINDS.find((k) => k.match.test(name ?? "")) ?? OTHER_KIND;
export const kindById = (id: string): VulnKind => VULN_KINDS.find((k) => k.id === id) ?? OTHER_KIND;
