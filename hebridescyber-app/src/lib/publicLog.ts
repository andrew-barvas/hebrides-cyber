// This repo is public, so its GitHub Actions logs are too. Nothing a scheduled
// job prints may name a customer's site or email address, and error text from a
// database, tool or mail provider often quotes one.
import { format } from "node:util";

const URL_TEXT = /\b(?:https?|wss?|ftp):\/\/[^\s"'<>`]+/gi;
const EMAIL = /[^\s"'<>(),:;[\]]+@[^\s"'<>(),:;[\]]+/g;
const IPV4 = /(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])/g;
const IPV6 = /(?<![\w:.])(?:[0-9a-f]{1,4}:){2,7}(?:[0-9a-f]{1,4})(?![\w:.])|(?<![\w:.])(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![\w:.])/gi;
const HOST = /(?<![\p{L}\p{N}_-])(?:[\p{L}\p{N}_-]+\.)+\p{L}[\p{L}\p{N}-]+(?![\p{L}\p{N}_-])/gu;
/** Our own file names look like hostnames, and a stack trace is no use without them. */
const FILE_NAME = /\.(?:ts|tsx|js|mjs|cjs|json|yml|yaml|sql)$/i;
/** A public service our messages name, and nobody's site. */
const CRT_SH = /^crt\.sh$/i;

/** The text with every URL, email address, IP address and hostname taken out. */
export function forPublicLog(text: string | null | undefined): string {
  return (text ?? "unknown error")
    .replace(URL_TEXT, "[url]")
    .replace(EMAIL, "[email]")
    .replace(IPV4, "[ip]")
    .replace(IPV6, "[ip]")
    .replace(HOST, (name) => (FILE_NAME.test(name) || CRT_SH.test(name) ? name : "[host]"));
}

/** From here on, everything this process prints through console goes through forPublicLog. For a script's entry point. */
export function filterConsole(target: Console = console): void {
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    const print = target[method].bind(target);
    target[method] = (...args: unknown[]) => print(forPublicLog(format(...args)));
  }
}
