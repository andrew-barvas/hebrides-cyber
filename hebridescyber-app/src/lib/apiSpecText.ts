// An API description as text, in JSON or YAML, whichever it is.
import { parse } from "yaml";

export type SpecText = { ok: true; spec: Record<string, unknown> } | { ok: false; error: string };

/** The most an API description can hold. Anything bigger isn't one. */
export const MAX_SPEC_BYTES = 5 * 1024 * 1024;

const ADVICE = "It should be an OpenAPI or Swagger description, in JSON or YAML.";
const refuse = (why?: string): SpecText => ({ ok: false, error: `We couldn't read that${why ? ` (${why})` : ""}. ${ADVICE}` });

export function parseSpecText(given: string): SpecText {
  const text = given.replace(/^\ufeff/, "");
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    try {
      // The parser refuses text whose references unfold without end. Writing it
      // out catches what is left: something that contains itself, or is huge.
      const plain = JSON.stringify(parse(text, { maxAliasCount: 100, logLevel: "error" }));
      if (plain && plain.length > MAX_SPEC_BYTES) return refuse("it's too big");
      value = plain ? JSON.parse(plain) : null;
    } catch (err) {
      return refuse(/at line \d+/.exec((err as Error).message)?.[0]);
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return refuse();
  const spec = value as Record<string, unknown>;
  // Written without quotes in YAML, "2.0" is a number.
  for (const key of ["openapi", "swagger"]) if (typeof spec[key] === "number") spec[key] = Number.isInteger(spec[key]) ? `${spec[key]}.0` : String(spec[key]);
  return { ok: true, spec };
}
