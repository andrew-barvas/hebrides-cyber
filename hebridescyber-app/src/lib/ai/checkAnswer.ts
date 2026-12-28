// Checks on what the AI wrote, before anyone sees it (PL-07). All pure. Each
// returns what is wrong, or null. A caller that gets a reason throws the answer
// away and keeps its standard wording: a refused answer costs little, and a
// made-up figure or a planted link in a security report costs a lot.

const numbers = (text: string): string[] => (text.match(/\d+(?:[.,]\d+)*/g) ?? []).map((n) => n.replace(/,(?=\d{3}(?!\d))/g, ""));

/** A figure that isn't in what the AI was given. */
export function inventedNumber(answer: string, given: string): string | null {
  const known = new Set(numbers(given));
  const bad = numbers(answer).find((n) => !known.has(n));
  return bad ? `the number ${bad} isn't in the information given` : null;
}

/** A CVE that isn't in what the AI was given. */
export function inventedCve(answer: string, given: string): string | null {
  const cves = (text: string) => (text.match(/CVE-\d{4}-\d{4,}/gi) ?? []).map((c) => c.toUpperCase());
  const known = new Set(cves(given));
  const bad = cves(answer).find((c) => !known.has(c));
  return bad ? `${bad} isn't in the information given` : null;
}

const bareHost = (host: string) => host.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");

/** A web address (other than `ownHost`), email address or phone number: text from a scanned site could plant one. */
export function contactDetail(answer: string, ownHost?: string): string | null {
  if (/[^\s@<>()]+@[^\s@<>()]+\.[a-z]{2,}/i.test(answer)) return "it has an email address";
  if (/(?:\+|\b0)\d(?:[\s().-]*\d){8,}/.test(answer)) return "it has a phone number";
  for (const m of answer.matchAll(/(?:https?:\/\/|\bwww\.)([^\s/?#:)\]"'<>]+)/gi)) {
    if (!ownHost || bareHost(m[1]) !== bareHost(ownHost)) return "it has a web address";
  }
  return null;
}

/** A command that downloads something and runs it. No fix we give needs one. */
export function runsADownload(answer: string): string | null {
  const text = answer.replace(/\\\r?\n/g, " ");
  const fetches = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b`;
  const runs = String.raw`(?:(?:ba|z|da|k)?sh|iex|invoke-expression|python\d?|perl|ruby|node|php)\b`;
  const patterns = [
    String.raw`${fetches}[^\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\/\S*\/)?${runs}`,
    String.raw`\b${runs}[^\n]*(?:\$\(|<\()\s*${fetches}`,
    String.raw`\b(?:iex|invoke-expression)\b[^\n]*${fetches}`,
  ];
  return patterns.some((p) => new RegExp(p, "i").test(text)) ? "it downloads something and runs it" : null;
}
