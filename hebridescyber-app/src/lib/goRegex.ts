// Says why Go's regexp package would not compile a pattern, or null.
//
// nuclei is written in Go, and drops a whole template without a word when one
// of its patterns doesn't compile. JavaScript's RegExp can't stand in for the
// check: it accepts lookaheads and backreferences, which Go lacks, and refuses
// (?i) and (?P<name>), which Go has. This follows Go's regexp/syntax parser.
// Where it is unsure (an unknown \p{Name}, a pattern too big once expanded) it
// says nothing, so a pattern that works is never refused.

const MAX_REPEAT = 1000;
const POSIX_CLASSES = new Set(["alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "word", "xdigit"]);
const CONTROL_ESCAPES: Record<string, number> = { a: 7, f: 12, n: 10, r: 13, t: 9, v: 11 };

class Refused extends Error {}
const refuse = (why: string): never => {
  throw new Refused(why);
};

/** The one character at the start of `s`, escaped or not: its code point and how much of `s` it takes. */
function readChar(s: string): { code: number; length: number } {
  const first = String.fromCodePoint(s.codePointAt(0)!);
  if (first !== "\\") return { code: first.codePointAt(0)!, length: first.length };
  if (s.length === 1) return refuse("it ends with a lone backslash");
  const c = String.fromCodePoint(s.codePointAt(1)!);
  if (c in CONTROL_ESCAPES) return { code: CONTROL_ESCAPES[c], length: 2 };
  if (c === "x") {
    const hex = /^\\x(?:([0-9A-Fa-f]{2})|\{([0-9A-Fa-f]+)\})/.exec(s);
    const code = hex ? parseInt(hex[1] ?? hex[2], 16) : Infinity;
    return code <= 0x10ffff ? { code, length: hex![0].length } : refuse("\\x must be followed by two hexadecimal digits, or by a character code in braces");
  }
  const octal = /^\\(0[0-7]{0,2}|[1-7][0-7]{1,2})/.exec(s);
  if (octal) return { code: parseInt(octal[1], 8), length: octal[0].length };
  if (/[1-9]/.test(c)) return refuse(`the backreference \\${c} is not supported`);
  // Any ASCII punctuation may be escaped; a letter only if it means something.
  if (/[A-Za-z]/.test(c) || c.codePointAt(0)! > 0x7f) return refuse(`\\${c} is not supported`);
  return { code: c.codePointAt(0)!, length: 2 };
}

/** Length of the [class] at the start of `s`. */
function readClass(s: string): number {
  let i = s[1] === "^" ? 2 : 1;
  for (let first = true; first || s[i] !== "]"; first = false) {
    if (i >= s.length) return refuse("a [ is never closed");
    const posix = /^\[:(\^?)([\s\S]*?):\]/.exec(s.slice(i));
    if (posix) {
      if (!POSIX_CLASSES.has(posix[2])) return refuse(`${posix[0]} is not a known character class`);
      i += posix[0].length;
      continue;
    }
    const named = /^\\(?:[dDsSwW]|[pP](?:\{[^}]*\}|[^{]))/.exec(s.slice(i));
    if (named) {
      i += named[0].length;
      continue;
    }
    const start = i;
    const low = readChar(s.slice(i));
    i += low.length;
    if (s[i] === "-" && i + 1 < s.length && s[i + 1] !== "]") {
      const high = readChar(s.slice(i + 1));
      i += 1 + high.length;
      if (high.code < low.code) return refuse(`the range ${s.slice(start, i)} is back to front`);
    }
  }
  return i + 1;
}

function check(pattern: string) {
  const names = new Set<string>();
  let open = 0;
  // Whether there is something for a * + ? or {n} to repeat.
  let repeatable = false;
  // The repetition just read, if that was the last thing read.
  let lastRepeat = "";

  for (let i = 0; i < pattern.length; ) {
    const rest = pattern.slice(i);
    // {n}, {n,} or {n,m}. Anything else in braces is plain text.
    const repeat = /^(?:[*+?]|\{(0|[1-9]\d*)(?:(,)(0|[1-9]\d*)?)?\})\??/.exec(rest);
    if (repeat) {
      const [text, min, , max] = repeat;
      if (Number(min ?? 0) > MAX_REPEAT || Number(max ?? 0) > MAX_REPEAT) refuse(`${text} repeats more than ${MAX_REPEAT} times`);
      if (max !== undefined && Number(max) < Number(min)) refuse(`${text} is back to front`);
      if (!repeatable) refuse(`${text} has nothing to repeat`);
      if (lastRepeat) refuse(`the repetition ${lastRepeat}${text} is not supported`);
      lastRepeat = text;
      i += text.length;
      continue;
    }
    lastRepeat = "";

    if (rest.startsWith("(?")) {
      const flags = /^\(\?[imsU]*(?:-[imsU]+)?([:)])/.exec(rest);
      const named = /^\(\?P?<(\w+)>/.exec(rest);
      if (named) {
        if (names.has(named[1])) refuse(`the group name ${named[1]} is used twice`);
        names.add(named[1]);
      } else if (!flags) {
        if (/^\(\?[=!]/.test(rest)) refuse(`lookaheads such as ${rest.slice(0, 3)} are not supported`);
        if (/^\(\?<[=!]/.test(rest)) refuse(`lookbehinds such as ${rest.slice(0, 4)} are not supported`);
        refuse(`the group ${/^\(\?(?:P?<|.)?/.exec(rest)![0]} is not supported`);
      }
      i += (named ?? flags)![0].length;
      // (?i) only sets flags; it opens nothing.
      if (flags?.[1] === ")") continue;
      open++;
      repeatable = false;
    } else if (rest[0] === "(") {
      open++;
      repeatable = false;
      i++;
    } else if (rest[0] === "|") {
      repeatable = false;
      i++;
    } else if (rest[0] === ")") {
      if (--open < 0) refuse("a ) was never opened");
      repeatable = true;
      i++;
    } else if (rest[0] === "[") {
      i += readClass(rest);
      repeatable = true;
    } else if (rest.startsWith("\\Q")) {
      const end = rest.indexOf("\\E", 2);
      if (end !== 2 && rest.length > 2) repeatable = true;
      i += end < 0 ? rest.length : end + 2;
    } else {
      const known = /^\\(?:[AbBzdDsSwW]|[pP](?:\{[^}]*\}|[^{]))/.exec(rest);
      i += known ? known[0].length : readChar(rest).length;
      repeatable = true;
    }
  }
  if (open > 0) refuse("a ( is never closed");
}

export function goRegexProblem(pattern: string): string | null {
  try {
    check(pattern);
    return null;
  } catch (err) {
    if (err instanceof Refused) return err.message;
    throw err;
  }
}
