import { describe, it, expect } from "vitest";
import { goRegexProblem } from "./goRegex";

// Every verdict here was checked against Go's own regexp package.
describe("goRegexProblem", () => {
  it.each([
    "", "Admin console", "(?i)root:x:0:0", "(?mi)^Via\\s*?:.*?linkerd.*$", "(?P<v>\\d+)", "(?<v>\\d+)", "(?i-s:a)", "(?:a|b)+", "a|", "()",
    "[]a]", "[^]a]", "[[:alpha:]_]", "[a\\]b]", "[\\w-]", "[\\w-z]", "[(?=]", "\\(?=x", "\\Q(?=x)**\\E", "\\Qabc", "\\Qab\\E+",
    "{", "a{,5}", "a{1", "a{x}", "{abc}", "a{2,}", "a{2,3}?", "a{1000}", "a*?", "^*", "(?i)a", "a(?i)*",
    "\\x41", "\\x{1F600}", "\\012", "\\12", "\\0", "\\_", "\\/", "\\p{Greek}", "\\pL", "[\\p{L}\\d]", "\\bfoo\\b", "\\Afoo\\z", "}", "]", "caf\u00e9+",
  ])("accepts %j", (pattern) => expect(goRegexProblem(pattern)).toBeNull());

  it.each([
    ["(?=x)y", "lookahead"], ["(?!x)y", "lookahead"], ["(?<=x)y", "lookbehind"], ["(?<!x)y", "lookbehind"],
    ["(a)\\1", "backreference"], ["\\8", "backreference"], ["(?<n>a)\\k<n>", "\\k"],
    ["(?>a)", "(?>"], ["(?#note)", "(?#"], ["(?x)a", "(?x"], ["(?i", "(?i"], ["(?P<a-b>x)", "(?P<"], ["(?P<a>x)(?P<a>y)", "twice"],
    ["a**", "**"], ["a++", "++"], ["a{2}{3}", "{2}{3}"], ["a*??", "*??"],
    ["*a", "nothing to repeat"], ["+", "nothing to repeat"], ["(?:?)", "nothing to repeat"], ["a|*", "nothing to repeat"], ["(*)", "nothing to repeat"],
    ["a{1001}", "1000"], ["a{3,2}", "a{3,2}".slice(1)],
    ["(a", "closed"], ["a)", "opened"], ["[a", "closed"], ["[]", "closed"], ["a\\", "backslash"],
    ["foo\\Z", "\\Z"], ["\\u0041", "\\u"], ["\\h", "\\h"], ["\\C", "\\C"], ["a\\E", "\\E"], ["[\\b]", "\\b"], ["\\xZZ", "\\x"], ["\\\u00e9", "\\\u00e9"],
    ["[z-a]", "z-a"], ["[a-\\d]", "\\d"], ["[[:nope:]]", "[:nope:]"],
  ])("refuses %j", (pattern, says) => expect(goRegexProblem(pattern)).toContain(says));
});
