const BROWSERS: Array<[RegExp, string]> = [
  [/\bEdg(e|A|iOS)?\//, "Edge"],
  [/\b(OPR|Opera)\//, "Opera"],
  [/\bSamsungBrowser\//, "Samsung Internet"],
  [/\b(Firefox|FxiOS)\//, "Firefox"],
  [/\b(Chrome|CriOS)\//, "Chrome"],
  [/\bSafari\//, "Safari"],
];
const SYSTEMS: Array<[RegExp, string]> = [
  [/iPhone/, "iPhone"],
  [/iPad/, "iPad"],
  [/Android/, "Android"],
  [/Windows/, "Windows"],
  [/Macintosh/, "Mac"],
  [/CrOS/, "ChromeOS"],
  [/Linux/, "Linux"],
];

/**
 * "Chrome on Windows", or null when it isn't a browser. Our own server passes on
 * the browser's name when it finishes or renews a sign-in (supabase/asBrowser.ts).
 */
export function deviceName(userAgent: string | null): string | null {
  const find = (list: Array<[RegExp, string]>) => list.find(([re]) => re.test(userAgent ?? ""))?.[1];
  const system = find(SYSTEMS);
  return system ? `${find(BROWSERS) ?? "A browser"} on ${system}` : null;
}
