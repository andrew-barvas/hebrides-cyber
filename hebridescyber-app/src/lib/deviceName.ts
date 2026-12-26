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
 * "Chrome on Windows", or null when it isn't a browser. A sign-in by emailed
 * link is finished by our own server, so it shows that until the browser first
 * renews it, within the hour.
 */
export function deviceName(userAgent: string | null): string | null {
  const find = (list: Array<[RegExp, string]>) => list.find(([re]) => re.test(userAgent ?? ""))?.[1];
  const system = find(SYSTEMS);
  return system ? `${find(BROWSERS) ?? "A browser"} on ${system}` : null;
}
