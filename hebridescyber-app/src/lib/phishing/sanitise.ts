// Template body sanitiser (design §6.7). Dependency-free and pure.
//
// A template body keeps only a small allowlist of formatting tags. Scripts,
// styles, forms, embedded objects, remote images (which double as tracking
// pixels), event handlers and inline styles are removed, and every link's
// destination is replaced with the {{link}} merge field, which becomes the
// recipient's tracked lesson link at send time. So a stored template never
// holds a URL of the author's choosing.
//
// The output is rebuilt from the tokens rather than edited in place: text is
// re-escaped, attributes are re-quoted, and every open tag is closed.

export const LINK_FIELD = "{{link}}";

const ALLOWED_TAGS = new Set([
  "p", "br", "b", "strong", "i", "em", "u", "s", "small", "sub", "sup",
  "ul", "ol", "li", "a", "h1", "h2", "h3", "h4", "blockquote", "div", "span",
  "table", "thead", "tbody", "tr", "td", "th", "hr", "img", "code", "pre",
]);
const VOID_TAGS = new Set(["br", "hr", "img"]);

/** Removed with everything inside them. */
const DROP_WITH_CONTENT: Record<string, RemovalKind> = {
  script: "script",
  style: "style",
  form: "form",
  textarea: "form",
  select: "form",
  button: "form",
  iframe: "embedded object",
  object: "embedded object",
  applet: "embedded object",
  video: "embedded object",
  audio: "embedded object",
  canvas: "embedded object",
  svg: "embedded object",
  math: "embedded object",
  frameset: "embedded object",
  template: "script",
  noscript: "script",
  noembed: "embedded object",
  noframes: "embedded object",
  xmp: "script",
  plaintext: "script",
  head: "document header",
  title: "document header",
};
/** Tags removed on their own (their content, if any, is kept as text). */
const DROP_TAG_KIND: Record<string, RemovalKind> = {
  input: "form",
  option: "form",
  optgroup: "form",
  label: "form",
  fieldset: "form",
  legend: "form",
  link: "document header",
  meta: "document header",
  base: "document header",
  embed: "embedded object",
  frame: "embedded object",
  source: "embedded object",
  track: "embedded object",
  param: "embedded object",
  picture: "embedded object",
};

const ALLOWED_ATTRS: Record<string, readonly string[]> = {
  a: ["title"],
  img: ["alt", "width", "height"],
  td: ["colspan", "rowspan", "align"],
  th: ["colspan", "rowspan", "align"],
  table: ["width", "border", "cellpadding", "cellspacing"],
  p: ["align"],
  div: ["align"],
};

export type RemovalKind =
  | "script"
  | "style"
  | "form"
  | "embedded object"
  | "remote image"
  | "document header"
  | "event handler"
  | "inline style"
  | "attribute"
  | "comment"
  | "unsupported tag";

export type SanitiseOptions = {
  /** Images whose src starts with this (our own hosted images) are kept; every other image is removed. */
  hostedImageBase?: string | null;
  /** Cap on nesting, so a hostile body can't build an absurd tree. */
  maxDepth?: number;
};

export type SanitiseResult = {
  html: string;
  /** What was taken out, by kind and count, to show the author. */
  removed: Partial<Record<RemovalKind, number>>;
  /** Links whose destination was replaced with {{link}}. */
  linksRewritten: number;
};

const ENTITY_RE = /^&(#\d{1,7}|#x[0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});/;
const TAG_RE = /<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/y;
const ATTR_RE = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

const NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", colon: ":", tab: "\t", newline: "\n" };

/** Decodes the entities that matter for reading an attribute value (and URL schemes hidden behind them). */
export function decodeEntities(value: string): string {
  return value.replace(/&(#\d{1,7}|#x[0-9a-fA-F]{1,6}|[a-zA-Z]{2,10});?/g, (whole, body: string) => {
    if (body[0] === "#") {
      const code = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    }
    return NAMED[body.toLowerCase()] ?? whole;
  });
}

export function escapeText(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function escapeAttr(value: string): string {
  return escapeText(value).replace(/"/g, "&quot;");
}

/** Text between tags, keeping well-formed entities and escaping everything else. */
function cleanText(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "&") {
      const m = ENTITY_RE.exec(text.slice(i, i + 40));
      if (m) {
        out += m[0];
        i += m[0].length - 1;
      } else {
        out += "&amp;";
      }
    } else if (ch === "<") out += "&lt;";
    else if (ch === ">") out += "&gt;";
    else out += ch;
  }
  return out;
}

function parseAttrs(raw: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  ATTR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ATTR_RE.exec(raw))) {
    out.push([m[1].toLowerCase(), decodeEntities(m[2] ?? m[3] ?? m[4] ?? "")]);
  }
  return out;
}

function validAttrValue(tag: string, name: string, value: string): boolean {
  switch (name) {
    case "width":
    case "height":
    case "cellpadding":
    case "cellspacing":
    case "border":
      return /^\d{1,4}%?$/.test(value);
    case "colspan":
    case "rowspan":
      return /^\d{1,2}$/.test(value);
    case "align":
      return /^(left|center|right)$/i.test(value);
    case "title":
    case "alt":
      return value.length <= 200 && !(tag === "a" && /\{\{|\}\}/.test(value));
    default:
      return false;
  }
}

function hostedImage(src: string, base: string | null | undefined): boolean {
  if (!base) return false;
  const s = src.trim();
  return /^https:\/\//i.test(base) && s.startsWith(base) && !/[\s"'<>\\]/.test(s) && !s.slice(base.length).includes("..");
}

export function sanitiseTemplateHtml(input: string, opts: SanitiseOptions = {}): SanitiseResult {
  const maxDepth = opts.maxDepth ?? 60;
  const removed: Partial<Record<RemovalKind, number>> = {};
  const note = (kind: RemovalKind) => {
    removed[kind] = (removed[kind] ?? 0) + 1;
  };
  let linksRewritten = 0;
  let out = "";
  const stack: string[] = [];
  const html = input.replace(/\u0000/g, "");
  let i = 0;

  while (i < html.length) {
    const lt = html.indexOf("<", i);
    if (lt === -1) {
      out += cleanText(html.slice(i));
      break;
    }
    out += cleanText(html.slice(i, lt));
    i = lt;

    if (html.startsWith("<!--", i)) {
      const end = html.indexOf("-->", i + 4);
      note("comment");
      i = end === -1 ? html.length : end + 3;
      continue;
    }
    if (html[i + 1] === "!" || html[i + 1] === "?") {
      const end = html.indexOf(">", i);
      note("document header");
      i = end === -1 ? html.length : end + 1;
      continue;
    }

    if (!/^<\/?[a-zA-Z]/.test(html.slice(i, i + 3))) {
      out += "&lt;";
      i += 1;
      continue;
    }
    TAG_RE.lastIndex = i;
    const m = TAG_RE.exec(html);
    if (!m) {
      // A tag that never ends (no ">", or an unclosed quote). Everything
      // after it is text: escaped, and scanned once rather than once per "<".
      out += cleanText(html.slice(i));
      break;
    }
    i = TAG_RE.lastIndex;
    const closing = m[1] === "/";
    const tag = m[2].toLowerCase();

    if (!closing && tag in DROP_WITH_CONTENT) {
      note(DROP_WITH_CONTENT[tag]);
      const close = html.toLowerCase().indexOf(`</${tag}`, i);
      if (close === -1) {
        i = html.length;
      } else {
        const end = html.indexOf(">", close);
        i = end === -1 ? html.length : end + 1;
      }
      continue;
    }
    if (closing && tag in DROP_WITH_CONTENT) continue;

    if (!ALLOWED_TAGS.has(tag)) {
      if (!closing) {
        const kind = DROP_TAG_KIND[tag] ?? (tag === "html" || tag === "body" ? null : "unsupported tag");
        if (kind) note(kind);
      }
      continue;
    }

    if (closing) {
      if (VOID_TAGS.has(tag)) continue;
      const at = stack.lastIndexOf(tag);
      if (at === -1) continue;
      while (stack.length > at) out += `</${stack.pop()}>`;
      continue;
    }

    // Open tag.
    const attrs = parseAttrs(m[3]);
    const allowed = ALLOWED_ATTRS[tag] ?? [];
    let attrOut = "";
    let href: string | null = null;
    let src: string | null = null;
    for (const [name, value] of attrs) {
      if (name === "/") continue;
      if (tag === "a" && name === "href") {
        href = value;
        continue;
      }
      if (tag === "img" && name === "src") {
        src = value;
        continue;
      }
      if (name.startsWith("on")) {
        note("event handler");
        continue;
      }
      if (name === "style") {
        note("inline style");
        continue;
      }
      if (allowed.includes(name) && validAttrValue(tag, name, value)) {
        attrOut += ` ${name}="${escapeAttr(value)}"`;
      } else {
        note("attribute");
      }
    }

    if (tag === "img") {
      if (src === null || !hostedImage(src, opts.hostedImageBase)) {
        note("remote image");
        continue;
      }
      out += `<img src="${escapeAttr(src.trim())}"${attrOut}>`;
      continue;
    }
    if (tag === "a") {
      // A link inside a link, or an anchor with no destination, isn't a link.
      if (href === null || stack.includes("a")) continue;
      linksRewritten += 1;
      attrOut = ` href="${LINK_FIELD}"${attrOut}`;
    }
    if (VOID_TAGS.has(tag)) {
      out += `<${tag}${attrOut}>`;
      continue;
    }
    if (stack.length >= maxDepth) {
      note("unsupported tag");
      continue;
    }
    stack.push(tag);
    out += `<${tag}${attrOut}>`;
  }

  while (stack.length) out += `</${stack.pop()}>`;
  return { html: out, removed, linksRewritten };
}

/** A plain-text version of a sanitised body, for the text/plain part. Links become "text ({{link}})". */
export function htmlToText(html: string): string {
  return decodeEntities(
    html
      .replace(/<a\b[^>]*>([\s\S]*?)<\/a>/gi, (_m, inner: string) => {
        const text = inner.replace(/<[^>]+>/g, "").trim();
        return text ? `${text} (${LINK_FIELD})` : LINK_FIELD;
      })
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<li\b[^>]*>/gi, "\n- ")
      .replace(/<\/(p|div|h[1-4]|blockquote|tr|table|ul|ol|pre)>/gi, "\n\n")
      .replace(/<hr\b[^>]*>/gi, "\n----\n")
      .replace(/<[^>]+>/g, ""),
  )
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/** Human wording for what the sanitiser removed. */
export function describeRemovals(removed: Partial<Record<RemovalKind, number>>): string[] {
  return (Object.entries(removed) as Array<[RemovalKind, number]>)
    .filter(([, n]) => n > 0)
    .map(([kind, n]) => `${n} ${kind}${n === 1 ? "" : kind.endsWith("s") ? "es" : "s"}`);
}
