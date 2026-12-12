import { describe, expect, it } from "vitest";
import { decodeEntities, describeRemovals, htmlToText, LINK_FIELD, sanitiseTemplateHtml } from "./sanitise";

const BASE = "https://www.hebridescyber.co.uk/phishing-assets/";
const clean = (html: string) => sanitiseTemplateHtml(html, { hostedImageBase: BASE });

describe("sanitiseTemplateHtml", () => {
  it("keeps the allowed formatting tags", () => {
    const r = clean("<p>Hello <strong>there</strong>, <em>see</em> <u>this</u></p><ul><li>One</li></ul><br><hr>");
    expect(r.html).toBe("<p>Hello <strong>there</strong>, <em>see</em> <u>this</u></p><ul><li>One</li></ul><br><hr>");
    expect(r.removed).toEqual({});
  });

  it("removes scripts and styles with their content", () => {
    const r = clean("<p>a</p><script>alert(1)</script><style>p{color:red}</style><SCRIPT type=x>bad()</SCRIPT>b");
    expect(r.html).toBe("<p>a</p>b");
    expect(r.removed).toEqual({ script: 2, style: 1 });
  });

  it("drops everything after an unclosed script", () => {
    expect(clean("ok<script>alert(1)<p>more</p>").html).toBe("ok");
  });

  it("removes forms and every input, keeping no field", () => {
    const r = clean('<form action="https://evil.test"><input name="password" type="password"><button>Go</button></form><input type=text><p>x</p>');
    expect(r.html).toBe("<p>x</p>");
    expect(r.html).not.toMatch(/input|form|button/);
    expect(r.removed.form).toBe(2);
  });

  it("removes embedded objects", () => {
    const r = clean('<iframe src="https://x.test"></iframe><object data="x"></object><embed src="x"><svg><script>1</script></svg><video src=x></video>t');
    expect(r.html).toBe("t");
    expect(r.removed["embedded object"]).toBe(5);
  });

  it("rewrites every link to the tracked link field", () => {
    const r = clean('<a href="https://evil.test/login" title="Open">Open</a> <a href="javascript:alert(1)">x</a> <a href="mailto:a@b.test">m</a>');
    expect(r.html).toBe(`<a href="${LINK_FIELD}" title="Open">Open</a> <a href="${LINK_FIELD}">x</a> <a href="${LINK_FIELD}">m</a>`);
    expect(r.linksRewritten).toBe(3);
    expect(r.html).not.toContain("evil.test");
    expect(r.html).not.toContain("javascript");
  });

  it("treats an anchor without a destination, or inside another link, as text", () => {
    expect(clean('<a name="x">plain</a>').html).toBe("plain");
    expect(clean('<a href="1">outer <a href="2">inner</a></a>').html).toBe(`<a href="${LINK_FIELD}">outer inner</a>`);
  });

  it("removes event handlers, inline styles and unknown attributes", () => {
    const r = clean('<p onclick="x()" style="background:url(https://t.test/p.gif)" class="c" align="center">hi</p>');
    expect(r.html).toBe('<p align="center">hi</p>');
    expect(r.removed).toEqual({ "event handler": 1, "inline style": 1, attribute: 1 });
  });

  it("removes remote and embedded images but keeps ours", () => {
    const r = clean(`<img src="https://tracker.test/p.gif"><img src="data:image/png;base64,AAAA"><img src="${BASE}logo.png" alt="Logo" width="100" onerror="x">`);
    expect(r.html).toBe(`<img src="${BASE}logo.png" alt="Logo" width="100">`);
    expect(r.removed["remote image"]).toBe(2);
  });

  it("refuses a hosted-looking path that climbs out of our folder", () => {
    expect(clean(`<img src="${BASE}../../evil.png">`).html).toBe("");
    expect(sanitiseTemplateHtml(`<img src="${BASE}a.png">`, {}).html).toBe("");
  });

  it("removes comments, doctypes and document headers", () => {
    const r = clean('<!DOCTYPE html><html><head><title>t</title><meta charset="x"></head><body><!-- hidden --><p>x</p></body></html>');
    expect(r.html).toBe("<p>x</p>");
    expect(r.removed.comment).toBe(1);
  });

  it("closes unclosed tags and ignores stray closing tags", () => {
    expect(clean("<p><strong>bold").html).toBe("<p><strong>bold</strong></p>");
    expect(clean("text</div></p>").html).toBe("text");
    expect(clean("<div><p>a</div>b").html).toBe("<div><p>a</p></div>b");
  });

  it("escapes text and keeps well-formed entities", () => {
    expect(clean("a < b & c &amp; d &copy; &#169; &bogus").html).toBe("a &lt; b &amp; c &amp; d &copy; &#169; &amp;bogus");
    expect(clean("&lt;script&gt;alert(1)&lt;/script&gt;").html).toBe("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("re-quotes attributes so quotes can't break out", () => {
    const r = clean(`<a href=x title='a"><script>alert(1)</script>'>t</a>`);
    expect(r.html).not.toContain("<script");
    expect(r.html).toContain("&quot;&gt;&lt;script&gt;");
  });

  it("handles entity-encoded schemes and unquoted attributes", () => {
    const r = clean('<a href=&#106;avascript:alert(1)>x</a><td colspan=2>y</td>');
    expect(r.html).toBe(`<a href="${LINK_FIELD}">x</a><td colspan="2">y</td>`);
  });

  it("rejects attribute values that aren't the expected shape", () => {
    expect(clean('<td colspan="2;x" align="justify">y</td>').html).toBe("<td>y</td>");
    expect(clean('<a href="x" title="{{link}}">y</a>').html).toBe(`<a href="${LINK_FIELD}">y</a>`);
  });

  it("drops unsupported tags but keeps their text", () => {
    const r = clean("<font color=red>red</font><center>c</center>");
    expect(r.html).toBe("redc");
    expect(r.removed["unsupported tag"]).toBe(2);
  });

  it("escapes a lone < that isn't a tag", () => {
    expect(clean("1 <2 and <3").html).toBe("1 &lt;2 and &lt;3");
    expect(clean("<a href='x").html).toBe("&lt;a href='x");
  });

  it("caps nesting depth", () => {
    const deep = "<div>".repeat(100) + "x";
    const r = sanitiseTemplateHtml(deep, { maxDepth: 10 });
    expect((r.html.match(/<div>/g) ?? []).length).toBe(10);
    expect(r.html.endsWith("</div>")).toBe(true);
  });

  it("strips null bytes", () => {
    expect(clean("<scr\u0000ipt>x</script>a").html).toBe("a");
  });

  it("stays fast on hostile input", () => {
    const hostile = "<a '".repeat(20000);
    const t = Date.now();
    sanitiseTemplateHtml(hostile.slice(0, 100000));
    expect(Date.now() - t).toBeLessThan(3000);
  });
});

describe("htmlToText", () => {
  it("makes a readable text part with the link field", () => {
    const text = htmlToText(`<p>Hi &amp; welcome</p><p><a href="${LINK_FIELD}">Open it</a></p><ul><li>One</li><li>Two</li></ul>line<br>break<hr>end`);
    expect(text).toBe(`Hi & welcome\n\nOpen it (${LINK_FIELD})\n\n- One\n- Two\n\nline\nbreak\n----\nend`);
  });

  it("uses the bare link field for an empty link", () => {
    expect(htmlToText(`<a href="${LINK_FIELD}"></a>`)).toBe(LINK_FIELD);
  });
});

describe("decodeEntities and describeRemovals", () => {
  it("decodes named and numeric entities", () => {
    expect(decodeEntities("&lt;&#65;&#x42;&colon;&unknown;&#0;")).toBe("<AB:&unknown;");
  });

  it("words removals for the author", () => {
    expect(describeRemovals({ script: 1, "remote image": 2, form: 0, "embedded object": 2 })).toEqual(["1 script", "2 remote images", "2 embedded objects"]);
  });
});
