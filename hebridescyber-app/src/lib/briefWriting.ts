// How the daily brief and weekly newsletter are worded when no AI writer is
// configured, which has been every post so far: titles, summary, opening and
// "What to do", in our own words, from the headlines of the stories they cover.
//
// Every title used to be "Cyber Security Brief — <date>", so the blog was a
// column of identical headings and no search result said what a post was about.
//
// A headline is only used when it plainly states one of four things about a
// product or organisation we can name: a flaw being attacked, a flaw, a data
// breach, or a cloud provider's own incident. Anything else (a suspected attack,
// a breach still being investigated, an opinion piece) is left unsaid here and
// still appears in the post under its publisher's own headline. Pure functions,
// no I/O; third-party text only gets out as a matched name.

export type Headline = { title: string; source: string };
export type StoryKind = "attacked" | "flaw" | "breach" | "outage";
/** `several`: the headline speaks of more than one flaw. */
export type Story = { name: string; kind: StoryKind; several: boolean };

/** Software and suppliers small organisations use, as headlines write them. [what we call it, pattern] */
const PRODUCTS: ReadonlyArray<readonly [string, RegExp]> = (
  [
    ["Microsoft Exchange", "(?:Microsoft )?Exchange(?: Server)?"],
    ["Microsoft 365", "(?:Microsoft|Office) 365"],
    ["Microsoft IIS", "(?:Microsoft )?IIS(?:2Bleed)?|NemesIIS"],
    ["SharePoint", "(?:Microsoft )?SharePoint"],
    ["Outlook", "(?:Microsoft )?Outlook"],
    ["Windows", "(?:Microsoft )?Windows"],
    ["PHP", "PHP(?:2Shell)?"],
    ["NGINX", "(?:NGINX|Nginx)(?:2Root)?"],
    ["Java", "Java(?:4Shell)?"],
    ["Log4j", "Log4(?:j|Shell)"],
    ["Apple devices", "Apple|iPhone|iOS|macOS"],
    ["Palo Alto", "Palo Alto(?: Networks)?|PAN-OS"],
    ["Fortinet", "Fortinet|FortiGate|FortiOS|FortiWeb"],
    ["Cisco", "Cisco"],
    ["Citrix", "Citrix|NetScaler"],
    ["Ivanti", "Ivanti"],
    ["PostgreSQL", "PostgreSQL"],
    ["TeamCity", "(?:JetBrains )?TeamCity"],
    ["Oracle", "Oracle"],
    ["7-Zip", "7-Zip"],
    ["Notepad++", "Notepad\\+\\+"],
    ["Node.js", "Node\\.js"],
    ["Next.js", "Next\\.js"],
    ...[
      "Barracuda", "Drupal", "ServiceNow", "SonicWall", "VMware", "Vite", "TeamViewer", "WordPress", "WooCommerce", "Joomla",
      "Magento", "Shopify", "TYPO3", "GeoServer", "OpenSSH", "OpenSSL", "Apache", "Linux", "Android", "Chrome", "Firefox", "Zyxel",
      "Siemens", "GitLab", "GitHub", "Jenkins", "Jira", "Confluence", "Docker", "Kubernetes", "Redis", "MongoDB", "MySQL", "MariaDB",
      "SAP", "QNAP", "Synology", "TP-Link", "D-Link", "Netgear", "ASUS", "MikroTik", "Ubiquiti", "Juniper", "Veeam", "SolarWinds",
      "ConnectWise", "ScreenConnect", "MOVEit", "Adobe", "WinRAR", "Zimbra", "Roundcube", "Exim", "cPanel", "Plesk", "Salesforce", "Okta",
      "CrowdStrike", "Sophos", "Splunk", "Grafana", "Zoom", "Slack", "WhatsApp", "F5",
    ].map((n) => [n, n] as [string, string]),
  ] as Array<[string, string]>
).map(([name, pattern]) => [name, new RegExp(`(?<![\\w.-])(?:${pattern})(?![\\w-]|\\.\\w)`)] as const);

const DIGEST = /^\W*(?:week in review|(?:weekly )?recap\b|in other news|(?:weekly |monthly )?round-?up\b|threatsday)/i;
const FLAW = /\b(?:flaws?|vulnerabilit(?:y|ies)|bugs?|zero-days?|0-days?|rce|cve-\d{4}-\d+)\b/i;
const SEVERAL = /\b(?:flaws|vulnerabilities|bugs|zero-days|0-days)\b/i;
const ATTACKED = /\b(?:attackers|hackers|threat actors|criminals|gangs?)\s+(?:are\s+)?(?:actively\s+)?exploit|\bexploited\b|\bunder\s+(?:active\s+|mass\s+)?(?:attack|exploitation)\b|\bin[- ]the[- ]wild\b/i;
/** Words that make an attack possible or suspected rather than reported as fact. */
const NOT_CERTAIN = /\b(?:suspect\w*|attempt\w*|could|may|might|can|potential\w*|possibl[ey]|alleged\w*|not|no evidence|no signs?|proof[- ]of[- ]concept|poc|(?:lets?|letting|allow(?:s|ing)?)\s+(?:remote\s+|unauthenticated\s+)*(?:attackers|hackers))\b/i;
/** Fine beside an attack that is reported as fact. */
const STILL_CERTAIN = /\b(?:no patch yet|not (?:yet )?patched)\b/gi;

const NAME_WORD = "(?:[a-z]*\\p{Lu}[\\p{L}\\p{N}&.'’-]*|[a-z0-9-]+\\.(?:io|com|net|org|ai|co))";
const ORG = `(?<![\\p{L}\\p{N}.-])(${NAME_WORD}(?:\\s+${NAME_WORD}){0,3})`;
const BREACH_REPORTED = new RegExp(`${ORG}\\s+(?:[Dd]iscloses?|[Cc]onfirms?|[Rr]eports?|[Ss]ays?|[Ss]uffers?|[Nn]otifies|[Hh]it [Bb]y)\\s[^:;]{0,80}?\\b[Bb]reach\\b`, "u");
const BREACH_NAMED = new RegExp(`${ORG}\\s+[Dd]ata\\s+[Bb]reach\\b`, "u");
const BREACH_NOT_CERTAIN = /\b(?:investigat\w*|alleged\w*|claims?|claimed|den(?:y|ies)|suspect\w*|possible|potential)\b/i;
const DESCRIBES_ORG = /^.*\b(?:giant|firm|provider|company|maker|marketplace|retailer|platform|chain|group|operator|startup)\s+/i;
/** Capitalised words that start a headline without naming anyone. */
const NOT_A_NAME = /^(?:a|an|the|new|another|massive|major|huge|critical|recent|latest|vendor|supplier|customer|third-party|up|over|how|why|what|when)\b/i;

export const isDigest = (title: string): boolean => DIGEST.test(title);

/** What one headline plainly says, or null. */
export function toStory({ title, source }: Headline): Story | null {
  const provider = /^(.+) status$/.exec(source)?.[1];
  if (provider) return /^resolved\b/i.test(title) ? null : { name: provider, kind: "outage", several: false };
  if (isDigest(title)) return null;

  const product = firstProduct(title);
  if (product && FLAW.test(title)) {
    const attacked = ATTACKED.test(title) && !NOT_CERTAIN.test(title.replace(STILL_CERTAIN, ""));
    return { name: product, kind: attacked ? "attacked" : "flaw", several: SEVERAL.test(title) };
  }

  if (BREACH_NOT_CERTAIN.test(title)) return null;
  const org = (BREACH_REPORTED.exec(title) ?? BREACH_NAMED.exec(title))?.[1].replace(DESCRIBES_ORG, "").replace(/\s+(?:Puts|Says|Sets|Links|Blames)$/, "").trim();
  if (!org || NOT_A_NAME.test(org)) return null;
  return { name: org, kind: "breach", several: false };
}

/** The product a headline names first. */
function firstProduct(title: string): string | null {
  let best: { name: string; at: number } | null = null;
  for (const [name, pattern] of PRODUCTS) {
    const at = pattern.exec(title)?.index;
    if (at !== undefined && (!best || at < best.at)) best = { name, at };
  }
  return best?.name ?? null;
}

/** One story per name, in order. An attack reported by any headline wins. */
export function toStories(headlines: readonly Headline[], more: readonly Story[] = []): Story[] {
  const byName = new Map<string, Story>();
  for (const story of [...headlines.map(toStory), ...more]) {
    if (!story) continue;
    const seen = byName.get(story.name);
    if (!seen) byName.set(story.name, { ...story });
    else if (story.kind === "attacked" && seen.kind === "flaw") byName.set(story.name, { ...story, several: story.several || seen.several });
  }
  return [...byName.values()];
}

function listOf(names: readonly string[], joiner = "and"): string {
  return names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} ${joiner} ${names[names.length - 1]}`;
}

type Group = { kind: StoryKind; stories: Story[] };

/** Flaws under attack first, as what a reader can act on; a provider's outage last. */
const RANK: Record<StoryKind, number> = { attacked: 0, flaw: 1, breach: 1, outage: 2 };

/** Stories by kind, otherwise in the order given. */
function grouped(stories: readonly Story[]): Group[] {
  const groups: Group[] = [];
  for (const story of stories) {
    const group = groups.find((g) => g.kind === story.kind);
    if (group) group.stories.push(story);
    else groups.push({ kind: story.kind, stories: [story] });
  }
  return groups.sort((a, b) => RANK[a.kind] - RANK[b.kind]);
}

/** "Apple devices" reads well in a sentence, but not in "Apple devices security flaw". */
const titleName = (story: Story): string => (story.name === "Apple devices" ? "Apple" : story.name);

function titleClause({ kind, stories }: Group, max: number): string {
  const used = stories.slice(0, max);
  const names = listOf(used.map(titleName));
  const plural = used.length > 1 || used[0].several;
  switch (kind) {
    case "attacked":
      return `${names} ${plural ? "flaws" : "flaw"} under attack`;
    case "flaw":
      return `${names} security ${plural ? "flaws" : "flaw"}`;
    case "breach":
      return `${names} data ${plural ? "breaches" : "breach"}`;
    case "outage":
      return `${names} service problems`;
  }
}

/** Search results cut titles off at around 60 to 70 characters; cards wrap past about 80. */
const MAX_TITLE = 80;

export const longDate = (date: string): string =>
  new Date(`${date}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export type TitleOptions = {
  /** YYYY-MM-DD, used only when the stories alone don't make a new title. */
  date: string;
  /** Titles of the last few posts of the same kind. */
  recent?: readonly string[];
  weekly?: boolean;
  /** Nothing newsworthy happened at all. */
  quiet?: boolean;
};

/** A title saying what the post is about, never the same as a recent one. */
export function briefTitle(stories: readonly Story[], { date, recent = [], weekly = false, quiet = false }: TitleOptions): string {
  const prefix = weekly ? "Week in security: " : "";
  if (stories.length === 0) {
    if (quiet) return `Small business security check-in, ${longDate(date)}`;
    return `${weekly ? "Week in security" : "Security news"} ${weekly ? "to" : "for"} ${longDate(date)}`;
  }
  const fresh = stories.filter((s) => !recent.some((t) => t.includes(titleName(s))));
  const [first, second] = grouped(fresh.length > 0 ? fresh : stories);

  // The fullest wording that fits: two names a side, then fewer.
  const wordings = [[2, 2], [2, 1], [2, 0], [1, 1], [1, 0]].map(([a, b]) => titleClause(first, a) + (second && b > 0 ? `, plus ${titleClause(second, b)}` : ""));
  const title = prefix + (wordings.find((w) => w.length <= MAX_TITLE) ?? wordings[wordings.length - 1]);
  if (!recent.includes(title)) return title;
  return `${title}: ${longDate(date).replace(/ \d{4}$/, "")} update`;
}

const MAX_NAMED = 3;

/** What happened, as the post's opening and its summary. "" when no story can be named. */
export function leadParagraph(stories: readonly Story[]): string {
  return grouped(stories)
    .map(({ kind, stories: all }) => {
      const used = all.slice(0, MAX_NAMED);
      const names = listOf(used.map((s) => s.name));
      const plural = used.length > 1 || used[0].several;
      switch (kind) {
        case "attacked":
          return `Attackers are exploiting ${plural ? "flaws" : "a flaw"} in ${names}.`;
        case "flaw":
          return plural ? `Security flaws have been reported in ${names}.` : `A security flaw has been reported in ${names}.`;
        case "breach":
          return used.length > 1 ? `Data breaches have been reported at ${names}.` : `A data breach has been reported at ${names}.`;
        case "outage":
          return `${names} ${used.length > 1 ? "have" : "has"} reported service problems.`;
      }
    })
    .join(" ");
}

/** Plain steps for a reader who uses anything named above. "" when there is nothing to act on. */
export function whatToDo(stories: readonly Story[]): string {
  const lines = grouped(stories).map(({ kind, stories: all }) => {
    const names = listOf(all.slice(0, MAX_NAMED).map((s) => s.name), "or");
    switch (kind) {
      case "attacked":
        return `- **If you use ${names}:** check the supplier's site for an update or a workaround and apply it today. If someone else looks after your IT, ask them to confirm it's done.`;
      case "flaw":
        return `- **If you use ${names}:** install the latest update when you can this week, or ask whoever looks after your IT to.`;
      case "breach":
        return `- **If you have an account with ${names}:** change that password, and anywhere else you used the same one. Be wary of emails or calls that mention the breach.`;
      case "outage":
        return `- **If you rely on ${names}:** check its status page before changing anything on your side.`;
    }
  });
  return lines.length === 0 ? "" : `## What to do\n\n${lines.join("\n")}`;
}

/**
 * Items the recent posts didn't already mention, in order. If fewer than `atLeast`
 * are new, the best of the covered ones make up the number.
 */
export function notYetCovered<T>(items: readonly T[], keyOf: (item: T) => string, recentBodies: readonly string[], atLeast: number): T[] {
  const covered = (item: T) => {
    const key = keyOf(item);
    if (!key) return false;
    return recentBodies.some((body) => {
      for (let at = body.indexOf(key); at >= 0; at = body.indexOf(key, at + 1)) {
        if (!/[\w/-]/.test(body[at + key.length] ?? "")) return true;
      }
      return false;
    });
  };
  const fresh = items.filter((i) => !covered(i));
  return fresh.length >= atLeast ? fresh : [...fresh, ...items.filter(covered).slice(0, atLeast - fresh.length)];
}

/** A feed's summary without its boilerplate, cut at a sentence or a word. */
export function tidyExcerpt(text: string, max: number): string {
  const clean = text
    .replace(/\s*The post .* appeared first on .*$/s, "")
    .replace(/\s*\[(?:\.\.\.|…)\]\s*$/, "")
    .trim();
  if (clean.length <= max) return clean;
  const cut = clean.slice(0, max + 1);
  const sentence = /^.*[.!?](?=\s)/s.exec(cut)?.[0];
  if (sentence && sentence.length >= max / 2) return sentence;
  return `${cut.slice(0, Math.max(cut.lastIndexOf(" "), 1)).replace(/[\s,;:–—-]+$/, "")}…`;
}
