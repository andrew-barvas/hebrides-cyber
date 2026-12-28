// The individual tests under each area of an engagement (engagementCoverage.ts),
// and what a result on one means (migration 167). Names are ours and say what is
// checked, never how: this repository is public, and an analyst doesn't need
// telling. Pure and free of server imports.
//
// Web ids are the published WSTG v4.2 ones, each read from the guide's own pages
// at its v4.2 tag (97 of them; its page on buffer overflows, which shares
// INPV-13, was removed by OWASP and is left out). API and cloud ids are ours.
// An id is stored against customers' engagements, so never reuse or renumber one.
import { COVERAGE_LISTS, areaName, listOf, type CoverageAreaId, type CoverageEntry, type TestCounts } from "./engagementCoverage";

export const TEST_STATUSES = ["not_started", "passed", "finding", "not_applicable", "not_tested"] as const;
export type TestStatus = (typeof TEST_STATUSES)[number];

export const TEST_LABEL: Readonly<Record<TestStatus, string>> = {
  not_started: "Not started",
  passed: "Done, no problem found",
  finding: "Done, finding raised",
  not_applicable: "Doesn't apply",
  not_tested: "Not tested",
};

/** A test left out has to say why. */
export const needsReason = (status: TestStatus): boolean => status === "not_applicable" || status === "not_tested";

const NAMES: Readonly<Record<CoverageAreaId, Readonly<Record<string, string>>>> = {
  INFO: {
    "01": "Search engines don't show anything meant to be private",
    "02": "The web server doesn't give away its exact version",
    "03": "Files written for search engines and tools don't point to private pages",
    "04": "Every application on the server is known and meant to be there",
    "05": "Page source and comments hold nothing private",
    "06": "Every place the application takes input is known",
    "07": "Every route through the application is known",
    "08": "The framework doesn't give away its exact version",
    "09": "The application doesn't give away its exact version",
    "10": "The servers and services behind the application are known",
  },
  CONF: {
    "01": "Network and server settings are safe and up to date",
    "02": "Sample files, debug settings and unused features are removed",
    "03": "Files of a sensitive type aren't handed out",
    "04": "Old copies, backups and forgotten files can't be reached",
    "05": "Admin pages are known and closed to the public",
    "06": "Only the request methods that are needed are allowed",
    "07": "Browsers are told to use an encrypted connection every time",
    "08": "Older cross-site policy files don't trust every site",
    "09": "Files and folders have the right permissions",
    "10": "No subdomain points to a service someone else could claim",
    "11": "Cloud storage used by the application is private",
  },
  IDNT: {
    "01": "Each role can do only what its job needs",
    "02": "Sign-up checks who is joining as the business expects",
    "03": "Only the right people can create or remove accounts",
    "04": "The system doesn't reveal which accounts exist",
    "05": "Usernames can't be easily predicted",
  },
  ATHN: {
    "01": "Sign-in details are sent only over an encrypted connection",
    "02": "No default passwords are in use",
    "03": "Repeated wrong passwords are slowed down or blocked",
    "04": "Pages that need sign-in can't be reached without it",
    "05": "\"Remember me\" doesn't store the password",
    "06": "Private pages aren't kept in the browser after use",
    "07": "Weak passwords are refused",
    "08": "Security questions can't be easily answered by someone else",
    "09": "Changing or resetting a password needs proof of who is asking",
    "10": "Other ways to sign in are as strong as the main one",
  },
  ATHZ: {
    "01": "Only the files meant to be served can be read",
    "02": "Pages and actions check permission every time",
    "03": "A person can't give themselves a higher role",
    "04": "A person can't open someone else's records",
  },
  SESS: {
    "01": "Session identifiers can't be predicted",
    "02": "Session cookies carry the right protections",
    "03": "A new session identifier is issued at sign-in",
    "04": "Session identifiers aren't exposed in links, logs or caches",
    "05": "Another site can't make a signed-in browser act without consent",
    "06": "Session ends after sign-out",
    "07": "Session ends after a period without use",
    "08": "Session data set in one place isn't trusted in another",
    "09": "A session can't easily be taken over by someone else",
  },
  INPV: {
    "01": "Text in a link can't run as code in the reader's browser",
    "02": "Saved text can't run as code when someone else views it",
    "03": "Unexpected request methods don't get round access rules",
    "04": "Repeated fields in a request are handled safely",
    "05": "Input can't change a database query",
    "06": "Input can't change a directory lookup",
    "07": "Input can't change how XML is read",
    "08": "Input can't add instructions to pages the server builds",
    "09": "Input can't change a search of XML data",
    "10": "Input can't change commands sent to a mail server",
    "11": "Input is never run as program code",
    "12": "Input can't reach the server's operating system",
    "13": "Input is never treated as a formatting instruction",
    "14": "Stored input can't cause harm later on",
    "15": "Servers agree on where each request and response ends",
    "16": "The system sends and receives only the web requests it should",
    "17": "A false site name in a request isn't trusted",
    "18": "Input can't run inside page templates",
    "19": "The server can't be steered into contacting systems it shouldn't",
  },
  ERRH: {
    "01": "Errors are handled without revealing private detail",
    "02": "Internal error traces aren't shown to visitors",
  },
  CRYP: {
    "01": "Connections use current, strong encryption",
    "02": "Error responses don't help anyone read encrypted data",
    "03": "Private information never travels unencrypted",
    "04": "Stored data uses strong, current encryption",
  },
  BUSL: {
    "01": "Values that make no business sense are refused",
    "02": "Requests the screens would never send are refused",
    "03": "Data people shouldn't change can't be changed",
    "04": "Response times don't give away private information",
    "05": "Limits on how often something can be used are kept to",
    "06": "Steps in a process can't be skipped or taken out of order",
    "07": "The application notices and responds to misuse",
    "08": "Only the expected types of file can be uploaded",
    "09": "Harmful files are refused or made safe",
  },
  CLNT: {
    "01": "The page's own scripts handle input safely",
    "02": "Input can't choose which script runs in the browser",
    "03": "Input can't change the content of a page",
    "04": "Links can't quietly send visitors to another site",
    "05": "Input can't change the styling of a page",
    "06": "Input can't change where a page loads its files from",
    "07": "Only trusted sites can read data across sites",
    "08": "Older plug-in content, if any, handles input safely",
    "09": "Another site can't hide our pages inside its own",
    "10": "Live connections check who is connecting and are encrypted",
    "11": "Messages between windows are accepted only from trusted sites",
    "12": "Nothing private is left in the browser's storage",
    "13": "Another site can't read private data by loading it as a script",
  },
  APIT: {
    "01": "A GraphQL interface checks permission and limits large queries",
  },

  AOBJ: {
    "01": "Reading a record checks that the caller may see it",
    "02": "Changing or deleting a record checks that the caller may",
    "03": "Lists and searches return only the caller's own records",
    "04": "Linked files and nested records are checked too",
  },
  AAUT: {
    "01": "Every call that needs sign-in refuses callers without it",
    "02": "Tokens are checked for who issued them and when they expire",
    "03": "Tokens and keys stop working when withdrawn",
    "04": "Repeated failed sign-ins are slowed down or blocked",
    "05": "Keys and tokens aren't exposed in links or responses",
  },
  APRP: {
    "01": "Responses hold only the fields the caller may see",
    "02": "Fields a caller may not change are refused or ignored",
    "03": "Errors don't reveal hidden fields",
  },
  ARES: {
    "01": "Each caller is limited in how often they can call",
    "02": "Large requests, uploads and result lists are capped",
    "03": "Work that costs money, such as text messages, is limited",
  },
  AFUN: {
    "01": "Admin calls refuse ordinary callers",
    "02": "Each request method checks the caller's role",
    "03": "Calls nobody should use from outside aren't reachable",
  },
  AFLO: {
    "01": "Processes that automation could abuse are known",
    "02": "Those processes notice and slow down automated use",
  },
  ASSR: {
    "01": "Addresses supplied by a caller are limited to approved places",
    "02": "Internal systems can't be reached through the API",
    "03": "Replies from other systems aren't passed back unchecked",
  },
  ACFG: {
    "01": "Connections to the API are always encrypted",
    "02": "The API answers only the request methods it needs",
    "03": "Rules on which websites may call the API are strict",
    "04": "Errors don't reveal internal detail",
    "05": "Servers behind the API are up to date",
  },
  AINV: {
    "01": "Every API host and version is known and has an owner",
    "02": "Old versions are switched off or equally protected",
    "03": "Test systems don't hold live data or stand open",
    "04": "Published documentation doesn't expose private calls",
  },
  AUPS: {
    "01": "Data from other companies' APIs is checked before use",
    "02": "Connections to other APIs are encrypted and verified",
    "03": "Slow, large or failed replies are handled safely",
  },

  CIAM: {
    "01": "The most powerful account is protected and not used day to day",
    "02": "Everyone who signs in needs a second step",
    "03": "Unused accounts and access keys are removed",
    "04": "Access keys are changed regularly",
    "05": "Nobody holds full access without needing it",
    "06": "Guests and outside accounts are known and limited",
  },
  CSTO: {
    "01": "Stored files can't be read by the public",
    "02": "Stored files are encrypted",
    "03": "Storage accepts only encrypted connections",
    "04": "Links that share stored files are limited and expire",
  },
  CNET: {
    "01": "Remote admin ports aren't open to the whole internet",
    "02": "Firewall rules allow only what is needed",
    "03": "Default networks and rules aren't relied on",
    "04": "Network traffic is recorded",
  },
  CLOG: {
    "01": "Account activity is recorded in every region",
    "02": "Logs are protected from change and deletion",
    "03": "Logs are kept long enough to look back",
    "04": "Access to sensitive storage is recorded",
  },
  CMON: {
    "01": "Someone is told when permissions change",
    "02": "Someone is told when network rules change",
    "03": "Someone is told when logging is changed or turned off",
    "04": "Someone is told about unusual or refused sign-ins",
  },
  CCMP: {
    "01": "Virtual servers have no public address they don't need",
    "02": "Server disks are encrypted",
    "03": "Servers and images are kept up to date",
    "04": "Servers and containers hold only the access they need",
    "05": "The service that gives a server its own credentials is protected",
  },
  CDAT: {
    "01": "Databases can't be reached from the public internet",
    "02": "Databases are encrypted",
    "03": "Databases accept only encrypted connections",
    "04": "Databases are backed up automatically",
    "05": "Database activity is recorded",
  },
  CKEY: {
    "01": "Encryption keys are changed regularly",
    "02": "Only the right people and systems can use each key",
    "03": "Secrets are kept in a secret store, not in code or settings",
    "04": "Deleted keys and secrets can be recovered for a while",
    "05": "Keys, secrets and certificates have an expiry date",
  },
};

export type ChecklistTest = { id: string; area: CoverageAreaId; name: string; reference: string };

const PREFIX = { web: "WSTG", api: "API", cloud: "CLOUD" } as const;

/** Every test, in the order the areas are listed. */
export const CHECKLIST: readonly ChecklistTest[] = COVERAGE_LISTS.flatMap((l) =>
  l.areas.flatMap(({ id: area }) =>
    Object.entries(NAMES[area])
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([n, name]) => {
        const id = `${PREFIX[l.id]}-${area}-${n}`;
        return { id, area, name, reference: l.id === "web" ? `${id}, OWASP Web Security Testing Guide v4.2` : l.guide.replace(/^the /, "") };
      }),
  ),
);

export const testsIn = (area: string): readonly ChecklistTest[] => CHECKLIST.filter((t) => t.area === area);

/** The area an id names, null for anything that isn't one of our ids. */
export function areaOfTest(id: string): string | null {
  const area = /^[A-Z]+-([A-Z]{4})-\d{2}$/.exec(id)?.[1];
  return area && listOf(area) ? area : null;
}

export type ChecklistRow = { test_id: string; status: TestStatus; reason: string; note: string };
type Result = Pick<ChecklistRow, "test_id" | "status" | "reason">;

/** Whether anyone has used this area's checklist, even to put a test back to not started. */
const isUsed = (area: string, rows: readonly Result[]): boolean => rows.some((r) => r.status !== "not_started" && areaOfTest(r.test_id) === area);

/** The area's tests with no result yet. */
export function testsLeft(area: string, rows: readonly Result[]): ChecklistTest[] {
  const settled = new Set(rows.filter((r) => r.status !== "not_started").map((r) => r.test_id));
  return testsIn(area).filter((t) => !settled.has(t.id));
}

/**
 * Why these areas can't be done, or null when they can. An area whose checklist
 * nobody has used is never held back: the areas alone are still a valid record.
 */
export function checklistProblem(areas: readonly string[], rows: readonly Result[]): string | null {
  const open = areas.flatMap((a) => {
    const left = isUsed(a, rows) ? testsLeft(a, rows).length : 0;
    return left > 0 ? [`${areaName(a)} (${left} test${left === 1 ? "" : "s"})`] : [];
  });
  return open.length > 0 ? `An area can't be done while its checklist has tests not started: ${open.join(", ")}. Give each one a result first.` : null;
}

export function testCounts(area: string, rows: readonly Result[]): TestCounts | undefined {
  if (!isUsed(area, rows)) return undefined;
  const found = testsIn(area).flatMap((t) => rows.find((r) => r.test_id === t.id) ?? []);
  const having = (...statuses: TestStatus[]) => found.filter((r) => statuses.includes(r.status));
  return {
    total: testsIn(area).length - having("not_applicable").length,
    done: having("passed", "finding").length,
    notTested: having("not_tested").length,
    reasons: [...new Set(having("not_tested").map((r) => r.reason.trim()).filter(Boolean))],
  };
}

/** The areas with their counts, where the checklist was used and the area applies. */
export function withTestCounts(entries: readonly CoverageEntry[], rows: readonly Result[]): CoverageEntry[] {
  return entries.map((e) => {
    const tests = e.status === "not_applicable" ? undefined : testCounts(e.area, rows);
    return tests ? { ...e, tests } : e;
  });
}
