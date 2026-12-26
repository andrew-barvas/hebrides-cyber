// The portfolio API's answers for the desktop and phone specs: a client who is
// exposed and overdue, one on Basic, one we couldn't read, and our own account.
const cell = (n: Record<string, number>) => ({ exposed: 0, possibly: 0, notSeen: 0, couldntCheck: 0, checkFailed: 0, fixed: 0, overdue: 0, updatedAt: "2026-12-14T06:00:00Z", ...n });
const totals = (n: Record<string, number | null>) => ({ exposed: 0, possibly: 0, couldntCheck: 0, checkFailed: 0, overdue: 0, threatsExposed: 0, unchecked: 0, checked: 1, ...n });
const client = { own: false, role: "auditor", canAct: false, access: "full", countsRead: true, overdue: "ok" };

export const CLIENT_ID = "aaaaaaaa-0000-4000-8000-0000000000c1";

export const PORTFOLIO = {
  generatedAt: "2026-12-14T12:00:00Z",
  clientsRead: true,
  threats: [{ slug: "nemesiis", name: "NemesIIS", severity: "critical", cves: ["CVE-2026-142748"], checkable: true }],
  clients: [
    { ...client, ownerId: CLIENT_ID, label: "office@acme.test", cells: { nemesiis: cell({ exposed: 3, overdue: 2 }) }, totals: totals({ exposed: 3, overdue: 2, threatsExposed: 1 }) },
    { ...client, ownerId: "c2", label: "a-client-with-a-very-long-email-address@basic-plan-client.example.test", access: "counts", overdue: "plan", cells: { nemesiis: cell({ possibly: 1 }) }, totals: totals({ possibly: 1, overdue: null }) },
    { ...client, ownerId: "c3", label: "unread@client.test", countsRead: false, overdue: "unread", cells: {}, totals: null },
    { ...client, ownerId: "me", label: "Your account", own: true, role: "owner", canAct: true, cells: { nemesiis: cell({ notSeen: 2 }) }, totals: totals({}) },
  ],
};

const measured = { threats: 1, medianTimeToAlertMs: 7_200_000, medianTimeToFixMs: 259_200_000, total: 4, fixed: 2, patchedUnconfirmed: 0, open: 2, accepted: 0, gone: 0, within14: 1, late: 1 };
export const PORTFOLIO_METRICS = {
  periodDays: 365,
  clientsRead: true,
  overall: measured,
  clients: [
    { ownerId: CLIENT_ID, label: "office@acme.test", own: false, state: "ok", metrics: measured },
    { ownerId: "c2", label: "a-client-with-a-very-long-email-address@basic-plan-client.example.test", own: false, state: "plan", metrics: null },
  ],
};
