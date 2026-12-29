// How emailing a published Lookout report went (lookoutReportNotice.ts), in words
// for the admin tab. Apart from the sender, so the page carries no email code.

/** How many were emailed and how many couldn't be. `contacts` is null when the list couldn't be read. */
export type ReportNotice = { owner: boolean; contacts: { sent: number; failed: number } | null };

/** Pure: what the analyst is told after publishing. */
export function noticeMessage(notice: ReportNotice | undefined): string {
  if (!notice) return "";
  const people = (n: number) => `${n} contact${n === 1 ? "" : "s"}`;
  const out = [notice.owner ? "We emailed the account owner." : "The account owner couldn't be emailed, so tell them yourself."];
  if (!notice.contacts) out.push("We couldn't check whether every contact was emailed.");
  else {
    if (notice.contacts.sent > 0) out.push(`We emailed ${people(notice.contacts.sent)}.`);
    if (notice.contacts.failed > 0) out.push(`${people(notice.contacts.failed)} couldn't be emailed.`);
  }
  return out.join(" ");
}
