// Everything we send a customer, for /dashboard/alerts: what, when, to whom
// and how to stop it (MB-05). customerMessages.test.ts fails when code that
// sends email isn't accounted for here.
import type { AlertKind } from "./alertKinds";

/** The saved setting that switches a message off. */
export type MessageSwitch = "notify_email" | "notify_weekly_fix" | AlertKind;

export type CustomerMessage = {
  id: string;
  title: string;
  when: string;
  /** Who gets it, and on which channels. */
  goesTo: string;
  /** How it is controlled, when it isn't one of our switches: a sentence. */
  control: { switch: MessageSwitch } | { note: string; settings?: boolean };
};

export type MessageGroup = { title: string; messages: readonly CustomerMessage[] };

const CHAT = "Slack and Teams on Pro and above";
const OWNER = "Email to the account owner";
const OWNER_AND_CHAT = `${OWNER}. ${CHAT}`;
const ALWAYS = "Always sent";

const siteAlert = (id: AlertKind, title: string, when: string): CustomerMessage => ({ id, title, when, goesTo: OWNER_AND_CHAT, control: { switch: id } });

export const MESSAGE_GROUPS: readonly MessageGroup[] = [
  {
    title: "Scans and findings",
    messages: [
      { id: "urgent-finding", title: "New critical or high finding", when: "A scan finds a problem rated high or critical that wasn't there last time.", goesTo: OWNER, control: { note: `${ALWAYS} on a paid plan` } },
      { id: "scan-finished", title: "Scan finished", when: "Any scan finishes. You can limit it to low scores or new findings.", goesTo: OWNER, control: { switch: "notify_email" } },
      { id: "scan-failed", title: "Scan failed", when: "A scan of a site couldn't be completed. Once per site until a scan of it works again.", goesTo: OWNER, control: { switch: "notify_email" } },
      { id: "scan-chat", title: "New findings in chat", when: "A scan finds something that wasn't there last time.", goesTo: CHAT, control: { note: "Sent to each channel you connect", settings: true } },
      { id: "on-call", title: "On-call page", when: "A scan finds a new critical problem.", goesTo: "PagerDuty or Opsgenie", control: { note: "Sent if you connect one", settings: true } },
      { id: "fix-deadline", title: "Fix deadline", when: "A finding is close to its fix deadline, and again if it passes.", goesTo: `${OWNER}, on Agency and above`, control: { note: ALWAYS } },
      { id: "weekly-fix", title: "One thing to fix", when: "Once a week, when there is something worth fixing.", goesTo: OWNER, control: { switch: "notify_weekly_fix" } },
      { id: "monthly-digest", title: "Monthly score digest", when: "Once a month, with the latest score for each site.", goesTo: OWNER, control: { note: `${ALWAYS} on a paid plan` } },
      { id: "scheduled-report", title: "Scheduled reports", when: "On the days you choose.", goesTo: "Email to the people you list", control: { note: "Only the reports you set up", settings: true } },
      { id: "lookout-report", title: "Lookout report ready", when: "We publish a Lookout report for you.", goesTo: `${OWNER}, and to the Lookout contacts you choose`, control: { note: ALWAYS } },
      { id: "assigned", title: "Finding assigned", when: "Someone gives a finding, a Threat Watch exposure or other work on the work list to a colleague.", goesTo: "Email to that colleague", control: { note: ALWAYS } },
      { id: "plan-item-done", title: "Fix plan item done", when: "Someone you sent a fix plan to marks an item as done.", goesTo: OWNER, control: { note: ALWAYS } },
    ],
  },
  {
    title: "Changes to your sites and devices",
    messages: [
      siteAlert("new_hostnames", "New web address", "A new web address appears on your domain."),
      siteAlert("dns_changes", "DNS, email or network change", "Your domain's DNS or email settings change, or a site moves to another network."),
      siteAlert("new_services", "New service or software", "A scan sees a new service or new software on your site."),
      siteAlert("lookalike_domains", "Lookalike domain", "Someone registers a domain that looks like yours. Switched off, we also stop looking."),
      siteAlert("certificates", "Certificate", "A site's certificate is about to run out, or comes from a new issuer."),
      siteAlert("hosts_gone", "Web address gone", "One of your web addresses disappears from DNS and is still gone a day later."),
      siteAlert("quiet_devices", "Quiet device", "A device with the agent hasn't reported for two weeks."),
      siteAlert("device_protection", "Device protection", "A device with the agent has a protection switched off, a nearly full disk, updates waiting for a restart or a risky service opened."),
      siteAlert("slow_site", "Slow site", "A site loads much more slowly than usual, two scans in a row."),
      siteAlert("software_flaws", "Exploited flaw in your software", "A flaw being used in attacks turns up in a software parts list you uploaded. On Pro and above."),
      { id: "old-device-token", title: "Old device key used", when: "A device's old key is used after it was replaced.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "site-down", title: "Site down or back up", when: "UptimeRobot says one of your sites went down or recovered.", goesTo: `${OWNER}. Slack and Teams if connected`, control: { note: "Sent if you connect UptimeRobot", settings: true } },
    ],
  },
  {
    title: "Threats",
    messages: [
      { id: "threat-exposure", title: "Affected by a threat", when: "Threat Watch finds that something of yours is, or may be, exposed. Urgent ones are followed up if nobody deals with them.", goesTo: "Email to the account owner, and to team admins when urgent. Slack, Teams and webhooks on Pro and above", control: { note: "Choose the channels for each kind", settings: true } },
      { id: "threat-deadline", title: "Threat fix deadline", when: "A threat's fix deadline is three days away, or has passed, or a risk you accepted is about to end. One message covers them all.", goesTo: "The channels you chose for threats, and whoever the fix is given to. Team admins too once one is missed, on Pro and above", control: { note: "Choose the channels for each kind", settings: true } },
      { id: "threat-change", title: "A threat you're exposed to changed", when: "Attacks become much more likely, or the advice on fixing it changes.", goesTo: "The channels you chose for threats", control: { note: "Can be switched off in the threat settings", settings: true } },
      { id: "emerging-threat", title: "Newly exploited flaw", when: "A flaw now being used in attacks matches software we've seen on your sites.", goesTo: OWNER_AND_CHAT, control: { note: `${ALWAYS} on a paid plan` } },
      { id: "kit-watch", title: "Kit Watch", when: "Equipment you listed has a flaw being used in attacks, or is losing support.", goesTo: `${OWNER}, Slack and Teams, on Pro and above`, control: { note: "Only for equipment you list" } },
      { id: "threat-search", title: "Saved threat search", when: "Something new matches a search you saved. At most once a day.", goesTo: "Email to the person who saved it", control: { note: "Only for searches you save" } },
    ],
  },
  {
    title: "Penetration tests",
    messages: [
      { id: "engagement", title: "Test progress", when: "Testing opens or stops, we take a system out of it, want to add one or lower its speed limit, a critical finding is confirmed, a report or retest is ready, somebody closes a finding's ticket in your tracker, or we reply to you. We also remind you when you can sign for your systems, before testing starts or ends, about retests, and when an agreed fix date or a risk to review is near.", goesTo: `${OWNER}. Progress alerts also go to Slack and Teams if you turn that on for the test`, control: { note: ALWAYS } },
      { id: "test-finding-assigned", title: "Test finding assigned", when: "You give a penetration-test finding to a colleague to fix.", goesTo: "Email to that colleague", control: { note: ALWAYS } },
      { id: "test-finding-back", title: "A fixed problem may be back", when: "A regular scan sees something again that a retest showed was fixed.", goesTo: OWNER, control: { note: ALWAYS } },
    ],
  },
  {
    title: "Your account",
    messages: [
      { id: "sign-in", title: "Sign-up and password", when: "You confirm your address or reset your password.", goesTo: "Email to the person signing in", control: { note: ALWAYS } },
      { id: "billing", title: "Your plan", when: "A plan starts, a payment fails, a trial is about to end, or a plan ends or gets smaller.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "ownership", title: "Proof that you own a site", when: "We can't re-confirm it: 14 days before scans would stop, 3 days before, and on the day.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "repository", title: "Repository not linked to a site", when: "A repository you connected isn't being scanned because it has no site. Once per repository.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "chat-broken", title: "Slack or Teams stopped working", when: "A message to your channel isn't accepted. Once until it works again.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "webhook-off", title: "Webhook switched off", when: "A webhook didn't accept 20 messages in a row, so we stopped sending to it.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "on-call-failing", title: "On-call paging stopped working", when: "PagerDuty or Opsgenie didn't accept a page, and still didn't when we tried again. Once each time it fails.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "siem-failing", title: "Monitoring system not accepting events", when: "A monitoring system you connected has refused or missed our events for an hour. Once each time it fails.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "api-key-ending", title: "API key about to end", when: "An API key you gave an end date stops working: 14 days before, and once it has.", goesTo: OWNER, control: { note: ALWAYS } },
      { id: "new-sign-in", title: "New sign-in", when: "Your account is signed in to from a browser we haven't seen you use before.", goesTo: "Email to the person whose sign-in it is", control: { note: ALWAYS } },
      { id: "two-factor", title: "Two-factor sign-in needed", when: "Your team's owner asks everyone to use it and you haven't set it up.", goesTo: "Email to that team member", control: { note: ALWAYS } },
      { id: "access-review", title: "Team access review due", when: "It is time to confirm who should still be on your team. Once each time one is due.", goesTo: OWNER, control: { note: "Set how often, or turn it off, on your account page" } },
      { id: "ce-renewal", title: "Cyber Essentials renewal", when: "The certificate you told us about runs out: 60 days before, 14 days before, and once it has.", goesTo: OWNER, control: { note: "Only if you give us the date" } },
      { id: "supplier-due", title: "Supplier needs a look", when: "A review you planned is due, or a certificate a supplier gave you is within 30 days of running out. Once for each date.", goesTo: OWNER, control: { note: "Only for dates in your supplier register" } },
      { id: "document-request", title: "Document request", when: "Someone asks for a document on your public profile. They are emailed your answer.", goesTo: OWNER, control: { note: "Only for documents you offer on request" } },
    ],
  },
];
