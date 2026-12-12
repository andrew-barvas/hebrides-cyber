// Starting points for a new template (design §3.4): generic, or styled as the
// customer's own internal mail. Never a real brand. An author copies one and
// edits it; it then goes through the same checks and approval as any other.

export type Starter = {
  id: string;
  name: string;
  difficulty: "easy" | "medium" | "hard";
  subject: string;
  sender_name: string;
  sender_local_part: string;
  body_html: string;
  lesson_clues: string[];
};

export const STARTERS: readonly Starter[] = [
  {
    id: "shared-document",
    name: "A shared document",
    difficulty: "medium",
    subject: "{{first_name}}, a document has been shared with you",
    sender_name: "Document sharing",
    sender_local_part: "share-notifications",
    body_html:
      "<p>Hi {{first_name}},</p><p>A colleague has shared a document with you: <strong>Q4 budget review</strong>.</p><p><a href=\"#\">Open the document</a></p><p>This link will expire in 24 hours.</p>",
    lesson_clues: [
      "You weren't expecting a document, and it doesn't say who shared it.",
      "The sender's address isn't from your organisation.",
      "The 24-hour expiry is there to rush you.",
    ],
  },
  {
    id: "parcel",
    name: "A missed delivery",
    difficulty: "easy",
    subject: "We tried to deliver your parcel",
    sender_name: "Delivery Updates",
    sender_local_part: "delivery-updates",
    body_html:
      "<p>Hello,</p><p>We were unable to deliver your parcel today because nobody was available to sign for it.</p><p><a href=\"#\">Choose a new delivery date</a></p><p>Parcels not rearranged within 48 hours are returned to the sender.</p>",
    lesson_clues: [
      "It doesn't name the company, the sender or what the parcel is.",
      "It uses a generic greeting rather than your name.",
      "The 48-hour deadline is there to make you act without checking.",
    ],
  },
  {
    id: "password-expiry",
    name: "A password expiry",
    difficulty: "medium",
    subject: "Your password expires today",
    sender_name: "IT Service Desk",
    sender_local_part: "it-servicedesk",
    body_html:
      "<p>Dear {{first_name}} {{last_name}},</p><p>The password for your work account expires today. To keep access to your email and files, please confirm your current password.</p><p><a href=\"#\">Keep my current password</a></p><p>IT Service Desk<br>{{company_name}}</p>",
    lesson_clues: [
      "Real IT teams never ask you to confirm your current password from an email.",
      "The sender's address isn't your IT team's usual address.",
      "It says your access will stop today, to make you hurry.",
    ],
  },
  {
    id: "internal-policy",
    name: "An internal policy update",
    difficulty: "hard",
    subject: "Updated holiday policy for {{date}}",
    sender_name: "HR Team",
    sender_local_part: "hr-team",
    body_html:
      "<p>Hi {{first_name}},</p><p>We've updated the holiday and leave policy for everyone in {{department}}. Please read the summary and confirm you've seen it by the end of the week.</p><p><a href=\"#\">Read the updated policy</a></p><p>Thanks,<br>HR Team, {{company_name}}</p>",
    lesson_clues: [
      "It looks like internal mail, but the sender's address is from outside your organisation.",
      "It asks you to sign in to read something that would normally be on your intranet or shared drive.",
    ],
  },
];

export function starterById(id: string): Starter | null {
  return STARTERS.find((s) => s.id === id) ?? null;
}
