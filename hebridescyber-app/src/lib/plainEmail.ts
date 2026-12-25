import { escapeHtml, sendEmail } from "./email";

/** Plain paragraphs as an email, with its links made clickable. Whether it was sent. */
export async function sendPlainEmail(email: string, subject: string, text: string): Promise<boolean> {
  const { ok, error } = await sendEmail({
    to: email,
    subject,
    html: text
      .split("\n\n")
      .map((p) => `<p>${escapeHtml(p).replace(/\n/g, "<br>").replace(/https?:\/\/[^\s<]+/g, (url) => `<a href="${url}">${url}</a>`)}</p>`)
      .join(""),
  });
  if (!ok) console.error("[email] not sent (%s):", subject, error);
  return ok;
}
