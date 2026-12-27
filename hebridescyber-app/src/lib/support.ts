// When we answer, and the reference each message gets (CO-05). The one place
// for both, so the contact form, the dashboard's Help page and our own emails
// can't promise different things.
export const SUPPORT_HOURS = "Monday to Friday, 9am to 5pm UK time, except bank holidays";
export const REPLY_TIME = "within one working day";

/** Pure: "HC-1A2B3C4D", from the enquiry's own id, so nothing extra is stored and older enquiries have one too. */
export function supportReference(enquiryId: string): string {
  return `HC-${enquiryId.replace(/-/g, "").slice(0, 8).toUpperCase()}`;
}
