// The limits on screenshot evidence, and what a finding's list of them holds.
// Shared by the browser and the server, so no server imports here.
export const MAX_SCREENSHOT_BYTES = 1024 * 1024;
/** The longest side, in pixels. */
export const MAX_SCREENSHOT_SIDE = 2000;
export const MAX_PER_FINDING = 5;
export const MAX_PER_ENGAGEMENT = 40;
/** What one engagement's pictures come to, so the report's PDF can always be made. */
export const MAX_ENGAGEMENT_BYTES = 20 * 1024 * 1024;
export const MAX_CAPTION = 200;

export type Screenshot = {
  id: string;
  caption: string;
  /** SHA-256 of the JPEG, as it is served. */
  sha256: string;
  width: number;
  height: number;
  created_at: string;
  /** Set once the picture is gone. Its place and fingerprint stay. */
  deleted_at: string | null;
};
