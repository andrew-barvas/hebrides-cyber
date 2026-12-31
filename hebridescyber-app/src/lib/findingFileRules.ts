// The limits on files attached to a finding, and what a list of them holds.
// Shared by the browser and the server, so no server imports here.
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_FILES_PER_FINDING = 10;
/** What one account's files come to, so storage stays within what we have. */
export const MAX_ACCOUNT_BYTES = 50 * 1024 * 1024;
export const MAX_FILE_NAME = 120;

export const PICTURE_ENDINGS = ["png", "jpg", "jpeg", "webp"];
export const TEXT_ENDINGS = ["txt", "log", "csv", "json", "md"];
export const FILE_ACCEPT = [...PICTURE_ENDINGS, "pdf", ...TEXT_ENDINGS].map((e) => `.${e}`).join(",");

/** A file as the API lists it. `canDelete` decides whether Delete is offered. */
export type FindingFile = { id: string; name: string; size: number; createdAt: string; addedByEmail: string | null; canDelete: boolean };

export const endingOf = (name: string): string => /\.([a-z0-9]+)$/i.exec(name)?.[1].toLowerCase() ?? "";
