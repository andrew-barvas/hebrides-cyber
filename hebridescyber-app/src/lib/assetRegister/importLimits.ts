// Limits for importing an asset list, on their own so the page can use them
// without the code that compares and saves.
export const IMPORT_MAX_ROWS = 5000;
/** Rows saved per request, so a long list never outlasts one. */
export const IMPORT_BATCH = 25;
