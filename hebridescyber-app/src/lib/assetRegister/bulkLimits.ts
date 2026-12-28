// Limits for changing many assets at once, on their own so the page can use them.
/** The most a person may change in one go. */
export const BULK_MAX = 500;
/** Assets per request, so a long selection never outlasts one. */
export const BULK_BATCH = 25;
