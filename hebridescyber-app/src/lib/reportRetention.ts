// Report PDFs and estate screenshots are deleted after 90 days, as /privacy
// promises. The daily job (src/scripts/cleanup-retention.ts) does it when GitHub
// has the storage key. The site always has it, so it also clears old files itself,
// at most once a day, when it stores a new PDF.
import { SCREENSHOT_CONTAINER, SCREENSHOT_RETENTION_DAYS } from "./estateScreenshots";

export const REPORT_PDF_RETENTION_DAYS = 90;
export const REPORT_CONTAINER = "reports";
const DAY_MS = 86_400_000;
/** One sweep deletes at most this many per container, so nobody's download waits long. */
const SWEEP_LIMIT = 200;
const KEPT = [
  { container: REPORT_CONTAINER, days: REPORT_PDF_RETENTION_DAYS },
  { container: SCREENSHOT_CONTAINER, days: SCREENSHOT_RETENTION_DAYS },
];

async function openContainer(connectionString: string, name: string) {
  const { BlobServiceClient } = await import("@azure/storage-blob");
  const container = BlobServiceClient.fromConnectionString(connectionString).getContainerClient(name);
  return (await container.exists()) ? container : null;
}
type Listed = { properties: { createdOn?: Date; lastModified?: Date } };
function olderThan(file: Listed, days: number, now: Date): boolean {
  const made = file.properties.createdOn ?? file.properties.lastModified;
  return made !== undefined && made.getTime() < now.getTime() - days * DAY_MS;
}

/** Deletes the files in one container older than `days`. Throws if the storage can't be read. */
export async function deleteOldFiles(connectionString: string, name: string, days: number, now: Date = new Date(), limit = Infinity): Promise<{ deleted: number; failed: number }> {
  const result = { deleted: 0, failed: 0 };
  const container = await openContainer(connectionString, name);
  if (!container) return result;
  for await (const file of container.listBlobsFlat()) {
    if (result.deleted + result.failed >= limit) break;
    if (!olderThan(file, days, now)) continue;
    try {
      await container.deleteBlob(file.name);
      result.deleted++;
    } catch {
      result.failed++;
    }
  }
  return result;
}

let lastSweep = 0;
/** For tests. */
export function resetSweep(): void {
  lastSweep = 0;
}

/** Clears both containers, at most once a day for each running copy of the site. Never throws. */
export async function sweepOldFiles(connectionString: string, now: Date = new Date()): Promise<void> {
  if (now.getTime() - lastSweep < DAY_MS) return;
  lastSweep = now.getTime();
  try {
    for (const { container, days } of KEPT) {
      const { failed } = await deleteOldFiles(connectionString, container, days, now, SWEEP_LIMIT);
      if (failed > 0) console.error(`[retention] ${failed} old file(s) in "${container}" couldn't be deleted`);
    }
  } catch (e) {
    lastSweep = 0;
    console.error("[retention] couldn't clear old files:", (e as Error).message);
  }
}

/** How many files have been kept at least a day too long. Deletes nothing. Throws if the storage can't be read. */
export async function countOverdueFiles(connectionString: string, now: Date = new Date()): Promise<number> {
  let overdue = 0;
  for (const { container: name, days } of KEPT) {
    const container = await openContainer(connectionString, name);
    if (!container) continue;
    for await (const file of container.listBlobsFlat()) if (olderThan(file, days + 1, now)) overdue++;
  }
  return overdue;
}
