import { beforeEach, expect, it, vi } from "vitest";

// Azure's client, over two containers held in memory.
const { containers, state } = vi.hoisted(() => ({ containers: new Map<string, Map<string, Date>>(), state: { stuck: "", down: false, lists: 0 } }));
vi.mock("@azure/storage-blob", () => ({
  BlobServiceClient: {
    fromConnectionString: () => ({
      getContainerClient: (name: string) => ({
        exists: async () => {
          if (state.down) throw new Error("storage is down");
          return containers.has(name);
        },
        listBlobsFlat: async function* () {
          state.lists++;
          for (const [blob, createdOn] of [...containers.get(name)!]) yield { name: blob, properties: { createdOn } };
        },
        deleteBlob: async (blob: string) => {
          if (blob === state.stuck) throw new Error("locked");
          containers.get(name)!.delete(blob);
        },
      }),
    }),
  },
}));

import { countOverdueFiles, deleteOldFiles, resetSweep, sweepOldFiles } from "./reportRetention";

const NOW = new Date("2027-01-10T12:00:00Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000);

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  resetSweep();
  Object.assign(state, { stuck: "", down: false, lists: 0 });
  containers.clear();
  containers.set("reports", new Map([["old.pdf", ago(91)], ["new.pdf", ago(89)]]));
  containers.set("host-screenshots", new Map([["old.jpg", ago(91)], ["new.jpg", ago(1)]]));
});
const left = (name: string) => [...containers.get(name)!.keys()];

it("deletes report PDFs and screenshots kept past 90 days, and leaves the rest", async () => {
  await sweepOldFiles("conn", NOW);
  expect(left("reports")).toEqual(["new.pdf"]);
  expect(left("host-screenshots")).toEqual(["new.jpg"]);
});

it("looks at most once a day", async () => {
  await sweepOldFiles("conn", NOW);
  await sweepOldFiles("conn", new Date(NOW.getTime() + 3_600_000));
  expect(state.lists).toBe(2);
  await sweepOldFiles("conn", new Date(NOW.getTime() + 25 * 3_600_000));
  expect(state.lists).toBe(4);
});

it("never throws, and tries again next time when storage was down", async () => {
  state.down = true;
  await expect(sweepOldFiles("conn", NOW)).resolves.toBeUndefined();
  state.down = false;
  await sweepOldFiles("conn", NOW);
  expect(left("reports")).toEqual(["new.pdf"]);
});

it("carries on past a file it can't delete, and says so", async () => {
  containers.get("reports")!.set("old2.pdf", ago(100));
  state.stuck = "old.pdf";
  expect(await deleteOldFiles("conn", "reports", 90, NOW)).toEqual({ deleted: 1, failed: 1 });
  expect(left("reports")).toEqual(["old.pdf", "new.pdf"]);
});

it("has nothing to do when a container was never made", async () => {
  containers.clear();
  expect(await deleteOldFiles("conn", "reports", 90, NOW)).toEqual({ deleted: 0, failed: 0 });
  expect(await countOverdueFiles("conn", NOW)).toBe(0);
});

it("counts overdue files without deleting any, allowing a day for the sweep", async () => {
  containers.get("reports")!.set("due-today.pdf", ago(90.5));
  containers.get("reports")!.set("late.pdf", ago(92));
  containers.get("host-screenshots")!.set("late.jpg", ago(120));
  expect(await countOverdueFiles("conn", NOW)).toBe(2);
  expect(left("reports")).toHaveLength(4);
});
