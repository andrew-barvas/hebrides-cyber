// @vitest-environment node
// What a look at a connected cloud account does to the asset list (SC-35).
import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "../threatWatch/testDb";
import { encryptCredentials } from "../credentialEncryption";
import { forgetCloudAccount, lookAtCloudAccount, lookAtEveryCloudAccount, type Lister } from "./store";
import type { CloudListing, CloudService } from "./types";

const O = "owner-1";
const AZ = "aaaaaaaa-0000-4000-8000-000000000001";
const AW = "aaaaaaaa-0000-4000-8000-000000000002";
const NOW = new Date("2026-12-29T04:00:00Z");
const LATER = new Date("2026-12-30T04:00:00Z");
const listing = (hosts: string[], over: Partial<CloudListing> = {}, service: CloudService = "azure-app-service"): CloudListing => ({ signedIn: true, unread: [], systems: hosts.map((host) => ({ host, service, name: `${host.split(".")[0]}, uksouth` })), ...over });
const answers = (l: CloudListing): Lister => async () => l;

let db: MemoryDb;
beforeEach(() => {
  process.env.CREDENTIALS_ENC_KEY = Buffer.alloc(32, 7).toString("base64");
  vi.spyOn(console, "error").mockImplementation(() => {});
  const secret = encryptCredentials({ tenantId: "t", clientId: "c", clientSecret: "s", subscriptionId: "sub" });
  db = memoryDb({
    cloud_credentials: [
      { id: AZ, owner: O, provider: "azure", label: "Main", credentials_encrypted: secret, systems_unread: [] },
      { id: AW, owner: O, provider: "aws", label: "Shop", credentials_encrypted: encryptCredentials({ accessKeyId: "AK", secretAccessKey: "s" }), systems_unread: [] },
    ],
    subscriptions: [{ id: "s", owner: O, plan: "agency", status: "active" }],
    assets: [], asset_sources: [], asset_events: [], asset_inventory: [], monitored_targets: [],
  });
});

const asset = (host: string) => db.tables.assets.find((a) => a.asset_key === host);
const links = (host: string) => db.tables.asset_sources.filter((s) => s.asset_id === asset(host)?.id);
const row = (id = AZ) => db.tables.cloud_credentials.find((c) => c.id === id)!;
const look = (l: CloudListing, now = NOW, id = AZ) => lookAtCloudAccount(db.client, { ownerId: O, id }, { list: answers(l), now });

describe("looking at one cloud account", () => {
  it("puts what it finds on the asset list, says where it came from, and decides nothing about whose it is", async () => {
    expect(await look(listing(["shop.azurewebsites.net", "www.example.com"]))).toEqual({ status: "read", found: 2, unread: [] });
    expect(asset("shop.azurewebsites.net")).toMatchObject({ kind: "web_host", status: "active", last_seen_at: NOW.toISOString() });
    expect(asset("shop.azurewebsites.net")!.ownership_mark ?? null).toBeNull();
    expect(links("shop.azurewebsites.net")).toMatchObject([{ source: "cloud_account", discovered_via: "azure-app-service", source_name: "shop, uksouth", removed_at: null }]);
    expect(row()).toMatchObject({ systems_status: "read", systems_found: 2, systems_unread: [], systems_checked_at: NOW.toISOString(), validated_at: NOW.toISOString() });
    // Nothing that makes us contact it: scans and certificate checks work from these two lists.
    expect(db.tables.monitored_targets).toEqual([]);
    expect(db.tables.asset_inventory).toEqual([]);
  });

  it("marks one that has gone, and leaves the rest", async () => {
    await look(listing(["a.azurewebsites.net", "b.azurewebsites.net"]));
    await look(listing(["a.azurewebsites.net"]), LATER);
    expect(asset("b.azurewebsites.net")).toMatchObject({ status: "unknown", status_reason: "source_removed" });
    expect(links("b.azurewebsites.net")).toMatchObject([{ removed_at: LATER.toISOString(), source_name: "b, uksouth" }]);
    expect(asset("a.azurewebsites.net")!.status).toBe("active");
  });

  it("removes nothing from a service it couldn't read", async () => {
    await look(listing(["a.azurewebsites.net"]));
    expect(await look(listing([], { unread: ["azure-app-service"] }), LATER)).toEqual({ status: "read", found: 0, unread: ["azure-app-service"] });
    expect(links("a.azurewebsites.net")[0].removed_at).toBeNull();
    expect(row().systems_unread).toEqual(["azure-app-service"]);
  });

  it("changes nothing when the details are refused, and says so", async () => {
    await look(listing(["a.azurewebsites.net"]));
    expect(await look({ signedIn: false, systems: [], unread: [] }, LATER)).toEqual({ status: "refused" });
    expect(links("a.azurewebsites.net")[0].removed_at).toBeNull();
    expect(row()).toMatchObject({ systems_status: "refused", systems_found: 1, systems_checked_at: LATER.toISOString() });
  });

  it("keeps a system that another connected account still lists", async () => {
    await look(listing(["www.example.com"]));
    await look(listing(["www.example.com"], {}, "aws-cloudfront"), NOW, AW);
    await look(listing([]), LATER);
    expect(asset("www.example.com")!.status).toBe("active");
    expect(links("www.example.com").filter((l) => l.removed_at === null)).toHaveLength(1);
  });

  it("isn't recorded as read when the asset list couldn't be saved", async () => {
    db.fail({ table: "asset_sources", op: "*", message: "down" });
    expect(await look(listing(["a.azurewebsites.net"]))).toEqual({ status: "failed" });
    expect(row()).toMatchObject({ systems_status: "failed" });
  });

  it("is not found on another account", async () => {
    expect(await lookAtCloudAccount(db.client, { ownerId: "someone-else", id: AZ }, { list: answers(listing([])), now: NOW })).toEqual({ status: "not_found" });
  });
});

describe("disconnecting", () => {
  it("stops that account being a source, without deleting the asset", async () => {
    await look(listing(["a.azurewebsites.net"]));
    await forgetCloudAccount(db.client, O, AZ, LATER);
    expect(asset("a.azurewebsites.net")).toMatchObject({ status: "unknown", status_reason: "source_removed" });
  });
});

describe("the daily look", () => {
  it("looks at every account on a plan with it, and clears up after a connection that has gone", async () => {
    await look(listing(["old.azurewebsites.net"]));
    db.tables.cloud_credentials = [row(AW), { ...row(AW), id: "aaaaaaaa-0000-4000-8000-000000000003", owner: "free" }];
    const result = await lookAtEveryCloudAccount(db.client, { list: answers(listing(["d1.cloudfront.net"], {}, "aws-cloudfront")), now: LATER });
    expect(result).toEqual({ accounts: 1, found: 1, refused: 0, failed: 0, partly: 0 });
    expect(asset("d1.cloudfront.net")!.owner).toBe(O);
    expect(asset("old.azurewebsites.net")!.status).toBe("unknown");
  });

  it("carries on after one fails", async () => {
    const list: Lister = async (provider) => {
      if (provider === "aws") throw new Error("boom");
      return listing(["a.azurewebsites.net"]);
    };
    expect(await lookAtEveryCloudAccount(db.client, { list, now: NOW })).toMatchObject({ accounts: 2, found: 1, failed: 1 });
  });

  it("removes nothing when the connections couldn't be read", async () => {
    await look(listing(["a.azurewebsites.net"]));
    db.fail({ table: "cloud_credentials", op: "select", message: "down" });
    await expect(lookAtEveryCloudAccount(db.client, { list: answers(listing([])), now: LATER })).rejects.toThrow(/down/);
    expect(links("a.azurewebsites.net")[0].removed_at).toBeNull();
  });
});
