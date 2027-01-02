// @vitest-environment node
// Screenshots on a finding: the admin and customer routes together, against an
// in-memory database and file store.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpeg, jpegDataUrl } from "@/__tests__/helpers/screenshots";

const h = vi.hoisted(() => {
  const now: { db: null | { from: (t: string) => unknown }; files: null | { storage: unknown } } = { db: null, files: null };
  const rpc = vi.fn();
  const client = { from: (t: string) => now.db!.from(t), rpc, get storage() { return now.files!.storage; } };
  return { auth: vi.fn(), requireAdmin: vi.fn(), now, client, rpc };
});
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: h.client }));

import admin from "@/pages/api/admin/engagement-screenshots";
import progress from "@/pages/api/admin/engagement-progress";
import customer from "@/pages/api/engagements/[id]/screenshots";
import customerProgress from "@/pages/api/engagements/[id]/progress";
import customerJson from "@/pages/api/engagements/[id]/report-json";
import { keepReportVersion, openReportVersion } from "@/lib/engagementReportVersions";
import type { SupabaseClient } from "@supabase/supabase-js";
import customerReport from "@/pages/api/engagements/[id]/report";

const EID = "e1000000-0000-4000-8000-000000000001";
const FID = "f1000000-0000-4000-8000-000000000001";
const NONE = "e9000000-0000-4000-8000-000000000009";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;
let files: ReturnType<typeof fakeBucket>;

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  h.requireAdmin.mockReset().mockResolvedValue(null);
  h.rpc.mockReset().mockResolvedValue({ data: null, error: null });
  db = fakeDb(
    {
      engagements: [{ id: EID, owner: "o1", reference: "ENG-1", state: "in_window" }],
      engagement_findings: [{ id: FID, engagement_id: EID, owner: "o1", host: "a.example", check_id: "manual:1", severity: "high", title: "T", evidence: "Seen", business_impact: "", remediation: "", attack_refs: [], status: "draft" }],
      engagement_screenshots: [],
      engagement_reports: [],
      audit_logs: [],
    },
    { engagement_screenshots: { deleted_at: null } },
  );
  files = fakeBucket();
  h.now.db = db;
  h.now.files = files;
});

async function call(handler: NextApiHandler, method: "GET" | "POST" | "DELETE", query: Record<string, string>, body?: object) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  const raw = res._getData() as unknown;
  return { status: res._getStatusCode(), raw, headers: res._getHeaders(), json: typeof raw === "string" && raw.startsWith("{") ? JSON.parse(raw) : {} };
}
const asAdmin = (handler: NextApiHandler, method: "GET" | "POST" | "DELETE", query: Record<string, string>, body?: object) => {
  h.requireAdmin.mockResolvedValueOnce(ADMIN);
  return call(handler, method, query, body);
};
const post = (body: object) => asAdmin(admin, "POST", {}, { engagementId: EID, ...body });
const ADD = { action: "add", findingId: FID, caption: "The order page", covered: true, dataUrl: jpegDataUrl() };
const finding = () => db.tables.engagement_findings[0];
const audits = () => db.tables.audit_logs.map((a) => a.action);

describe("adding one", () => {
  it("stays ours while the finding is a draft, and reaches the customer once it is confirmed", async () => {
    const { status, json } = await post(ADD);
    expect(status).toBe(201);
    const query = { id: EID, screenshot: json.id };
    const listed = await asAdmin(progress, "GET", { engagementId: EID });
    expect(listed.json.findings[0].screenshots).toMatchObject([{ id: json.id, caption: "The order page" }]);
    expect((await call(customer, "GET", query)).status).toBe(404);

    finding().status = "confirmed";
    const seen = await call(customerProgress, "GET", { id: EID });
    expect(seen.json.findings[0].screenshots).toMatchObject([{ id: json.id, caption: "The order page" }]);
    expect(String(seen.raw)).not.toMatch(/enc:v1|object_key/);
    const picture = await call(customer, "GET", query);
    expect(picture.status).toBe(200);
    expect(Buffer.compare(picture.raw as Buffer, jpeg())).toBe(0);
    expect(picture.headers).toMatchObject({ "content-type": "image/jpeg", "x-content-type-options": "nosniff", "cache-control": "private, no-store" });

    finding().status = "withdrawn";
    expect((await call(customer, "GET", query)).status).toBe(404);
    expect((await call(customerProgress, "GET", { id: EID })).json.findings[0].screenshots).toEqual([]);
    // Ours: never in the customer's log, and never with the caption.
    expect(db.tables.audit_logs.find((a) => a.action === "engagement_screenshot.added")).toMatchObject({ metadata: { finding_id: FID, screenshot_id: json.id } });
    expect(JSON.stringify(db.tables.audit_logs)).not.toContain("order page");
  });

  it.each([
    ["nobody has checked what it shows", { covered: false }, 400],
    ["it has no caption", { caption: " " }, 400],
    ["the caption holds a password", { caption: "password is Winter2026!" }, 400],
    ["it is a PNG", { dataUrl: "data:image/png;base64,iVBORw0KGgo=" }, 400],
    ["it only says it is a JPEG", { dataUrl: "data:image/jpeg;base64,PHNjcmlwdD4=" }, 400],
    ["it still carries a location", { dataUrl: jpegDataUrl(jpeg({ extra: 0xe1 })) }, 400],
    ["the finding is on another engagement", { findingId: NONE }, 404],
    ["there is no such engagement", { engagementId: NONE }, 404],
  ])("is refused when %s", async (_what, over, status) => {
    expect((await post({ ...ADD, ...over })).status).toBe(status);
    expect(files.objects.size).toBe(0);
  });

  it("is refused before testing, once closed, on a withdrawn finding, and once the report is published", async () => {
    for (const state of ["booked", "closed"]) {
      db.tables.engagements[0].state = state;
      expect((await post(ADD)).status).toBe(409);
    }
    db.tables.engagements[0].state = "in_window";
    finding().status = "withdrawn";
    expect((await post(ADD)).status).toBe(409);
    finding().status = "ruled_out";
    expect((await post(ADD)).json.error).toMatch(/Reopen it/);
    finding().status = "confirmed";
    db.tables.engagement_reports = [{ engagement_id: EID, status: "published" }];
    expect((await post(ADD)).json.error).toMatch(/Take it back to draft/);
  });

  it("is refused without a key to seal it with, at the limit, and before the migration", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", "");
    expect((await post(ADD)).status).toBe(503);
    vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
    for (let i = 0; i < 5; i++) expect((await post(ADD)).status).toBe(201);
    expect((await post(ADD)).status).toBe(409);
    db.failing.engagement_screenshots = { code: "42P01", message: "no such table" };
    expect((await post(ADD)).status).toBe(503);
    expect((await asAdmin(progress, "GET", { engagementId: EID })).status).toBe(200);
  });
});

describe("removing one", () => {
  it("leaves nothing on a draft, and its place and fingerprint on one the customer could see", async () => {
    const first = (await post(ADD)).json.id;
    expect((await post({ action: "remove", screenshotId: first })).status).toBe(200);
    expect(db.tables.engagement_screenshots).toEqual([]);

    finding().status = "confirmed";
    const second = (await post(ADD)).json.id;
    expect((await post({ action: "remove", screenshotId: second })).status).toBe(200);
    expect(files.objects.size).toBe(0);
    const [shot] = (await call(customerProgress, "GET", { id: EID })).json.findings[0].screenshots;
    expect(shot).toMatchObject({ caption: "", sha256: expect.stringMatching(/^[0-9a-f]{64}$/), deleted_at: expect.any(String) });
    expect((await post({ action: "remove", screenshotId: second })).status).toBe(404);
    expect(audits().filter((a) => a === "engagement_screenshot.removed")).toHaveLength(2);
  });

  it("leaves nothing on one that was ruled out, which the customer never saw, and says nothing in their log", async () => {
    const { id } = (await post(ADD)).json;
    finding().status = "ruled_out";
    expect((await post({ action: "remove", screenshotId: id })).status).toBe(200);
    expect(db.tables.engagement_screenshots).toEqual([]);
    expect(db.tables.audit_logs.find((a) => a.action === "engagement_screenshot.removed")?.owner_id ?? null).toBeNull();
  });

  it("records who did it as a change to the report, and deletes nothing if the report is being published", async () => {
    const { id } = (await post(ADD)).json;
    h.rpc.mockResolvedValueOnce({ data: null, error: { code: "55000", message: "the report is published or being saved" } });
    const refused = await post({ action: "remove", screenshotId: id });
    expect(refused.status).toBe(409);
    expect(refused.json.error).toMatch(/being saved, or was just published/);
    expect(db.tables.engagement_screenshots[0].deleted_at).toBeNull();
    expect(files.objects.size).toBe(1);
    expect((await post({ action: "remove", screenshotId: id })).status).toBe(200);
    expect(h.rpc).toHaveBeenLastCalledWith("note_coverage_editor", { p_engagement_id: EID, p_by: ADMIN });
  });

  it("is refused once the report is published, and says when the storage is down", async () => {
    const { id } = (await post(ADD)).json;
    db.tables.engagement_reports = [{ engagement_id: EID, status: "acknowledged" }];
    expect((await post({ action: "remove", screenshotId: id })).status).toBe(409);
    db.tables.engagement_reports = [];
    files.failing = "storage down";
    expect((await post({ action: "remove", screenshotId: id })).status).toBe(500);
    expect(db.tables.engagement_screenshots[0].deleted_at).toBeNull();
  });
});

describe("opening one", () => {
  it("records each time our side does", async () => {
    const { id } = (await post(ADD)).json;
    const opened = await asAdmin(admin, "GET", { engagementId: EID, screenshot: id });
    expect(opened.status).toBe(200);
    expect(db.tables.audit_logs.at(-1)).toMatchObject({ action: "engagement_evidence.viewed", metadata: { what: "screenshot" } });
    // Asked for is on the record even when the picture then can't be opened.
    const before = audits().length;
    files.failing = "storage down";
    expect((await asAdmin(admin, "GET", { engagementId: EID, screenshot: id })).status).toBe(500);
    expect(audits().slice(before)).toEqual(["engagement_evidence.viewed"]);
    files.failing = null;
    expect((await asAdmin(admin, "GET", { engagementId: NONE, screenshot: id })).status).toBe(404);
    expect((await asAdmin(admin, "GET", { engagementId: EID, screenshot: "x" })).status).toBe(400);
  });

  it("is only for the owner or an admin, and says nothing of why it failed", async () => {
    finding().status = "confirmed";
    const { id } = (await post(ADD)).json;
    const query = { id: EID, screenshot: id };
    h.auth.mockResolvedValue({ ownerId: "o2", via: "session" });
    expect((await call(customer, "GET", query)).status).toBe(404);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "api_key" });
    expect((await call(customer, "GET", query)).status).toBe(403);
    h.auth.mockResolvedValue(null);
    expect((await call(customer, "GET", query)).status).toBe(401);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "session" });
    expect((await call(customer, "GET", { id: EID, screenshot: "x" })).status).toBe(404);
    files.failing = "bucket engagement-screenshots is down";
    const down = await call(customer, "GET", query);
    expect(down.status).toBe(500);
    expect(String(down.raw)).not.toContain("bucket");
    db.failing.engagement_screenshots = { code: "42P01", message: "no such table" };
    expect((await call(customer, "GET", query)).status).toBe(503);
  });

  it("is refused to anyone else on the admin route, and by any other method", async () => {
    expect((await call(admin, "GET", {})).status).toBe(403);
    expect((await asAdmin(admin, "DELETE", {})).status).toBe(405);
    expect((await call(customer, "POST", { id: EID }, {})).status).toBe(405);
  });
});

it("the kept copy of a published report matches it, and both hold fingerprints rather than pictures", async () => {
  finding().status = "confirmed";
  await post(ADD);
  db.tables.engagement_reports = [{ id: "r1", engagement_id: EID, owner: "o1", status: "published", summary: "S", published_at: "2026-12-10T00:00:00Z" }];
  db.tables.engagement_report_items = [{ id: "i1", report_id: "r1", included: true, host: "a.example", check_id: "manual:1", severity: "high", title: "T", priority: 1, attack_refs: [] }];
  const client = h.client as unknown as SupabaseClient;
  const kept = await keepReportVersion(client, "r1", ADMIN);
  expect(kept.ok).toBe(true);
  // Nothing can be added or removed while it is published, so the two stay the same.
  expect((await post(ADD)).status).toBe(409);
  expect((await post({ action: "remove", screenshotId: db.tables.engagement_screenshots[0].id })).status).toBe(409);
  const copy = await openReportVersion(client, "r1", 1);
  if (!copy.ok || !copy.data) throw new Error("no copy");
  const shots = JSON.parse(copy.data.content).findings[0].screenshots;
  expect(shots).toEqual([{ caption: "The order page", sha256: db.tables.engagement_screenshots[0].sha256, added_at: expect.anything(), deleted_at: null }]);
  const now = JSON.parse(String((await call(customerJson, "GET", { id: EID })).raw));
  expect(now.findings[0].screenshots).toEqual(shots);
  expect(copy.data.content).not.toMatch(/data:image|enc:v1|object_key/);
});

it("the published report lists them with their finding", async () => {
  finding().status = "confirmed";
  await post(ADD);
  db.tables.engagement_reports = [{ id: "r1", engagement_id: EID, status: "published", summary: "S" }];
  db.tables.engagement_report_items = [{ id: "i1", report_id: "r1", included: true, host: "a.example", check_id: "manual:1", severity: "high" }, { id: "i2", report_id: "r1", included: true, host: "a.example", check_id: "tls", severity: "low" }];
  const { json } = await call(customerReport, "GET", { id: EID });
  expect(json.items.map((i: { screenshots: unknown[] }) => i.screenshots.length)).toEqual([1, 0]);
});
