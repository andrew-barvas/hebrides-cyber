// Account erasure against a real Postgres: deleting the auth user must never
// be refused by another table (npm run account:erase relies on it), and the
// audit log must not keep the person's identity afterwards.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const uid = (n: number) => `a0000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

describe.skipIf(!DB_TESTS_ENABLED)("account erasure (real Postgres)", () => {
  let db: TestDb;
  let next = 1;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const user = async () => {
    const id = uid(next++);
    const email = `u${next}@erase.test`;
    await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    return { id, email };
  };
  const erase = (id: string) => q("delete from auth.users where id = $1", [id]);
  const template = async (owner: string, extra: { status?: string; approvedBy?: string } = {}) =>
    (
      await q(
        `insert into phishing_templates (owner, name, subject, sender_name, sender_local_part, body_html, body_text, lesson_clues, status, approved_by, approved_at)
         values ($1, 'T', 'S', 'IT', 'it', '<p>x</p>', 'x', '{clue}', $2, $3, case when $3::uuid is null then null else now() end) returning id`,
        [owner, extra.status ?? "draft", extra.approvedBy ?? null],
      )
    ).rows[0].id as string;

  const seedCampaign = async (owner: string, templateId: string) => {
    const auth = await q(
      `insert into phishing_authorizations (owner, authorised_by_name, authorised_by_email, domains, window_start, window_end, signed_at, expires_at)
       values ($1, 'N', 'n@erase.test', '{erase.test}', now(), now() + interval '7 days', now(), now() + interval '30 days') returning id`,
      [owner],
    );
    await q(
      `insert into phishing_campaigns (owner, authorization_id, template_id, template_version, name, window_start, window_end)
       values ($1, $2, $3, 1, 'C', now(), now() + interval '1 day')`,
      [owner, auth.rows[0].id, templateId],
    );
  };

  beforeAll(async () => {
    db = await createTestDb();
  }, 60_000);

  afterAll(async () => {
    await db?.drop();
  });

  it("no foreign key to auth.users refuses the delete", async () => {
    const { rows } = await q(
      `select c.conrelid::regclass::text || '.' || a.attname as col
         from pg_constraint c
         join pg_attribute a on a.attrelid = c.conrelid and a.attnum = any (c.conkey)
        where c.contype = 'f' and c.confrelid = 'auth.users'::regclass and c.confdeltype in ('a', 'r')
        order by 1`,
    );
    expect(rows.map((r) => r.col)).toEqual([]);
  });

  it("no 'on delete set null' column is declared not null", async () => {
    const { rows } = await q(
      `select c.conrelid::regclass::text || '.' || a.attname as col
         from pg_constraint c
         join pg_attribute a on a.attrelid = c.conrelid and a.attnum = any (c.conkey)
        where c.contype = 'f' and c.confdeltype = 'n' and a.attnotnull`,
    );
    expect(rows.map((r) => r.col)).toEqual([]);
  });

  it("erases someone with an audit entry, which every deletion request writes", async () => {
    const u = await user();
    await q("insert into audit_logs (actor, actor_email, action) values ($1, $2, 'account.deletion_requested')", [u.id, u.email]);
    await erase(u.id);
    expect((await q("select 1 from auth.users where id = $1", [u.id])).rowCount).toBe(0);
  });

  it("erases an article's author and keeps the article", async () => {
    const u = await user();
    await q("insert into blog_posts (slug, title, excerpt, body, author_id) values ('erase-me', 'T', 'E', 'B', $1)", [u.id]);
    await erase(u.id);
    expect((await q("select author_id from blog_posts where slug = 'erase-me'")).rows).toEqual([{ author_id: null }]);
  });

  it("erases someone who invited a member and added an allowed address in another organisation", async () => {
    const [owner, member, leaver] = [await user(), await user(), await user()];
    const org = (await q("insert into organizations (name, slug, owner_id) values ('O', 'erase-org', $1) returning id", [owner.id])).rows[0].id;
    await q("insert into org_members (org_id, user_id, invited_by) values ($1, $2, $3)", [org, member.id, leaver.id]);
    await q("insert into ip_allowlist (org_id, cidr, created_by) values ($1, '203.0.113.0/24', $2)", [org, leaver.id]);
    await erase(leaver.id);
    expect((await q("select invited_by from org_members where org_id = $1", [org])).rows).toEqual([{ invited_by: null }]);
    expect((await q("select created_by from ip_allowlist where org_id = $1", [org])).rows).toEqual([{ created_by: null }]);
  });

  it("erases an account that ran a phishing campaign from its own template", async () => {
    const u = await user();
    const t = await template(u.id);
    await seedCampaign(u.id, t);
    await erase(u.id);
    expect((await q("select 1 from phishing_templates where id = $1", [t])).rowCount).toBe(0);
  });

  it("still refuses to delete a template a campaign used", async () => {
    const u = await user();
    const t = await template(u.id);
    await seedCampaign(u.id, t);
    await expect(q("delete from phishing_templates where id = $1", [t])).rejects.toMatchObject({ code: "23503" });
  });

  it("erases a team member who approved someone else's phishing template", async () => {
    const [owner, approver] = [await user(), await user()];
    const t = await template(owner.id, { status: "approved", approvedBy: approver.id });
    await erase(approver.id);
    expect((await q("select status, approved_by from phishing_templates where id = $1", [t])).rows).toEqual([{ status: "approved", approved_by: null }]);
  });

  it("scrub_audit_identity: takes the person out of the audit log and leaves everyone else's entries", async () => {
    const [u, team, other] = [await user(), await user(), await user()];
    const add = async (r: { actor?: string | null; email?: string | null; owner?: string | null; resource?: string | null; meta?: unknown }) =>
      (
        await q("insert into audit_logs (actor, actor_email, owner, action, resource_type, resource_id, metadata) values ($1, $2, $3, 'x.y', 'r', $4, $5) returning id", [
          r.actor ?? null, r.email ?? null, r.owner ?? null, r.resource ?? null, JSON.stringify(r.meta ?? { k: 1 }),
        ])
      ).rows[0].id as string;
    const ids = {
      own: await add({ actor: u.id, email: u.email, owner: u.id, resource: u.id }),
      stripe: await add({ actor: u.id, email: u.email.toUpperCase(), resource: "evt_1" }),
      inTeam: await add({ actor: u.id, email: u.email, owner: team.id, resource: "key_1" }),
      memberHere: await add({ actor: team.id, email: team.email, owner: u.id }),
      invited: await add({ actor: team.id, email: team.email, owner: team.id, meta: { invited_email: u.email } }),
      similar: await add({ actor: other.id, email: `x${u.email}`, owner: other.id, meta: { email: `x${u.email}` } }),
    };
    const scrub = async (dry: boolean) => (await q("select scrub_audit_identity($1, $2, $3) as n", [u.id, u.email, dry])).rows[0].n as number;
    const read = async (id: string) => (await q("select actor, actor_email, owner, action, resource_id, metadata from audit_logs where id = $1", [id])).rows[0];

    expect(await scrub(true)).toBe(5);
    expect((await read(ids.own)).actor).toBe(u.id);
    expect(await scrub(false)).toBe(5);

    expect(await read(ids.own)).toEqual({ actor: null, actor_email: null, owner: null, action: "x.y", resource_id: null, metadata: null });
    // The Stripe event id stays, so a late retry is still recognised.
    expect(await read(ids.stripe)).toMatchObject({ actor: null, actor_email: null, resource_id: "evt_1", metadata: null });
    expect(await read(ids.inTeam)).toEqual({ actor: null, actor_email: null, owner: team.id, action: "x.y", resource_id: "key_1", metadata: { k: 1 } });
    expect(await read(ids.memberHere)).toMatchObject({ actor: team.id, owner: null, metadata: null });
    expect(await read(ids.invited)).toMatchObject({ actor: team.id, owner: team.id, metadata: null });
    expect(await read(ids.similar)).toMatchObject({ actor: other.id, actor_email: `x${u.email}`, metadata: { email: `x${u.email}` } });
    expect(await scrub(false)).toBe(0);
    await erase(u.id);
  });

  it("scrub_audit_identity: works without an email, and only the service role can call it", async () => {
    const u = await user();
    await q("insert into audit_logs (actor, actor_email, action) values ($1, 'old@erase.test', 'x.y')", [u.id]);
    const call = "select scrub_audit_identity($1, null, false) as n";
    for (const actor of [{ role: "anon" as const }, { role: "authenticated" as const, uid: u.id }]) {
      await expect(asActor(db, actor, (c) => c.query(call, [u.id]))).rejects.toMatchObject({ code: "42501" });
    }
    expect((await asActor(db, { role: "service_role" }, (c) => c.query(call, [u.id]))).rows).toEqual([{ n: 1 }]);
  });

  it("097 re-applies without changing the rules", async () => {
    const rules = async () =>
      (await q("select conname, confdeltype from pg_constraint where conname in ('audit_logs_actor_fkey', 'blog_posts_author_id_fkey', 'org_members_invited_by_fkey', 'ip_allowlist_created_by_fkey') order by 1")).rows;
    const before = await rules();
    expect(before.map((r) => r.confdeltype)).toEqual(["n", "n", "n", "n"]); // on delete set null
    await q(readMigration("097_account_erasure.sql"));
    expect(await rules()).toEqual(before);
  });
});
