// @vitest-environment node
// Account erasure (src/lib/accountErasure.ts) against real Postgres: the
// auth user can be deleted whatever they left behind, and what stays in
// audit_logs no longer identifies them. Unit tests use fakes, which can't
// show a foreign key refusing a delete.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const ANN = "aaaaaaaa-0000-0000-0000-0000000000e1";
const BOB = "bbbbbbbb-0000-0000-0000-0000000000e2";
const STAFF = "cccccccc-0000-0000-0000-0000000000e3";
const ANN_EMAIL = "ann@example.test";

describe.skipIf(!DB_TESTS_ENABLED)("account erasure (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb();
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("truncate audit_logs, blog_posts, organizations, teams, phishing_templates cascade");
    await q("delete from auth.users");
    for (const [id, email] of [[ANN, ANN_EMAIL], [BOB, "bob@example.test"], [STAFF, "staff@example.test"]]) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id, email]); // 059's trigger adds public.users
    }
    await q("update public.users set is_admin = true where id = $1", [STAFF]);
  });

  describe("deleting the auth user", () => {
    it("succeeds for someone with an audit entry, and keeps the entry", async () => {
      await q("insert into audit_logs (actor, action) values ($1, 'account.deletion_requested')", [ANN]);
      await q("delete from auth.users where id = $1", [ANN]);
      const { rows } = await q("select actor, action from audit_logs");
      expect(rows).toEqual([{ actor: null, action: "account.deletion_requested" }]);
    });

    it("succeeds for someone who wrote a blog post, invited an org member or added an IP range", async () => {
      await q("insert into blog_posts (slug, title, excerpt, body, author_id) values ('s', 't', 'e', 'b', $1)", [ANN]);
      const { rows: [org] } = await q("insert into organizations (name, slug, owner_id) values ('Bob Ltd', 'bob', $1) returning id", [BOB]);
      await q("insert into org_members (org_id, user_id, invited_by) values ($1, $2, $3)", [org.id, STAFF, ANN]);
      await q("insert into ip_allowlist (org_id, cidr, created_by) values ($1, '192.0.2.0/24', $2)", [org.id, ANN]);

      await q("delete from auth.users where id = $1", [ANN]);

      expect((await q("select author_id from blog_posts")).rows).toEqual([{ author_id: null }]);
      expect((await q("select invited_by from org_members")).rows).toEqual([{ invited_by: null }]);
      expect((await q("select created_by from ip_allowlist")).rows).toEqual([{ created_by: null }]);
    });

    const template = async (owner: string, approvedBy: string | null = null) =>
      (await q(
        `insert into phishing_templates (owner, name, subject, sender_name, sender_local_part, body_html, body_text, lesson_clues, status, approved_by, approved_at)
         values ($1, 'T', 'S', 'IT', 'it', '<p>x</p>', 'x', '{clue}', $2, $3, $4) returning id`,
        [owner, approvedBy ? "approved" : "draft", approvedBy, approvedBy ? new Date() : null],
      )).rows[0].id as string;

    it("succeeds for someone who approved another account's phishing template, which stays approved", async () => {
      const id = await template(BOB, ANN);
      await q("delete from auth.users where id = $1", [ANN]);
      const { rows } = await q("select status, approved_by, approved_at is not null as dated from phishing_templates where id = $1", [id]);
      expect(rows).toEqual([{ status: "approved", approved_by: null, dated: true }]);
    });

    it("still refuses an approved template that nobody ever approved", async () => {
      const id = await template(BOB);
      await expect(q("update phishing_templates set status = 'approved' where id = $1", [id])).rejects.toMatchObject({ code: "23514" });
    });

    it("succeeds for an account that ran a phishing campaign from its own template", async () => {
      const id = await template(ANN);
      const { rows: [auth] } = await q(
        `insert into phishing_authorizations (owner, authorised_by_name, authorised_by_email, domains, window_start, window_end, signed_at, expires_at)
         values ($1, 'N', 'n@example.test', '{example.test}', now(), now() + interval '7 days', now(), now() + interval '30 days') returning id`,
        [ANN],
      );
      await q(
        `insert into phishing_campaigns (owner, authorization_id, template_id, template_version, name, window_start, window_end)
         values ($1, $2, $3, 1, 'C', now(), now() + interval '1 day')`,
        [ANN, auth.id, id],
      );
      await q("delete from auth.users where id = $1", [ANN]);
      expect((await q("select 1 from phishing_campaigns")).rowCount).toBe(0);
    });

    it("has no column that a foreign key sets null but that can't be null", async () => {
      const { rows } = await q(
        `select c.conrelid::regclass::text || '.' || a.attname as col
           from pg_constraint c
           join pg_attribute a on a.attrelid = c.conrelid and a.attnum = any (c.conkey)
          where c.contype = 'f' and c.confdeltype = 'n' and a.attnotnull`,
      );
      expect(rows.map((r) => r.col)).toEqual([]);
    });

    it("is not blocked by any foreign key: each one cascades or sets null", async () => {
      const { rows } = await q(
        `select c.conrelid::regclass::text || '.' || c.conname as fk
           from pg_constraint c
          where c.contype = 'f'
            and c.confrelid in ('auth.users'::regclass, 'public.users'::regclass)
            and c.confdeltype not in ('c', 'n')
          order by 1`,
      );
      expect(rows.map((r) => r.fk), "add ON DELETE CASCADE or ON DELETE SET NULL").toEqual([]);
    });
  });

  describe("clear_audit_identity()", () => {
    const clear = async (apply = true, user = ANN, email: string | null = ANN_EMAIL) =>
      (await q("select public.clear_audit_identity($1, $2, $3) as n", [user, email, apply])).rows[0].n as number;
    const entry = async (e: Record<string, unknown>) => {
      const cols = Object.keys(e);
      const { rows } = await q(
        `insert into audit_logs (${cols.join(", ")}) values (${cols.map((_, i) => `$${i + 1}`).join(", ")}) returning id`,
        Object.values(e),
      );
      const id = rows[0].id as string;
      return async () => (await q("select actor, actor_email, owner, action, target, resource_type, resource_id, metadata from audit_logs where id = $1", [id])).rows[0];
    };

    it("empties the person's own account entries, keeping what happened and when", async () => {
      const own = await entry({ actor: ANN, actor_email: ANN_EMAIL, owner: ANN, action: "webhook.created", target: "https://ann.test", resource_type: "webhook", resource_id: "w1", metadata: { url: "https://ann.test/hook" } });
      const before094 = await entry({ actor: ANN, actor_email: ANN_EMAIL, action: "scan.started", resource_type: "scan", resource_id: "s1", metadata: { target_url: "https://ann.test" } });
      expect(await clear()).toBe(2);
      const empty = { actor: null, actor_email: null, owner: null, target: null, resource_id: null, metadata: null };
      expect(await own()).toEqual({ ...empty, action: "webhook.created", resource_type: "webhook" });
      expect(await before094()).toEqual({ ...empty, action: "scan.started", resource_type: "scan" });
    });

    it("keeps a staff member's name on what they did to the erased account", async () => {
      const read = await entry({ actor: STAFF, actor_email: "staff@example.test", action: "admin.subscription_overridden", resource_type: "subscription", resource_id: ANN, metadata: { plan: "pro", reason: "Ann asked by phone" } });
      const viaOwner = await entry({ actor: STAFF, actor_email: "staff@example.test", action: "phishing_authorization.recorded", resource_type: "phishing_authorization", resource_id: "p1", metadata: { owner: ANN, authorised_by: "Ann Example" } });
      await clear();
      expect(await read()).toMatchObject({ actor: STAFF, actor_email: "staff@example.test", resource_id: null, metadata: null });
      expect(await viaOwner()).toMatchObject({ actor: STAFF, resource_id: null, metadata: null });
    });

    it("removes only the person from another account's entries", async () => {
      const invited = await entry({ actor: BOB, actor_email: "bob@example.test", action: "team_member.invited", resource_type: "team", resource_id: "t1", metadata: { invited_user_id: ANN, invited_email: "Ann@Example.test", role: "viewer" } });
      const acted = await entry({ actor: ANN, actor_email: ANN_EMAIL, owner: BOB, action: "threat_exposure.updated", resource_type: "threat_exposure", resource_id: "x1", metadata: { to: "patched" } });
      await clear();
      expect(await invited()).toMatchObject({ actor: BOB, actor_email: "bob@example.test", resource_id: "t1", metadata: { invited_user_id: "[erased]", invited_email: "[erased]", role: "viewer" } });
      expect(await acted()).toMatchObject({ actor: null, actor_email: null, owner: BOB, resource_id: "x1", metadata: { to: "patched" } });
    });

    it("keeps the details of what the person did in somebody else's team", async () => {
      const { rows: [team] } = await q("insert into teams (owner_id, name) values ($1, 'Bob Ltd') returning id", [BOB]);
      const read = await entry({ actor: ANN, actor_email: ANN_EMAIL, action: "team_member.role_changed", resource_type: "team", resource_id: team.id, metadata: { new_role: "viewer" } });
      await clear();
      expect(await read()).toMatchObject({ actor: null, actor_email: null, resource_id: team.id, metadata: { new_role: "viewer" } });
    });

    it("keeps the customer's details when the erased person is staff", async () => {
      const read = await entry({ actor: STAFF, actor_email: "staff@example.test", action: "admin.subscription_overridden", resource_type: "subscription", resource_id: BOB, metadata: { plan: "pro" } });
      await clear(true, STAFF, "staff@example.test");
      expect(await read()).toMatchObject({ actor: null, actor_email: null, resource_id: BOB, metadata: { plan: "pro" } });
    });

    it("keeps a Stripe event's id, which the webhook uses to ignore repeats", async () => {
      const read = await entry({ actor: ANN, actor_email: ANN_EMAIL, action: "stripe.subscription.deleted", resource_type: "stripe_event", resource_id: "evt_1" });
      await clear();
      expect(await read()).toMatchObject({ actor: null, actor_email: null, resource_id: "evt_1" });
    });

    it("leaves people with similar addresses alone", async () => {
      const metadata = { a: "joann@example.test", b: "ann@example.test.org", c: "ann@exampleXtest" };
      const read = await entry({ actor: BOB, actor_email: "bob@example.test", action: "team.invite_created", metadata });
      expect(await clear()).toBe(0);
      expect((await read()).metadata).toEqual(metadata);
    });

    it("counts without changing anything unless told to apply, and finds nothing the second time", async () => {
      const read = await entry({ actor: ANN, actor_email: ANN_EMAIL, action: "scan.started" });
      expect(await clear(false)).toBe(1);
      expect(await read()).toMatchObject({ actor: ANN, actor_email: ANN_EMAIL });
      expect(await clear()).toBe(1);
      expect(await clear()).toBe(0);
    });

    it("clears an entry written just before the user was deleted, by its address alone", async () => {
      const read = await entry({ actor: ANN, actor_email: ANN_EMAIL, action: "stripe.subscription.deleted", resource_type: "stripe_event", resource_id: "evt_2" });
      await q("delete from auth.users where id = $1", [ANN]);
      expect(await read()).toMatchObject({ actor: null, actor_email: ANN_EMAIL });
      await clear();
      expect(await read()).toMatchObject({ actor_email: null });
    });

    it("works for an account with no email address", async () => {
      const read = await entry({ actor: ANN, action: "scan.started" });
      const other = await entry({ actor: BOB, actor_email: "bob@example.test", action: "scan.started", metadata: { target_url: "https://bob.test" } });
      expect(await clear(true, ANN, null)).toBe(1);
      expect(await read()).toMatchObject({ actor: null });
      expect(await other()).toMatchObject({ actor: BOB, actor_email: "bob@example.test", metadata: { target_url: "https://bob.test" } });
    });

    it("can be called by the server only", async () => {
      const call = "select public.clear_audit_identity($1, null, false)";
      for (const actor of [{ role: "anon" }, { role: "authenticated", uid: ANN }] as const) {
        expect(await asActor(db, actor, (c) => attempt(c, call, [ANN]))).toMatchObject({ ok: false, code: "42501" });
      }
      expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, call, [ANN]))).toMatchObject({ ok: true });
    });
  });
});
