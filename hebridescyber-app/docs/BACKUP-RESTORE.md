# Database backup and restore

How to take a copy of the database, prove it restores, and recover from it. The
wider disaster-recovery steps are in `RUNBOOK.md` section 8.

## What protects the data

| Supabase plan | Automatic backups | What we rely on |
|---|---|---|
| Free | **None.** Supabase [tells free projects to export their own data](https://supabase.com/docs/guides/platform/backups) | The commands below, run by hand |
| Pro (from $25 a month) | Daily, kept 7 days. Point-in-time recovery costs extra | Supabase's, plus a copy of our own now and then |

Deleting a Supabase project deletes its backups too, so a copy kept elsewhere is
worth having on any plan. An earlier version of this page said the free plan had
daily backups. It doesn't (checked 2026-12-26).

**What we can lose:** everything since the last copy. On the free plan that is
decided by how often someone runs `backup:create`.

## Before you start

- Docker Desktop, running. The commands fetch the Postgres version they need.
- A passphrase of at least 16 characters, kept in the password manager. **Without
  it a backup can't be opened, by anyone.**
- The database address: Supabase, Connect, **Session pooler** or **Direct
  connection** (port 5432). The transaction pooler (port 6543) doesn't work.

In PowerShell, from `hebridescyber-app`, this asks for both without saving them in
your command history:

```powershell
$env:DATABASE_URL = Read-Host "Database address"
$env:BACKUP_PASSPHRASE = Read-Host "Backup passphrase"
```

Close the window afterwards and both are gone.

## Take a backup

```powershell
npm run backup:create -- D:\backups
```

It only reads, so the site carries on as normal. It saves one encrypted file ending
`.hcbackup`, holding every table and the sign-in records. Keep it somewhere other
than this computer. It is still customer data: delete copies you no longer need,
so an erased customer doesn't live on in an old one.

**Not in it:** report PDFs (made again from scan results), files in Supabase Storage
(profile documents, and screenshots from a test: after a restore into a new project
their entries are there but the files aren't), Supabase's own settings
(`RUNBOOK.md` 8.10), anything in Supabase Vault, and `CREDENTIALS_ENC_KEY`, without
which stored tokens can't be read. If that key has been changed since the backup,
you need the old one (`RUNBOOK.md` 7.4).

## Prove it restores

```powershell
npm run backup:check -- D:\backups\hebrides-cyber-2026-12-26-09-19.hcbackup
```

It restores the file into a throwaway database on this computer, compares the
number of rows in every table, then deletes the copy. Do it after every backup.
Write the result in the table below.

| Date | Backup of | Result | Time |
|---|---|---|---|
| 2026-12-26 | Practice data (500 made-up accounts, all 139 tables) | Every table matched | 16 seconds |

The live database hasn't been through this yet (OT-12).

## Recover into a new project

Never restore over the live project. This refuses any database that has accounts.

1. Create a new Supabase project.
2. Apply the migrations to it:
   ```bash
   DATABASE_URL='<new project>' npx tsx src/scripts/apply-migrations.ts apply
   ```
3. Put the data in:
   ```bash
   TARGET_DATABASE_URL='<new project>' npm run backup:restore -- <file>
   ```
   It says whether every table matches.
4. Check a sign-in, then follow `RUNBOOK.md` 8.4 for what happened since the backup.
   Point the site at the new project last.

Tested against plain Postgres with our full schema (`tests/db/backup.db.test.ts`),
not yet against a real Supabase project.

## On the Pro plan

Database, Backups lists the daily copies. **Restore** there replaces the whole live
database, so take your own copy first. Point-in-time recovery is under the same
page once it's turned on.

## Migrations are forward-only

There are no `down` migration scripts. A restore brings back the
`schema_migrations` ledger with the data, so the ledger and the schema stay
consistent. Restoring to a point before a migration was applied means that
migration is now pending: apply it with the project's runner (not
`supabase db push`, which does not know the ledger):

```bash
cd hebridescyber-app
export DATABASE_URL='<direct postgres connection string>'
npx tsx src/scripts/apply-migrations.ts status   # applied, pending, drift
npx tsx src/scripts/apply-migrations.ts apply
```

Migrations are written to re-apply safely (`create or replace`,
`if not exists`); the few documented exceptions are listed in
`migrations.db.test.ts`. The full incident and disaster-recovery procedures,
including what to reconcile after a restore, are in `RUNBOOK.md` section 8.

## Emergency contacts

- **Supabase status**: https://status.supabase.com
- **Supabase support**: Dashboard → Support (Pro plan gets priority)
- **This project's owner**: check the Supabase Dashboard for project owner
