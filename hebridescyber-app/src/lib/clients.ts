// An agency's clients, and which of its sites belong to each (MS-01, migration
// 164). A client is a label for the account that made it: it gives nobody
// access to anything. Server-only; clientGroups.ts has what the browser uses.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import type { Client, ClientRecords } from "./clientGroups";

export const MAX_CLIENTS = 200;

export type ClientFields = { name?: string; contactName?: string | null; contactEmail?: string | null; archived?: boolean };

const COLUMNS = "id, name, contact_name, contact_email, archived_at";
type Row = { id: string; name: string; contact_name: string | null; contact_email: string | null; archived_at: string | null };
const toClient = (r: Row): Client => ({ id: r.id, name: r.name, contactName: r.contact_name, contactEmail: r.contact_email, archived: r.archived_at !== null });

/** Only what was sent: an absent field is left alone. */
function toRow(f: ClientFields, now: Date): Record<string, unknown> {
  return {
    ...(f.name !== undefined && { name: f.name }),
    ...(f.contactName !== undefined && { contact_name: f.contactName || null }),
    ...(f.contactEmail !== undefined && { contact_email: f.contactEmail || null }),
    ...(f.archived !== undefined && { archived_at: f.archived ? now.toISOString() : null }),
  };
}

export async function loadClients(sb: SupabaseClient, owner: string): Promise<Omit<ClientRecords, "canEdit">> {
  const [clients, sites] = await Promise.all([
    sb.from("clients").select(COLUMNS).eq("owner", owner).order("name", { ascending: true }).limit(MAX_CLIENTS),
    sb.from("monitored_targets").select("id, client_id").eq("owner", owner).not("client_id", "is", null).limit(1000),
  ]);
  if (clients.error) throw new Error(`Could not read clients: ${clients.error.message}`);
  if (sites.error) throw new Error(`Could not read clients' sites: ${sites.error.message}`);
  return {
    clients: ((clients.data ?? []) as Row[]).map(toClient),
    sites: Object.fromEntries(((sites.data ?? []) as { id: string; client_id: string }[]).map((s) => [s.id, s.client_id])),
  };
}

export type SaveResult = { status: "ok"; client: Client } | { status: "name_taken" | "too_many" | "not_found" };

export async function createClient(sb: SupabaseClient, owner: string, fields: ClientFields & { name: string }, now = new Date()): Promise<SaveResult> {
  const { data, error } = await sb.from("clients").insert({ owner, ...toRow(fields, now) }).select(COLUMNS).single();
  if (error?.code === "23505") return { status: "name_taken" };
  if (error?.message.includes("clients_limit")) return { status: "too_many" };
  if (error) throw new Error(`Could not add a client: ${error.message}`);
  const client = toClient(data as Row);
  await logAuditEvent(sb, { actorId: owner, ownerId: owner, action: "client.created", resourceType: "client", resourceId: client.id, metadata: { name: client.name } });
  return { status: "ok", client };
}

export async function updateClient(sb: SupabaseClient, owner: string, id: string, fields: ClientFields, now = new Date()): Promise<SaveResult> {
  const { data, error } = await sb.from("clients").update(toRow(fields, now)).eq("owner", owner).eq("id", id).select(COLUMNS).maybeSingle();
  if (error?.code === "23505") return { status: "name_taken" };
  if (error) throw new Error(`Could not change a client: ${error.message}`);
  if (!data) return { status: "not_found" };
  const client = toClient(data as Row);
  await logAuditEvent(sb, { actorId: owner, ownerId: owner, action: "client.updated", resourceType: "client", resourceId: id, metadata: { name: client.name, archived: client.archived } });
  return { status: "ok", client };
}

/** Its sites stay, with no client. */
export async function deleteClient(sb: SupabaseClient, owner: string, id: string): Promise<boolean> {
  const { data, error } = await sb.from("clients").delete().eq("owner", owner).eq("id", id).select("name").maybeSingle();
  if (error) throw new Error(`Could not delete a client: ${error.message}`);
  if (!data) return false;
  await logAuditEvent(sb, { actorId: owner, ownerId: owner, action: "client.deleted", resourceType: "client", resourceId: id, metadata: { name: (data as { name: string }).name } });
  return true;
}

/** Puts one of the account's sites under one of its clients, or under none. */
export async function setSiteClient(sb: SupabaseClient, owner: string, siteId: string, clientId: string | null): Promise<boolean> {
  const { data, error } = await sb.from("monitored_targets").update({ client_id: clientId }).eq("owner", owner).eq("id", siteId).select("target_url").maybeSingle();
  // The key covers the owner, so another account's client is refused here.
  if (error?.code === "23503") return false;
  if (error) throw new Error(`Could not set a site's client: ${error.message}`);
  if (!data) return false;
  await logAuditEvent(sb, { actorId: owner, ownerId: owner, action: "site_client.updated", resourceType: "monitored_target", resourceId: siteId, metadata: { target_url: (data as { target_url: string }).target_url, client_id: clientId } });
  return true;
}
