// Notes on one exposure: what somebody found while looking into it (migration
// 194). A note never touches the status, the deadline, the verdict or the
// priority. Plain text, shown as text. Only its author can delete it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";

/** The newest are shown; this many can be kept. */
export const MAX_NOTES = 200;
export const NOTE_COLUMNS = "id, author, body, created_at";
export type NoteRow = { id: string; author: string | null; body: string; created_at: string };
export type NoteView = { id: string; body: string; by: string | null; at: string; mine: boolean };

export const toNote = (row: NoteRow, callerId: string): NoteView => ({ id: row.id, body: row.body, by: row.author, at: row.created_at, mine: row.author !== null && row.author === callerId });

type Failure = { ok: false; status: 404 | 409 | 500 | 503; error: string };
const failure = (error: { message: string; code?: string }): Failure => (isMissingSchemaError(error) ? { ok: false, status: 503, error: "Notes aren't available on this server yet." } : { ok: false, status: 500, error: error.message });
type Args = { ownerId: string; actorId: string; exposureId: string; threatId: string };

const audit = (supabase: SupabaseClient, args: Args, action: string, noteId: string, length: number) =>
  logAuditEvent(supabase, { actorId: args.actorId, ownerId: args.ownerId, action, resourceType: "threat_exposure", resourceId: args.exposureId, metadata: { threat_id: args.threatId, note_id: noteId, length } });

/** The caller has already been allowed onto this exposure (threatExposureAccess). */
export async function addNote(supabase: SupabaseClient, args: Args & { body: string }): Promise<{ ok: true; id: string } | Failure> {
  const { count, error: countError } = await supabase.from("threat_exposure_notes").select("id", { count: "exact", head: true }).eq("exposure_id", args.exposureId);
  if (countError) return failure(countError);
  if ((count ?? 0) >= MAX_NOTES) return { ok: false, status: 409, error: `There can be ${MAX_NOTES} notes here at most. Delete one first.` };
  const { data, error } = await supabase.from("threat_exposure_notes").insert({ owner: args.ownerId, exposure_id: args.exposureId, author: args.actorId, body: args.body }).select(NOTE_COLUMNS).maybeSingle();
  if (error) return failure(error);
  const row = data as NoteRow;
  await audit(supabase, args, "threat_exposure.note_added", row.id, row.body.length);
  return { ok: true, id: row.id };
}

/** Somebody else's note answers the same as one that isn't there. */
export async function deleteNote(supabase: SupabaseClient, args: Args & { noteId: string }): Promise<{ ok: true } | Failure> {
  const { data, error } = await supabase.from("threat_exposure_notes").delete().eq("id", args.noteId).eq("exposure_id", args.exposureId).eq("owner", args.ownerId).eq("author", args.actorId).select(NOTE_COLUMNS);
  if (error) return failure(error);
  const row = ((data ?? []) as NoteRow[])[0];
  if (!row) return { ok: false, status: 404, error: "That isn't a note of yours, or it's already gone." };
  await audit(supabase, args, "threat_exposure.note_deleted", row.id, row.body.length);
  return { ok: true };
}
