// Request schemas shared by the /api/admin/phishing and /api/awareness routes.
import { z } from "zod";
import type { TemplateFields } from "./templateStore";

export const templateFieldsSchema = z.object({
  name: z.string().trim().min(1).max(120),
  subject: z.string().trim().min(1).max(200),
  senderName: z.string().trim().min(1).max(80),
  senderLocalPart: z.string().trim().min(1).max(64),
  bodyHtml: z.string().max(100_000),
  lessonClues: z.array(z.string().max(400)).max(5),
  difficulty: z.enum(["easy", "medium", "hard"]).default("medium"),
  landing: z.enum(["lesson", "form"]).default("lesson"),
});

export function toTemplateFields(b: z.infer<typeof templateFieldsSchema>): TemplateFields {
  return { ...b };
}

const isoDate = z
  .string()
  .refine((s) => !Number.isNaN(new Date(s).getTime()), "must be a date")
  .transform((s) => new Date(s));

export const authorizationSchema = z.object({
  authorisedByName: z.string().trim().min(1).max(120),
  authorisedByEmail: z.string().trim().min(3).max(254),
  domains: z.array(z.string().trim().min(1).max(253)).min(1).max(20),
  scope: z.enum(["all_staff", "listed"]).default("listed"),
  windowStart: isoDate,
  windowEnd: isoDate,
  signedAt: isoDate,
  expiresAt: isoDate,
  notes: z.string().trim().max(1000).optional().nullable().transform((v) => v || null),
});

export const campaignSchema = z.object({
  authorizationId: z.string().uuid(),
  templateId: z.string().uuid(),
  name: z.string().trim().min(1).max(120),
  windowStart: isoDate,
  windowEnd: isoDate,
  recipients: z.string().min(3).max(400_000),
});

export const campaignActionSchema = z.discriminatedUnion("action", [
  z.object({ action: z.enum(["schedule", "pause", "resume", "cancel"]) }),
  z.object({ action: z.literal("mark_reported"), recipientId: z.string().uuid() }),
]);

export const templateActionSchema = z.object({ action: z.enum(["approve", "retire", "test"]) });

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
