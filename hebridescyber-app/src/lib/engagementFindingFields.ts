// The parts of a finding an analyst writes, and their limits, which match the
// checks in migrations 111 and 159.
import { z } from "zod";
import { scoreCvss } from "./cvss";
import { COVERAGE_AREA_IDS } from "./engagementCoverage";

export const findingArea = z.enum(COVERAGE_AREA_IDS).nullable();
export const findingCvss = z
  .string()
  .max(120)
  .nullable()
  .refine((v) => v === null || scoreCvss(v) !== null, { message: "Enter a complete CVSS 3.1 or 4.0 base vector, or leave it empty." })
  .transform((v) => (v === null ? null : scoreCvss(v)!.vector));
const text = (max: number) => z.string().max(max);

export const findingFields = z.object({
  title: z.string().trim().min(1).max(300),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  area: findingArea.optional(),
  cvssVector: findingCvss.optional(),
  evidence: text(4000).optional(),
  businessImpact: text(2000).optional(),
  remediation: text(6000).optional(),
});
