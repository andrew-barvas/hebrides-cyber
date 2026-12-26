import { planEndDate } from "@/lib/planEndDate";

/** For a plan we gave someone with a last day: when it ends, and that it costs nothing. */
export default function PlanEndNote({ endsOn }: { endsOn: string | null }) {
  if (!endsOn) return null;
  return <p className="mt-1 text-xs text-cybermuted">Free until the end of {planEndDate(endsOn)}. It then stops by itself, with nothing to pay or cancel.</p>;
}
