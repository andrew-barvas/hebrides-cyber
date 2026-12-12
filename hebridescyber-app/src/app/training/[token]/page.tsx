// /training/<token> — a short course from someone's own link (design §6.8).
// The link is signed and its hash stored, so only that person's genuine link
// opens it. Kept out of search engines.
import type { Metadata } from "next";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { readPhishingConfig } from "@/lib/phishing/config";
import { clientCourse, courseById } from "@/lib/phishing/courses";
import { assignmentForToken } from "@/lib/phishing/trainingStore";
import { TrainingCourse } from "@/components/phishing/TrainingCourse";

export const metadata: Metadata = {
  title: "A short course",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default async function TrainingPage({ params }: { params: Promise<{ token: string }> }) {
  const { token: raw } = await params;
  let token = raw;
  try {
    token = decodeURIComponent(raw);
  } catch {
    // A mangled link: treated as expired below.
  }
  let assignment = null;
  try {
    assignment = await assignmentForToken(supabaseAdmin, token, readPhishingConfig());
  } catch {
    assignment = null;
  }
  const course = assignment ? courseById(assignment.course_id) : null;
  return (
    <TrainingCourse
      token={token}
      course={course ? clientCourse(course) : null}
      done={assignment ? Boolean(assignment.completed_at) : false}
      waived={assignment ? Boolean(assignment.waived_at) : false}
      dueAt={assignment?.required ? assignment.due_at : null}
    />
  );
}
