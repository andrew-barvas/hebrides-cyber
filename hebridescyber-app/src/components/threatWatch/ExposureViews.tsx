"use client";

// Views of the exposures list (docs/THREAT-WATCH.md §3.8). Filters, sort,
// grouping and columns travel together.

import type { ComponentProps } from "react";
import { SavedViews } from "@/components/SavedViews";
import { STARTER_VIEWS, type ViewSpec } from "@/lib/threatWatch/filters";
import type { SavedView } from "@/lib/threatWatch/views";

export { savedKey, type ViewKey } from "@/components/SavedViews";

const specOf = (s: ViewSpec): ViewSpec => ({ filters: s.filters, sort: s.sort, group: s.group, columns: s.columns });

type Props = Omit<ComponentProps<typeof SavedViews<ViewSpec, SavedView>>, "api" | "allLabel" | "starters" | "specOf" | "cleared">;

export function ExposureViews(props: Props) {
  return <SavedViews<ViewSpec, SavedView> {...props} api="/api/threats/views" allLabel="All exposures" starters={STARTER_VIEWS} specOf={specOf} cleared={(s) => ({ ...s, filters: {}, group: null })} />;
}
