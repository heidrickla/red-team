// How the reader left the Findings table (sort order and status filter), kept for the browser tab so a
// trip to the report or another screen and back does not reset it.
import type { SortingState } from "@tanstack/react-table";

import type { RemediationGroup } from "@/screens/findings/status";

export type StatusFilter = "all" | RemediationGroup;

export interface FindingsView {
  sorting: SortingState;
  filter: StatusFilter;
}

const KEY = "redteam.findings.view";
const FILTERS: readonly StatusFilter[] = ["all", "open", "fixed", "resolved"];
const COLUMNS = new Set(["severity", "id", "title", "status", "evidence", "mappings"]);

export const DEFAULT_VIEW: FindingsView = { sorting: [{ id: "severity", desc: true }], filter: "all" };

export function loadFindingsView(): FindingsView {
  try {
    const raw = window.sessionStorage.getItem(KEY);
    if (!raw) {
      return DEFAULT_VIEW;
    }
    const value = JSON.parse(raw) as Partial<FindingsView>;
    const sorting = Array.isArray(value.sorting)
      ? value.sorting.filter((item) => item && typeof item.id === "string" && COLUMNS.has(item.id) && typeof item.desc === "boolean").slice(0, 1)
      : [];
    const filter = FILTERS.includes(value.filter as StatusFilter) ? (value.filter as StatusFilter) : "all";
    return { sorting: sorting.length ? sorting : DEFAULT_VIEW.sorting, filter };
  } catch {
    return DEFAULT_VIEW;
  }
}

export function saveFindingsView(view: FindingsView): void {
  try {
    window.sessionStorage.setItem(KEY, JSON.stringify(view));
  } catch {
    // Storage refused (private mode); the view lasts for this visit only.
  }
}
