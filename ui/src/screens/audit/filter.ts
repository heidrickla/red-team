import type { AuditEvent } from "@/api/types";

export interface AuditFilter {
  actor: string;
  action: string;
  search: string;
}

export const NO_FILTER: AuditFilter = { actor: "", action: "", search: "" };

/** Details as "key value" pairs on one line, the way the table and the search see them. */
export function detailsText(details: Record<string, unknown>): string {
  return Object.entries(details)
    .map(([key, value]) => `${key} ${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join(", ");
}

/** Newest first, narrowed by actor, action and a search over the action, actor and details. */
export function filterEvents(events: readonly AuditEvent[], filter: AuditFilter): AuditEvent[] {
  const needle = filter.search.trim().toLowerCase();
  return events
    .map((event, index) => ({ event, index }))
    .filter(({ event }) => !filter.actor || event.actor === filter.actor)
    .filter(({ event }) => !filter.action || event.action === filter.action)
    .filter(({ event }) => !needle || `${event.action} ${event.actor} ${detailsText(event.details)}`.toLowerCase().includes(needle))
    .sort((a, b) => b.event.timestamp.localeCompare(a.event.timestamp) || b.index - a.index)
    .map(({ event }) => event);
}
