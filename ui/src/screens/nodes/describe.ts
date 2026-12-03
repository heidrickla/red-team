import type { HealthEntry } from "@/api/types";

function when(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function describeCheck(entry: HealthEntry): string {
  const outcome = entry.ok ? "passed" : entry.status === "mismatch" ? "found a mismatch" : "failed";
  const tools = `${entry.available_tools.length} tool${entry.available_tools.length === 1 ? "" : "s"} found`;
  const missing = entry.missing_tools.length ? `, ${entry.missing_tools.length} missing` : "";
  return `${when(entry.at)}: check ${outcome}, ${tools}${missing}`;
}
