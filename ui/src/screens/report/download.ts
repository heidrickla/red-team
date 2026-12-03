import type { EngagementPayload } from "@/api/types";

export const REPORT_FILE = "report.md";

/** Saves the report text as report.md through a temporary link (the server has no report download route). */
export function downloadReport(markdown: string, doc: Document = document): void {
  const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown;charset=utf-8" }));
  const link = doc.createElement("a");
  link.href = url;
  link.download = REPORT_FILE;
  doc.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/** The report the server holds for the current evidence and findings, or "" once either has changed. */
export function currentReport(payload: EngagementPayload): string {
  return payload.report_preview;
}
