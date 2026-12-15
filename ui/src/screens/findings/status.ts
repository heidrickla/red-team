// A finding's remediation state for readers of the report: the recorded status (models.py FindingStatus)
// grouped into open, fixed but not yet retested, and resolved, each with words that say what it means.
import type { Finding, FindingRetest } from "@/api/types";

export type RemediationGroup = "open" | "fixed" | "resolved";

export const REMEDIATION_GROUPS: ReadonlyArray<{ id: RemediationGroup; label: string }> = [
  { id: "open", label: "Open" },
  { id: "fixed", label: "Fixed, awaiting retest" },
  { id: "resolved", label: "Resolved" },
];

const MEANING: Record<string, string> = {
  Hypothesis: "Suspected, not yet observed.",
  Observed: "Seen once; not yet reproduced.",
  Reproduced: "Reproduced; no fix recorded.",
  "Impact Validated": "Impact confirmed; no fix recorded.",
  Drafted: "Written up; no fix recorded.",
  Fixed: "A fix is reported; no retest has confirmed it.",
  Retested: "A retest confirmed the fix.",
  Closed: "Closed.",
};

/** Fixed waits for a retest; Retested and Closed are done; every other status, and an unknown one, is open. */
export function remediationGroup(status: string): RemediationGroup {
  if (status === "Fixed") {
    return "fixed";
  }
  return status === "Retested" || status === "Closed" ? "resolved" : "open";
}

export function remediationLabel(group: RemediationGroup): string {
  return REMEDIATION_GROUPS.find((item) => item.id === group)?.label ?? group;
}

/** What the recorded status means for remediation, in words. */
export function statusMeaning(status: string): string {
  return MEANING[status] ?? "Status not recognised; treated as open.";
}

export function remediationCounts(findings: readonly Finding[]): Record<RemediationGroup, number> {
  const counts: Record<RemediationGroup, number> = { open: 0, fixed: 0, resolved: 0 };
  for (const item of findings) {
    counts[remediationGroup(item.status)] += 1;
  }
  return counts;
}

/** "5 open, 1 fixed awaiting retest, 2 resolved", leaving out the groups with none. */
export function remediationSummary(findings: readonly Finding[]): string {
  const counts = remediationCounts(findings);
  const parts = REMEDIATION_GROUPS.filter((group) => counts[group.id]).map((group) => `${counts[group.id]} ${group.label.toLowerCase().replace(",", "")}`);
  return parts.length ? parts.join(", ") : "No findings";
}

/** The newest retest recorded for a finding, if any. */
export function latestRetest(findingId: string, retests: readonly FindingRetest[]): FindingRetest | undefined {
  return retests
    .filter((item) => item.finding_id === findingId)
    .reduce<FindingRetest | undefined>((newest, item) => (!newest || Date.parse(item.created_at) >= Date.parse(newest.created_at) ? item : newest), undefined);
}
