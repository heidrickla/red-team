import type { IdentityVerdict } from "@/api/types";

/** What each identity-diff verdict asks of the reviewer. */
export const VERDICT_NOTE: Record<IdentityVerdict, string> = {
  not_comparable: "The two exchanges are for different endpoints, so nothing can be concluded.",
  enforced: "The other identity was refused. Access control held for this request.",
  session_expired: "The other identity was bounced to a login. Refresh its session and repeat the request.",
  shared: "Both identities saw the same body, so this resource is not tied to an identity.",
  candidate_bola: "A different 200 body came back for the same endpoint. A person should confirm whether it is another user's data.",
  inconclusive: "The exchanges could not be compared. Repeat the request with fresh, untruncated responses.",
};

export function formatStamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime())
    ? String(seconds)
    : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
