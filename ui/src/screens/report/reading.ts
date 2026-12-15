// The reading path from the report to a finding's remediation status and back: the finding rides in the
// URL hash, and the report remembers where the reader was (scroll position and the link they followed)
// for the length of the browser tab, so Back to report lands on the same line with focus on that link.

const PLACE_KEY = "redteam.report.place";

export interface ReportPlace {
  scrollY: number;
  /** The data-return-key of the link the reader followed. */
  key: string;
}

export function findingHref(id: string): string {
  return `/findings#${encodeURIComponent(id)}`;
}

/** The finding id the URL names, or "". */
export function findingFromHash(hash: string = window.location.hash): string {
  try {
    return decodeURIComponent(hash.replace(/^#/, ""));
  } catch {
    return "";
  }
}

/** Points the URL at a finding without a new history entry, keeping the entry's state. */
export function replaceFindingHash(id: string): void {
  const url = `${window.location.pathname}${window.location.search}${id ? `#${encodeURIComponent(id)}` : ""}`;
  window.history.replaceState(window.history.state, "", url);
}

function storage(): Storage | undefined {
  try {
    return window.sessionStorage;
  } catch {
    return undefined;
  }
}

export function rememberReportPlace(key: string): void {
  storage()?.setItem(PLACE_KEY, JSON.stringify({ scrollY: Math.round(window.scrollY), key } satisfies ReportPlace));
}

export function hasReportPlace(): boolean {
  return Boolean(storage()?.getItem(PLACE_KEY));
}

/** The remembered place, removed so it is used once. */
export function takeReportPlace(): ReportPlace | undefined {
  const store = storage();
  const raw = store?.getItem(PLACE_KEY);
  store?.removeItem(PLACE_KEY);
  if (!raw) {
    return undefined;
  }
  try {
    const value = JSON.parse(raw) as Partial<ReportPlace>;
    return typeof value.scrollY === "number" && typeof value.key === "string" ? { scrollY: value.scrollY, key: value.key } : undefined;
  } catch {
    return undefined;
  }
}

/** Opens a finding from the report; the history entry is marked so Back to report can return to it. */
export function openFindingFromReport(go: (path: string) => void, id: string, key: string): void {
  rememberReportPlace(key);
  const href = findingHref(id);
  go(href);
  window.history.replaceState({ fromReport: true }, "", href);
}

export function cameFromReport(): boolean {
  const state = window.history.state as { fromReport?: unknown } | null;
  return Boolean(state && state.fromReport === true);
}

/** Back to the report: the browser's Back when the report opened this entry, else a fresh visit. */
export function backToReport(go: (path: string) => void): void {
  if (cameFromReport()) {
    window.history.back();
  } else {
    go("/report");
  }
}

export function prefersReducedMotion(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** A plain left click, which the console handles; a modified click opens the link the browser's way. */
export function plainClick(event: { button: number; metaKey: boolean; ctrlKey: boolean; shiftKey: boolean; altKey: boolean }): boolean {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}
