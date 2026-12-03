// What the Runs screens show, computed from a ToolRun and the audit log alone.
import type { AuditEvent, RunStatus, RunStep, ToolRun } from "@/api/types";
import { formatBytes, formatElapsed } from "@/shell/derive";

export type ResultLevel = "ok" | "warn" | "serious" | "info";

export interface RunResult {
  level: ResultLevel;
  headline: string;
}

const LEVELS: Record<string, ResultLevel> = {
  ok: "ok",
  green: "ok",
  warn: "warn",
  amber: "warn",
  serious: "serious",
  red: "serious",
  info: "info",
  grey: "info",
  gray: "info",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The run's result colour and headline. A parsed outcome ({level, headline}, kept on the run by
 * the adapter's `outcome(result)` either at `result` or under `result.outcome`) wins; a run that
 * never produced one is amber with its reason, never green.
 */
export function runResult(run: ToolRun): RunResult | undefined {
  const holder = isRecord(run.result.outcome) ? run.result.outcome : run.result;
  const level = typeof holder.level === "string" ? LEVELS[holder.level.toLowerCase()] : undefined;
  const headline = typeof holder.headline === "string" ? holder.headline : "";
  if (level && headline) {
    return { level, headline };
  }
  switch (run.status) {
    case "failed":
    case "interrupted":
      return { level: "warn", headline: run.error ? `Could not run: ${run.error}` : "Could not run" };
    case "cancelled":
      return { level: "info", headline: run.error || "Cancelled before it finished" };
    case "completed":
      return headline ? { level: level ?? "info", headline } : { level: "info", headline: "Completed" };
    default:
      return undefined;
  }
}

export const STATE_LABELS: Record<RunStatus, string> = {
  pending: "Waiting for approval",
  approved: "Queued",
  running: "Running",
  paused: "Paused",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
  interrupted: "Interrupted",
  discarded: "Discarded",
};

/** Runs a Stop can still end: queued, running or held by Freeze. */
export function canStop(run: ToolRun): boolean {
  return run.status === "approved" || run.status === "running" || run.status === "paused";
}

export type StateFilter = "all" | "live" | "completed" | "failed" | "cancelled";

export const FILTERS: Array<{ id: StateFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "live", label: "Live" },
  { id: "completed", label: "Completed" },
  { id: "failed", label: "Failed" },
  { id: "cancelled", label: "Cancelled" },
];

export function filterOf(status: RunStatus): Exclude<StateFilter, "all"> {
  switch (status) {
    case "pending":
    case "approved":
    case "running":
    case "paused":
      return "live";
    case "completed":
      return "completed";
    case "failed":
    case "interrupted":
      return "failed";
    default:
      return "cancelled";
  }
}

export function matchesFilter(run: ToolRun, filter: StateFilter): boolean {
  return filter === "all" || filterOf(run.status) === filter;
}

function time(value: string): number | undefined {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : parsed;
}

/** Seconds a run has taken: the live figure while it runs, else started to finished (or to now). */
export function elapsedSeconds(run: ToolRun, now: number): number | undefined {
  if (run.status === "running" && run.live) {
    return Math.max(0, Math.floor(run.live.elapsed));
  }
  const started = time(run.started_at);
  if (started === undefined) {
    return undefined;
  }
  const end = time(run.finished_at) ?? (run.status === "running" || run.status === "paused" ? now : undefined);
  return end === undefined ? undefined : Math.max(0, Math.floor((end - started) / 1000));
}

export function showElapsed(run: ToolRun, now: number): string {
  const seconds = elapsedSeconds(run, now);
  return seconds === undefined ? "" : formatElapsed(seconds);
}

export function clockTime(value: string): string {
  const stamp = time(value);
  return stamp === undefined ? "" : new Date(stamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function startedLabel(value: string): string {
  const stamp = time(value);
  return stamp === undefined ? "Not started" : new Date(stamp).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

/** The step a live run is on (0-based), clamped to the steps it has. */
export function currentStepIndex(run: ToolRun): number {
  const last = Math.max(0, run.steps.length - 1);
  return Math.min(run.live?.step ?? 0, last);
}

export function stepTimeout(run: ToolRun): number | undefined {
  const step: RunStep | undefined = run.steps[currentStepIndex(run)];
  const limit = run.live?.limit ?? step?.timeout;
  return limit && limit > 0 ? limit : undefined;
}

export interface OutputRow {
  name: string;
  bytes: number | undefined;
  cap: number | undefined;
  /** The file can be downloaded: it is in `job.files`. */
  download: boolean;
}

/** Every declared output, live file and published file of a run, with its size against its cap. */
export function outputRows(run: ToolRun): OutputRow[] {
  const caps = new Map<string, number>();
  for (const step of run.steps) {
    for (const output of step.outputs) {
      caps.set(output.name, Math.max(caps.get(output.name) ?? 0, output.cap));
    }
  }
  for (const [name, cap] of Object.entries(run.live?.caps ?? {})) {
    caps.set(name, Math.max(caps.get(name) ?? 0, cap));
  }
  const names = new Set<string>([...caps.keys(), ...Object.keys(run.live?.sizes ?? {}), ...Object.keys(run.outputs), ...run.files]);
  // Files download only once the run is published: a running, failed or cancelled run's files are partial.
  const published = run.status === "completed";
  return [...names].map((name) => ({
    name,
    bytes: run.live?.sizes[name] ?? run.outputs[name]?.bytes,
    cap: caps.get(name),
    download: published && run.files.includes(name),
  }));
}

export function formatCap(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${bytes / (1024 * 1024)} MiB` : formatBytes(bytes);
}

/** An argv as one shell-looking line, quoting only what needs it. */
export function commandLine(argv: readonly string[]): string {
  return argv.map((word) => (word === "" || /[\s"'$`\\]/.test(word) ? `'${word.replace(/'/g, "'\\''")}'` : word)).join(" ");
}

export function optionText(value: unknown): string {
  if (Array.isArray(value)) {
    return value.map(optionText).join(", ");
  }
  if (value === null || value === undefined || value === "") {
    return "none";
  }
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export interface TimelineEntry {
  key: string;
  tone: "done" | "now" | "next";
  title: string;
  note: string;
  at: string;
}

const AUDIT_TITLES: Record<string, string> = {
  "tool-prepared": "Prepared",
  "tool-approved": "Approved",
  "tool-started": "Approved and started",
  "tool-stop-requested": "Stop requested",
  "tool-cancelled": "Cancelled",
  "tool-completed": "Completed",
  "tool-failed": "Failed",
  "tool-interrupted": "Interrupted",
  "tool-discarded": "Discarded",
};

function auditTitle(action: string): string {
  if (AUDIT_TITLES[action]) {
    return AUDIT_TITLES[action];
  }
  const words = action.replace(/^tool-/, "").replace(/-/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * The run's recorded times and the audit events carrying its id, oldest first. A recorded time
 * the audit log has no event for (prepared, started) still gets its entry.
 */
export function timeline(run: ToolRun, audit: readonly AuditEvent[]): TimelineEntry[] {
  const events = audit.filter((event) => event.details.job_id === run.id);
  const has = (...actions: string[]) => events.some((event) => actions.includes(event.action));
  const entries: Array<TimelineEntry & { stamp: number }> = events.map((event, index) => ({
    key: `audit-${index}`,
    tone: "done",
    title: auditTitle(event.action),
    note: event.actor,
    at: event.timestamp,
    stamp: time(event.timestamp) ?? 0,
  }));
  const record = (key: string, title: string, note: string, at: string) => {
    const stamp = time(at);
    if (stamp !== undefined) {
      entries.push({ key, tone: "done", title, note, at, stamp });
    }
  };
  if (!has("tool-prepared")) {
    record("created", "Prepared", run.requested_by, run.created_at);
  }
  if (!has("tool-started", "tool-approved")) {
    record("started", "Approved and started", run.approved_by, run.started_at);
  }
  if (!has("tool-completed", "tool-failed", "tool-cancelled", "tool-interrupted") && run.finished_at) {
    record("finished", STATE_LABELS[run.status], run.error, run.finished_at);
  }
  entries.sort((a, b) => a.stamp - b.stamp);
  const result: TimelineEntry[] = entries.map((entry) => ({ key: entry.key, tone: entry.tone, title: entry.title, note: entry.note, at: entry.at }));
  if (run.status === "running" || run.status === "paused") {
    result.push({
      key: "now",
      tone: "now",
      title: run.status === "paused" ? "Paused by Freeze" : "Running",
      note: run.host ? `on ${run.host}` : "on the console host",
      at: "",
    });
    result.push({ key: "next", tone: "next", title: "Fetch, parse, publish evidence", note: "Result colour is set from the parse", at: "" });
  }
  return result;
}
