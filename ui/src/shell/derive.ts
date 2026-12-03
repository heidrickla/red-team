// What the shell shows, computed from the engagement payload alone so it can be tested without a DOM.
import type { AuditEvent, EngagementPayload, ToolRun } from "@/api/types";

/** The engagement's own checkpoints, listed as tasks beside the catalog tools (design section 2). */
export const ENGAGEMENT_CHECKPOINTS = ["Confirm scope", "Review evidence", "Review findings", "Review report"] as const;

export interface NavCounts {
  tasks: number;
  running: number;
  runs: number;
  approvals: number;
  evidence: number;
  findings: number;
  nodes: number;
}

export function navCounts(payload: EngagementPayload): NavCounts {
  const runs = payload.tool_runs;
  const { engagement } = payload;
  return {
    tasks: payload.tools.length + ENGAGEMENT_CHECKPOINTS.length,
    running: runs.filter((run) => run.status === "running" || run.status === "paused").length,
    runs: runs.length,
    approvals:
      runs.filter((run) => run.status === "pending").length +
      engagement.approval_requests.filter((request) => request.status === "pending").length,
    evidence: engagement.evidence.length,
    findings: engagement.findings.length,
    nodes: engagement.execution_nodes.length,
  };
}

export type EngagementStateName = "active" | "frozen" | "stopped";

export function engagementState(payload: EngagementPayload): EngagementStateName {
  const controls = payload.engagement.agent_controls;
  if (controls.stopped) {
    return "stopped";
  }
  return controls.frozen ? "frozen" : "active";
}

/** The run the island reports: the one running or paused (one at a time), else none. */
export function currentRun(runs: readonly ToolRun[]): ToolRun | undefined {
  return runs.find((run) => run.status === "running") ?? runs.find((run) => run.status === "paused");
}

/** Seconds since the run started: the live figure from B2 when present, else the clock. */
export function runElapsed(run: ToolRun, now: number): number {
  if (run.live) {
    return Math.max(0, Math.floor(run.live.elapsed));
  }
  const started = Date.parse(run.started_at);
  return Number.isNaN(started) ? 0 : Math.max(0, Math.floor((now - started) / 1000));
}

/** Bytes written so far: live sizes from B2 while running, else the published outputs. */
export function runOutputBytes(run: ToolRun): number | undefined {
  const sizes = run.live ? Object.values(run.live.sizes) : Object.values(run.outputs).map((item) => item.bytes);
  return sizes.length ? sizes.reduce((sum, size) => sum + size, 0) : undefined;
}

export function formatElapsed(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return h ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}

function sentence(action: string): string {
  const words = action.replace(/-/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** A notification's title and line for one audit event. */
export function describeEvent(event: AuditEvent): { title: string; body: string } {
  const tool = typeof event.details.tool === "string" ? event.details.tool : "";
  const host = typeof event.details.host === "string" ? event.details.host : "";
  const on = host ? ` on ${host}` : "";
  switch (event.action) {
    case "tool-prepared":
      return { title: `${tool} prepared`, body: `${event.actor} prepared it${on}; it waits for approval` };
    case "tool-started":
      return { title: `${tool} started`, body: `${event.actor} approved it${on}` };
    case "tool-completed":
      return { title: `${tool} completed`, body: `Evidence published${on}` };
    case "tool-cancelled":
      return { title: `${tool} cancelled`, body: `${event.actor} cancelled the run${on}` };
    case "tool-stop-requested":
      return { title: `Stopping ${tool}`, body: `${event.actor} asked the run${on} to stop` };
    case "freeze-agent":
      return { title: "Engagement frozen", body: `${event.actor} froze agent actions` };
    case "resume-agent":
      return { title: "Engagement resumed", body: `${event.actor} lifted the freeze` };
    case "stop-agent":
      return { title: "Engagement stopped", body: `${event.actor} stopped every action; this is terminal` };
    default:
      return { title: sentence(event.action), body: event.actor };
  }
}

/**
 * The audit events that arrived since the last look, by index into the audit log. The first log
 * seen is the baseline and shows nothing. Replaced by B6's event stream once it exists.
 */
export function newAuditEvents(log: readonly AuditEvent[], seen: number | undefined): { events: AuditEvent[]; seen: number } {
  if (seen === undefined || log.length < seen) {
    return { events: [], seen: log.length };
  }
  return { events: log.slice(seen), seen: log.length };
}
