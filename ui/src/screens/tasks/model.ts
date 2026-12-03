// The Tasks screen's rows, computed from the engagement payload alone so it can be tested without a DOM.
// Groups come from the payload's task_groups (adapters.GROUPS); states and colours follow docs/UI_DESIGN.md section 2.
import type {
  EngagementPayload,
  ExecutionNode,
  HostReadiness,
  OutcomeColour,
  ReadinessState,
  TaskGroup,
  Tool,
  ToolAction,
  ToolRun,
} from "@/api/types";
import { optionText } from "@/screens/runs/format";
import { runElapsed } from "@/shell/derive";

import type { OutcomeLevel } from "./types";

/** The group the engagement's own checkpoints sit in (adapters.GROUPS' first). */
export const ENGAGEMENT_GROUP = "engagement";

/** The task group that lists a tool, from the payload's task_groups. */
export function groupOf(groups: readonly TaskGroup[], tool: string): TaskGroup | undefined {
  return groups.find((group) => group.tools.includes(tool));
}

export interface Host {
  /** "console" or the node id, as /api/tool-prepare's node_id takes it ("" for the console). */
  id: string;
  name: string;
  detail: string;
  node?: ExecutionNode;
}

export const CONSOLE_HOST = "console";

function consoleHostname(tools: readonly Tool[]): string {
  for (const tool of tools) {
    const entry = tool.runtime.hosts.find((host) => host.kind === "console");
    if (entry?.hostname) return entry.hostname;
  }
  return "";
}

export function hostsOf(payload: EngagementPayload): Host[] {
  return [
    { id: CONSOLE_HOST, name: "Console host", detail: consoleHostname(payload.tools) || "this machine" },
    ...payload.engagement.execution_nodes.map((node) => ({
      id: node.id,
      name: node.name || node.id,
      detail: node.address,
      node,
    })),
  ];
}

export interface Readiness {
  state: ReadinessState;
  label: string;
  reason: string;
}

function needsLabel(reason: string, fallback: string): string {
  const match = /^Needs (.+?) on /i.exec(reason) ?? /needs (.+?) on the console host/i.exec(reason);
  return match ? `Needs ${match[1]}` : fallback;
}

const STATE_LABELS: Record<ReadinessState, string> = {
  ready: "Ready",
  import: "Import",
  needs: "Needs install",
  "not-ready": "Not ready",
  "console-only": "console only",
  unavailable: "Unavailable",
};

function readiness(state: ReadinessState, reason: string): Readiness {
  return { state, reason, label: state === "needs" ? needsLabel(reason, STATE_LABELS.needs) : STATE_LABELS[state] };
}

function fromEntry(entry: HostReadiness): Readiness {
  const known = entry.state in STATE_LABELS ? (entry.state as ReadinessState) : undefined;
  return readiness(known ?? (entry.ready ? "ready" : "needs"), entry.reason);
}

function isNative(tool: Tool): boolean {
  return tool.runtime.status === "Native tool";
}

/** A tool's readiness on one host, as the payload's `runtime.hosts` reports it. */
export function readinessOn(tool: Tool, host: Host): Readiness {
  const entry = tool.runtime.hosts.find((item) => item.id === host.id);
  return entry ? fromEntry(entry) : readiness("unavailable", `No readiness reported for ${host.name}.`);
}

export type StateKind =
  | "not-run"
  | "awaiting"
  | "queued"
  | "running"
  | "paused"
  | "done"
  | "could-not-run"
  | "cancelled"
  | "ready"
  | "waiting"
  | "stale";

export interface RowState {
  kind: StateKind;
  label: string;
  /** Seconds elapsed and the step's limit, for a running run. */
  elapsed?: number;
  limit?: number;
}

export interface RowResult {
  level: OutcomeLevel;
  headline: string;
}

export type CheckpointId = "scope" | "evidence" | "findings" | "report";

export interface Checkpoint {
  id: CheckpointId;
  /** Where Review or Open goes. */
  path: string;
}

export interface TaskRow {
  id: string;
  kind: "checkpoint" | "tool";
  group: string;
  groupLabel: string;
  name: string;
  summary: string;
  tool?: Tool;
  checkpoint?: Checkpoint;
  /** By host id; empty for checkpoints. */
  readiness: Record<string, Readiness>;
  state: RowState;
  result?: RowResult;
  /** The run the state describes (latest that is not discarded). */
  run?: ToolRun;
  /** Hosts a run can start on now. */
  runHosts: string[];
  canImport: boolean;
  /** The tool runs but no host has what it needs. */
  needsInstall: boolean;
}

const CHECKPOINTS: Array<{ id: CheckpointId; name: string; summary: string; path: string; waits: string }> = [
  { id: "scope", name: "Confirm scope", summary: "objective, authorized targets, rules of engagement", path: "/scope", waits: "" },
  { id: "evidence", name: "Review evidence", summary: "read each result, mark observations and assumptions", path: "/evidence", waits: "Waits on evidence" },
  { id: "findings", name: "Review findings", summary: "evidence links, impact, remediation", path: "/findings", waits: "Waits on evidence review" },
  { id: "report", name: "Review report", summary: "scope, limitations, remediation notes", path: "/report", waits: "Waits on findings" },
];

/** "2h", "58m", "3d": the age of a timestamp, for "Done 2h". */
export function formatAge(iso: string, now: number): string {
  const at = Date.parse(iso);
  if (Number.isNaN(at)) {
    return "";
  }
  const seconds = Math.max(0, Math.floor((now - at) / 1000));
  if (seconds < 60) {
    return "just now";
  }
  if (seconds < 3600) {
    return `${Math.floor(seconds / 60)}m`;
  }
  if (seconds < 86_400) {
    return `${Math.floor(seconds / 3600)}h`;
  }
  return `${Math.floor(seconds / 86_400)}d`;
}

function runTime(run: ToolRun): number {
  const at = Date.parse(run.created_at);
  return Number.isNaN(at) ? 0 : at;
}

/** Runs of each tool, newest first, without discarded ones. */
export function runsByTool(runs: readonly ToolRun[]): Map<string, ToolRun[]> {
  const byTool = new Map<string, ToolRun[]>();
  for (const run of [...runs].sort((a, b) => runTime(b) - runTime(a))) {
    if (run.status === "discarded") {
      continue;
    }
    byTool.set(run.tool, [...(byTool.get(run.tool) ?? []), run]);
  }
  return byTool;
}

const FINISHED = new Set(["completed", "failed", "interrupted"]);

const COLOUR_LEVELS: Record<OutcomeColour, OutcomeLevel> = { green: "ok", amber: "attention", red: "serious", grey: "info" };

/** The colour and headline of a finished run: the outcome stored at publication, never green without it. */
export function resultOf(run: ToolRun): RowResult | undefined {
  const outcome = run.result?.outcome;
  if (outcome && outcome.level in COLOUR_LEVELS) {
    return { level: COLOUR_LEVELS[outcome.level], headline: outcome.headline };
  }
  if (run.status === "completed") {
    return { level: "info", headline: "Completed" };
  }
  if (run.status === "failed" || run.status === "interrupted") {
    return { level: "unavailable", headline: run.error || (run.status === "interrupted" ? "Interrupted" : "Could not run") };
  }
  return undefined;
}

function toolState(run: ToolRun | undefined, now: number): RowState {
  if (!run) {
    return { kind: "not-run", label: "Not run" };
  }
  switch (run.status) {
    case "pending":
      return { kind: "awaiting", label: "Awaiting approval" };
    case "approved":
      return { kind: "queued", label: "Queued" };
    case "running":
      return {
        kind: "running",
        label: "Running",
        elapsed: runElapsed(run, now),
        limit: run.live?.limit ?? run.steps[run.live?.step ?? 0]?.timeout,
      };
    case "paused":
      return { kind: "paused", label: "Paused by Freeze" };
    case "completed":
      return { kind: "done", label: `Done ${formatAge(run.finished_at || run.created_at, now)}`.trim() };
    case "failed":
    case "interrupted":
      return { kind: "could-not-run", label: "Could not run" };
    case "cancelled":
      return { kind: "cancelled", label: "Cancelled" };
    default:
      return { kind: "not-run", label: "Not run" };
  }
}

function toolRow(tool: Tool, group: { id: string; label: string }, hosts: Host[], runs: ToolRun[], now: number): TaskRow {
  const ready: Record<string, Readiness> = {};
  for (const host of hosts) {
    ready[host.id] = readinessOn(tool, host);
  }
  const actions: ToolAction[] = tool.runtime.actions;
  const runHosts = actions.includes("run") ? hosts.filter((host) => ready[host.id].state === "ready").map((host) => host.id) : [];
  const canImport = actions.includes("import");
  const run = runs[0];
  const finished = runs.find((item) => item.result?.outcome || FINISHED.has(item.status));
  return {
    id: `tool:${tool.name}`,
    kind: "tool",
    group: group.id,
    groupLabel: group.label,
    name: tool.name,
    summary: tool.summary,
    tool,
    readiness: ready,
    state: toolState(run, now),
    result: (run?.result?.outcome ? resultOf(run) : undefined) ?? (finished ? resultOf(finished) : undefined),
    run,
    runHosts,
    canImport,
    needsInstall: actions.includes("run") && runHosts.length === 0,
  };
}

function checkpointRows(payload: EngagementPayload, label: string): TaskRow[] {
  const stages = new Map(payload.workflow.stages.map((stage) => [stage.id, stage.status]));
  const recorded = payload.engagement.guided_workflow.checkpoints;
  const scope = payload.engagement.rules_of_engagement.allowed_assets;
  return CHECKPOINTS.map((item) => {
    const status = stages.get(item.id);
    let state: RowState;
    let result: RowResult | undefined;
    if (status === "done") {
      state = { kind: "done", label: "Done" };
      result = {
        level: "ok",
        headline: item.id === "scope" && scope.length ? `Confirmed: ${scope.join(", ")}` : "Confirmed and current",
      };
    } else if (recorded[item.id]) {
      state = { kind: "stale", label: "Stale since a change" };
      result = { level: "attention", headline: "Changed since it was confirmed" };
    } else if (status === "current") {
      state = { kind: "ready", label: "Ready" };
    } else {
      state = { kind: "waiting", label: item.waits || "Not started" };
    }
    return {
      id: `checkpoint:${item.id}`,
      kind: "checkpoint" as const,
      group: ENGAGEMENT_GROUP,
      groupLabel: label,
      name: item.name,
      summary: item.summary,
      checkpoint: { id: item.id, path: item.path },
      readiness: {},
      state,
      result,
      runHosts: [],
      canImport: false,
      needsInstall: false,
    };
  });
}

const NATIVE_FIRST = (row: TaskRow) => (row.tool && isNative(row.tool) ? 0 : 1);

/**
 * Every row, in task_groups order: the engagement's checkpoints with its native console tasks
 * (Confirm scope, Review evidence, Review findings, then the native tools, then Review report),
 * then each group's tools as task_groups lists them, native tools first.
 */
export function buildRows(payload: EngagementPayload, now: number = Date.now()): TaskRow[] {
  const hosts = hostsOf(payload);
  const byTool = runsByTool(payload.tool_runs);
  const tools = new Map(payload.tools.map((tool) => [tool.name, tool]));
  const rows: TaskRow[] = [];
  for (const group of payload.task_groups) {
    const members = group.tools
      .flatMap((name) => {
        const tool = tools.get(name);
        return tool ? [toolRow(tool, group, hosts, byTool.get(name) ?? [], now)] : [];
      })
      .map((row, index) => ({ row, index }))
      .sort((a, b) => NATIVE_FIRST(a.row) - NATIVE_FIRST(b.row) || a.index - b.index)
      .map(({ row }) => row);
    if (group.id === ENGAGEMENT_GROUP) {
      const checkpoints = checkpointRows(payload, group.label);
      rows.push(...checkpoints.slice(0, 3), ...members, ...checkpoints.slice(3));
    } else {
      rows.push(...members);
    }
  }
  return rows;
}

export type TaskFilter = "all" | "can-run" | "has-results" | "needs-install";

export const FILTERS: Array<{ id: TaskFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "can-run", label: "Can run now" },
  { id: "has-results", label: "Has results" },
  { id: "needs-install", label: "Needs install" },
];

export function matchesFilter(row: TaskRow, filter: TaskFilter): boolean {
  switch (filter) {
    case "can-run":
      return row.kind === "tool" ? row.runHosts.length > 0 || row.canImport : row.state.kind === "ready" || row.state.kind === "stale";
    case "has-results":
      return row.result !== undefined;
    case "needs-install":
      return row.needsInstall;
    default:
      return true;
  }
}

export function matchesSearch(row: TaskRow, search: string): boolean {
  const term = search.trim().toLowerCase();
  if (!term) {
    return true;
  }
  return `${row.name} ${row.summary} ${row.groupLabel}`.toLowerCase().includes(term);
}

export interface Summary {
  objective: string;
  scope: string[];
  done: number;
  total: number;
  running: number;
  awaiting: number;
  results: Record<"serious" | "attention" | "ok" | "info", number>;
  resultCount: number;
  evidence: number;
  findings: number;
  severe: number;
  hostsReady: number;
  hostsTotal: number;
  lastCheck?: string;
}

/** Amber covers attention and could-not-run, as the design's colour rules do. */
export function colourOf(level: OutcomeLevel): "serious" | "attention" | "ok" | "info" {
  return level === "unavailable" ? "attention" : level;
}

export function summarize(payload: EngagementPayload, rows: TaskRow[]): Summary {
  const { engagement } = payload;
  const results = { serious: 0, attention: 0, ok: 0, info: 0 };
  for (const row of rows) {
    if (row.result) {
      results[colourOf(row.result.level)] += 1;
    }
  }
  const nodes = engagement.execution_nodes;
  const checks = nodes
    .map((node) => node.last_health_check?.checked_at)
    .filter((value): value is string => typeof value === "string" && value !== "")
    .sort();
  return {
    objective: payload.workflow.objective || engagement.guided_workflow.objective,
    scope: engagement.rules_of_engagement.allowed_assets,
    done: rows.filter((row) => row.state.kind === "done").length,
    total: rows.length,
    running: payload.tool_runs.filter((run) => run.status === "running" || run.status === "paused").length,
    awaiting: payload.tool_runs.filter((run) => run.status === "pending").length,
    results,
    resultCount: rows.filter((row) => row.result).length,
    evidence: engagement.evidence.length,
    findings: engagement.findings.length,
    severe: engagement.findings.filter((finding) => finding.severity === "High" || finding.severity === "Critical").length,
    hostsReady: 1 + nodes.filter((node) => node.status === "ready").length,
    hostsTotal: 1 + nodes.length,
    lastCheck: checks.at(-1),
  };
}

/** The command a prepared run will execute, one line per step. */
export function commandOf(run: ToolRun): string {
  const argv = run.steps?.length ? run.steps.map((step) => step.argv) : (run.argv ?? []);
  return argv.map((step) => step.map((part) => (/[\s"']/.test(part) ? JSON.stringify(part) : part)).join(" ")).join("\n");
}

/** A run with no command is a built-in tool: it runs inside the console with these values. */
export function inConsoleOf(run: ToolRun): string[] {
  const note =
    run.action === "import"
      ? "Reads the saved file inside the console; no external program starts."
      : "Runs inside the console; no external program starts.";
  const values = Object.entries(run.options)
    .filter(([name]) => name !== "node_id" && !name.endsWith("_sha256"))
    .map(([name, value]) => `${name}: ${optionText(value)}`);
  return [note, ...values];
}

