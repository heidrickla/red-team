import type { ApprovalStatus, OutcomeColour, OversightAuditEvent, RunStatus } from "@/api/types";

export const RUN_LIMIT = 50;
export const AUDIT_LIMIT = 10;

export const RUN_STATES = {
  pending: "Awaiting approval",
  approved: "Approved",
  running: "Running",
  paused: "Paused",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
  interrupted: "Interrupted",
  discarded: "Discarded",
} satisfies Record<RunStatus, string>;

export const LEGACY_APPROVALS = {
  pending: "Pending",
  approved: "Approved",
  denied: "Denied",
  expired: "Expired",
  executed: "Executed",
  "superseded in 0.7.0": "Superseded",
} satisfies Record<ApprovalStatus, string>;

export const OUTCOMES = {
  green: "Green",
  amber: "Amber",
  red: "Red",
  grey: "Gray",
} satisfies Record<OutcomeColour, string>;

export const APPROVAL_EVENTS = {
  "tool-approved": "Managed run approved",
  "tool-discarded": "Managed run discarded before approval",
};

export const PLANNING_EVENTS = {
  "chat-plan-attack-paths": "Path planning recorded",
  "chat-plan-tool": "Tool planning recorded",
  "chat-crypto-review": "Cryptography review recorded",
  "chat-review-command": "Command review recorded",
};

export const DECISION_EVENTS = {
  "autonomy-approved": "Autonomy approval",
  "autonomy-denied": "Autonomy denial",
  "autonomy-refused": "Autonomy refusal",
};

const LIFECYCLE_EVENTS = {
  "tool-prepared": "Run prepared",
  ...APPROVAL_EVENTS,
  "tool-started": "Run started",
  "tool-completed": "Run completed",
  "tool-failed": "Run failed",
  "tool-stop-requested": "Run stop requested",
  "tool-cancelled": "Run cancelled",
  "tool-interrupted": "Run interrupted",
};

export const CHECKPOINTS = {
  "/confirm-scope": "Scope confirmed",
  "/review-evidence": "Evidence review confirmed",
  "/review-findings": "Findings review confirmed",
  "/no-findings": "No findings confirmed",
  "/review-report": "Report review confirmed",
};

export interface Count {
  label: string;
  value: number;
}

export function countBy(labels: Record<string, string>, values: readonly unknown[], other?: string): Count[] {
  const counts = new Map(Object.keys(labels).map((key) => [key, 0]));
  let remaining = 0;
  for (const value of values) {
    if (typeof value === "string" && counts.has(value)) {
      counts.set(value, (counts.get(value) ?? 0) + 1);
    } else {
      remaining++;
    }
  }
  const rows = Object.entries(labels).map(([key, label]) => ({ label, value: counts.get(key) ?? 0 }));
  if (other && remaining > 0) rows.push({ label: other, value: remaining });
  return rows;
}

function labelFor(labels: Record<string, string>, value: unknown): string | undefined {
  return typeof value === "string" && Object.hasOwn(labels, value) ? labels[value] : undefined;
}

function checkpoint(event: OversightAuditEvent): unknown {
  return event.action === "workflow-command" || event.action === "chat-workflow" ? event.details?.command : undefined;
}

export function goalAuditLabel(event: OversightAuditEvent): string | undefined {
  const command = checkpoint(event);
  if (event.action === "chat-workflow-objective") return "Objective recorded";
  if (event.action === "workflow-card-save" && event.details?.kind === "scope") return "Scope details saved";
  if (command === "/confirm-scope") return CHECKPOINTS[command];
  return labelFor(APPROVAL_EVENTS, event.action);
}

export function plannerAuditLabel(event: OversightAuditEvent): string | undefined {
  return labelFor(PLANNING_EVENTS, event.action) ?? labelFor(DECISION_EVENTS, event.action) ?? labelFor(CHECKPOINTS, checkpoint(event));
}

export function workerAuditLabel(event: OversightAuditEvent): string | undefined {
  return labelFor(LIFECYCLE_EVENTS, event.action);
}

export function countCheckpoints(log: readonly OversightAuditEvent[]): Count[] {
  return countBy(CHECKPOINTS, log.map(checkpoint));
}

export function auditReferences(log: readonly OversightAuditEvent[], labelForEvent: (event: OversightAuditEvent) => string | undefined) {
  const refs: { seq: number; label: string; timestamp?: string }[] = [];
  let total = 0;
  for (let index = log.length - 1; index >= 0; index--) {
    const event = log[index];
    const label = event && labelForEvent(event);
    if (!label || !Number.isSafeInteger(event.seq) || event.seq < 1) continue;
    total++;
    if (refs.length < AUDIT_LIMIT) {
      const timestamp = new Date(typeof event.timestamp === "string" ? event.timestamp : "");
      refs.push({ seq: event.seq, label, timestamp: Number.isFinite(timestamp.getTime()) ? timestamp.toISOString() : undefined });
    }
  }
  return { refs, total };
}
