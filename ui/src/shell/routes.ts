export type OversightScreenId = "goals" | "planner" | "worker";

export type ScreenId =
  | OversightScreenId
  | "tasks"
  | "runs"
  | "run"
  | "approvals"
  | "evidence"
  | "findings"
  | "traffic"
  | "oast"
  | "report"
  | "scope"
  | "nodes"
  | "audit"
  | "library"
  | "settings";

export interface RouteMatch {
  screen: ScreenId;
  /** The run id on `/runs/:id`. */
  id?: string;
}

const PATHS: Record<string, ScreenId> = {
  "/": "tasks",
  "/runs": "runs",
  "/approvals": "approvals",
  "/evidence": "evidence",
  "/findings": "findings",
  "/traffic": "traffic",
  "/oast": "oast",
  "/report": "report",
  "/goals": "goals",
  "/planner": "planner",
  "/worker": "worker",
  "/scope": "scope",
  "/nodes": "nodes",
  "/audit": "audit",
  "/library": "library",
  "/settings": "settings",
};

export const SCREEN_LABELS: Record<ScreenId, string> = {
  tasks: "Tasks",
  runs: "Runs",
  run: "Run",
  approvals: "Approvals",
  evidence: "Evidence",
  findings: "Findings",
  traffic: "Traffic",
  oast: "OAST",
  report: "Report",
  goals: "Goals",
  planner: "Planner",
  worker: "Worker",
  scope: "Scope",
  nodes: "Nodes",
  audit: "Audit log",
  library: "Library",
  settings: "Settings",
};

export function pathFor(screen: Exclude<ScreenId, "run">): string {
  return Object.keys(PATHS).find((path) => PATHS[path] === screen) ?? "/";
}

export function isOversightScreen(screen: ScreenId | undefined): screen is OversightScreenId {
  return screen === "goals" || screen === "planner" || screen === "worker";
}

/** The screen for a path, or undefined for a path the console does not have. A query or hash (the finding a link names) does not change the screen. */
export function matchRoute(path: string): RouteMatch | undefined {
  const clean = path.replace(/[?#].*$/, "").replace(/\/+$/, "") || "/";
  const run = /^\/runs\/([^/]+)$/.exec(clean);
  if (run) {
    return { screen: "run", id: decodeURIComponent(run[1]) };
  }
  const screen = PATHS[clean];
  return screen ? { screen } : undefined;
}
