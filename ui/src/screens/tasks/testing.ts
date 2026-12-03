// Test payloads for the Tasks screen, built from the captured fixture. Not imported by the components.
import { fixtures } from "@/api/fixtures";
import type { EngagementPayload, ExecutionNode, HostReadiness, Tool, ToolRun } from "@/api/types";

export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** The captured demo engagement: 33 tools, no nodes, stopped. */
export function demoPayload(): EngagementPayload {
  return clone(fixtures.engagement);
}

export function node(id: string, address: string, extra: Partial<ExecutionNode> = {}): ExecutionNode {
  return {
    id,
    name: id,
    runner_type: "ssh",
    address,
    username: "",
    os_label: "",
    working_directory: "",
    allowed_tools: [],
    available_tools: {},
    missing_tools: [],
    last_health_check: {},
    health_check: "",
    max_runtime_seconds: 0,
    status: "ready",
    notes: "",
    port: 22,
    identity_file: "",
    known_hosts_file: "",
    data_root: "/opt/redteam/data",
    binaries: {},
    images: [],
    run_user: "",
    health_history: [],
    ...extra,
  };
}

export function run(tool: string, status: ToolRun["status"], extra: Partial<ToolRun> = {}): ToolRun {
  const at = new Date(Date.now() - 120_000).toISOString();
  return {
    id: `${tool}-${status}`.padEnd(32, "0"),
    tool,
    action: "run",
    options: {},
    node_id: "",
    host: "",
    targets: [],
    inputs: {},
    steps: [],
    argv: [],
    outputs: {},
    files: [],
    status,
    created_at: at,
    started_at: status === "pending" ? "" : at,
    finished_at: status === "completed" ? at : "",
    requested_by: "avery",
    approved_by: "",
    result: {},
    error: "",
    artifact_id: "",
    evidence_id: "",
    ...extra,
  };
}

/** A node's readiness entry for a tool, as live_tools.py `_node_readiness` words it. */
export function nodeReadiness(item: Tool, host: ExecutionNode, verified: boolean): HostReadiness {
  const base = { id: host.id, name: host.name, kind: "node" as const, hostname: "" };
  if (!item.runtime.actions.includes("run")) {
    return { ...base, ready: false, state: "console-only", reason: "Imports run on the console host only." };
  }
  if (item.runtime.status === "Native tool") {
    return { ...base, ready: false, state: "console-only", reason: "Runs on the console host only." };
  }
  if (verified) {
    return { ...base, ready: true, state: "ready", reason: `Verified on ${host.name}: 1.0` };
  }
  const needs = /needs (.+?) on the console host/i.exec(item.runtime.status)?.[1] ?? item.name;
  return { ...base, ready: false, state: "needs", reason: `Needs ${needs} on ${host.name}; its last health check did not verify ${item.name}.` };
}

/**
 * The demo made active, with kali-lab-01 ready and verified for the given tools, 203.0.113.5
 * authorized and set as the working target.
 */
export function activePayload(verified: string[] = ["nmap"]): EngagementPayload {
  const payload = demoPayload();
  payload.engagement.agent_controls.stopped = false;
  payload.engagement.rules_of_engagement.allowed_assets = ["203.0.113.5"];
  payload.workflow.current_target = "203.0.113.5";
  payload.working_target = "203.0.113.5";
  const kali = node("kali-lab-01", "203.0.113.20");
  payload.engagement.execution_nodes = [kali];
  for (const item of payload.tools) {
    const ready = verified.includes(item.name);
    item.runtime.hosts = [...item.runtime.hosts, nodeReadiness(item, kali, ready)];
    if (ready) {
      item.runtime.nodes = { "kali-lab-01": true };
      item.runtime.run_ready = true;
    }
  }
  return payload;
}

export function tool(payload: EngagementPayload, name: string): Tool {
  const found = payload.tools.find((item) => item.name === name);
  if (!found) throw new Error(`No ${name} in the fixture.`);
  return found;
}
