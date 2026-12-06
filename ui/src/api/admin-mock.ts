// Mock scenario `?scenario=admin` for the Scope, Nodes, Audit log, Library and Settings screens.
// It sits over the active demo of mock.ts and answers the routes those screens call. The nodes,
// scope entries and audit events are invented, not captured from a server.
import { ApiError } from "./client";
import { createMockServer } from "./mock";
import { applyScopeCommand, isScopeCommand } from "./mock-scope";
import type { AuditEvent, EngagementPayload, ExecutionNode, HealthEntry } from "./types";

type Handler = (method: string, path: string, body: unknown) => Promise<unknown>;
type Json = Record<string, unknown>;

const HOST_KEY = /^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]+$/;
const TOOLS = ["nmap", "nuclei", "httpx", "naabu", "trivy", "gitleaks"];

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function history(pattern: string): HealthEntry[] {
  const now = Date.now();
  return [...pattern].map((mark, index, all) => {
    const ok = mark === "o";
    return {
      at: new Date(now - (all.length - index) * 3_600_000).toISOString(),
      ok,
      status: ok ? "ready" : mark === "m" ? "mismatch" : "unreachable",
      available_tools: ok ? TOOLS : [],
      missing_tools: ok ? ["prowler"] : TOOLS,
      warnings: [],
    };
  });
}

function seedNodes(): ExecutionNode[] {
  const base = {
    runner_type: "ssh",
    username: "redteam",
    working_directory: "/opt/redteam",
    allowed_tools: TOOLS,
    last_health_check: {},
    health_check: "whoami && hostname",
    max_runtime_seconds: 300,
    notes: "",
    port: 22,
    identity_file: "C:\\Users\\user\\.ssh\\redteam_node",
    data_root: "/opt/redteam/data",
    binaries: {},
    images: [],
    run_user: "1001:1001",
  };
  return [
    {
      ...base,
      id: "EXN-0001",
      name: "kali-lab-01",
      address: "203.0.113.20",
      os_label: "Kali Linux 2026.3",
      available_tools: Object.fromEntries(TOOLS.map((tool) => [tool, "present"])),
      missing_tools: ["prowler"],
      status: "ready",
      known_hosts_file: "engagements/demo/execution-nodes/EXN-0001/known_hosts",
      health_history: history("ooooooooooooooooooooooxooooooo"),
    },
    {
      ...base,
      id: "EXN-0002",
      name: "cloud-audit-01",
      address: "203.0.113.21",
      os_label: "Ubuntu 24.04",
      available_tools: { prowler: "5.2.0" },
      missing_tools: ["nmap", "nuclei", "httpx"],
      status: "mismatch",
      known_hosts_file: "engagements/demo/execution-nodes/EXN-0002/known_hosts",
      run_user: "1002:1002",
      health_history: history("ooooooooommmmmmmmmmoooooxxxmmm"),
    },
  ];
}

function event(actor: string, action: string, minutesAgo: number, details: Json = {}): AuditEvent {
  return { actor, action, timestamp: new Date(Date.now() - minutesAgo * 60_000).toISOString(), details };
}

export function createAdminMock(): Handler {
  const base = createMockServer("active");
  const nodes = seedNodes();
  const extra: AuditEvent[] = [
    event("avery", "add-node", 720, { node_id: "EXN-0001", name: "kali-lab-01", address: "203.0.113.20", port: 22 }),
    event("avery", "add-node", 700, { node_id: "EXN-0002", name: "cloud-audit-01", address: "203.0.113.21", port: 22 }),
    event("avery", "check-node", 30, { node_id: "EXN-0001", ok: true }),
    event("avery", "update-agent-controls", 20, { autonomy_mode: "supervised", allowlist: [], blocklist: ["credential dumping"] }),
    event("avery", "workflow-command", 12, { command: "/confirm-scope", phase: "scope" }),
    event("agent", "chat-recommend-next-steps", 9, { operator_goal: "Map exposed services" }),
  ];
  const overlay = {
    objective: "Map exposed services on 203.0.113.5 and validate the web tier",
    allowed: ["203.0.113.5", "203.0.113.0/28", "domain:lab.example.com", "aws:111122223333", "path:/srv/lab/artifacts"],
    environment_profile: "lab",
    operating_mode: "blue",
    controls: { autonomy_mode: "supervised", require_approval_for_commands: true, allow_tool_execution: true, allow_network_actions: true, max_actions_per_run: 3, allowlist: ["nmap", "nuclei"], blocklist: ["203.0.113.1", "credential dumping", "image:registry.lab/prod-db"], notes: "" } as Json,
    admin: { admin_name: "avery", require_admin_for_approvals: true, require_admin_for_freeze_resume_stop: true, require_admin_for_execution: true, notes: "" } as Json,
    ai: { provider_type: "ollama", default_ollama_instance_id: "OLL-0001", ollama_instances: [{ id: "OLL-0001", name: "Workstation-01", base_url: "http://127.0.0.1:11434", default_model: "llama3.1:8b", enabled: true, notes: "" }], hosted_provider: { base_url: "", model: "", api_key_env: "" } } as Json,
    log: { enabled: false, url: "", api_key_reference: "", verify_tls: true, event_types: ["audit", "finding", "evidence"] } as Json,
  };

  const record = (action: string, details: Json = {}) => {
    extra.push({ actor: "avery", action, timestamp: new Date().toISOString(), details });
  };

  async function compose(): Promise<EngagementPayload> {
    const payload = (await base("GET", "/api/engagement", undefined)) as EngagementPayload;
    const engagement = payload.engagement;
    engagement.execution_nodes = clone(nodes);
    engagement.guided_workflow.objective = overlay.objective;
    engagement.rules_of_engagement.allowed_assets = [...overlay.allowed];
    engagement.rules_of_engagement.environment_profile = overlay.environment_profile as never;
    engagement.rules_of_engagement.operating_mode = overlay.operating_mode as never;
    Object.assign(engagement.agent_controls, overlay.controls);
    engagement.admin_authority = clone(overlay.admin) as never;
    engagement.ai_settings = clone(overlay.ai);
    engagement.log_server = clone(overlay.log);
    engagement.audit_log = [...engagement.audit_log, ...clone(extra)];
    payload.workflow.missing = overlay.objective && overlay.allowed.length ? [] : ["Objective", "Authorized target"];
    return payload;
  }

  const refuse = (message: string): never => {
    throw new ApiError(400, message, "");
  };

  return async function handle(method, path, body) {
    const route = path.split("?")[0];
    const data = (body ?? {}) as Json;
    if (method === "GET" && route === "/api/engagement") {
      return compose();
    }
    if (method !== "POST") {
      return base(method, path, body);
    }
    switch (route) {
      case "/api/nodes": {
        const id = String(data.id ?? "");
        const found = nodes.find((node) => node.id === id);
        if (id && !found) refuse(`No execution node ${id}.`);
        if (!/^[0-9a-f.:]+$/i.test(String(data.address ?? found?.address ?? "")) || !String(data.address ?? found?.address ?? "").includes(".")) {
          refuse("An execution node address must be an IP literal; hostnames are never resolved.");
        }
        if (!found && !data.host_key && !data.known_hosts_file) refuse("Give the node's host key (or a known_hosts file) for its address and port.");
        if (data.host_key && !HOST_KEY.test(String(data.host_key))) refuse("Give the node's public host key as '<type> <base64>', for example from ssh-keyscan.");
        const node = found ?? { ...clone(nodes[0]), id: `EXN-${String(nodes.length + 1).padStart(4, "0")}`, health_history: [], available_tools: {}, missing_tools: [], run_user: "", status: "planned" as const };
        for (const key of ["name", "address", "username", "port", "identity_file", "working_directory", "data_root", "os_label", "notes"] as const) {
          if (data[key] !== undefined && data[key] !== "") (node as unknown as Json)[key] = data[key];
        }
        if (data.host_key) node.known_hosts_file = `engagements/demo/execution-nodes/${node.id}/known_hosts`;
        if (data.known_hosts_file) node.known_hosts_file = String(data.known_hosts_file);
        if (!found) nodes.push(node);
        record(found ? "edit-node" : "add-node", { node_id: node.id, name: node.name, address: node.address, port: node.port });
        return { node: clone(node) };
      }
      case "/api/node-check": {
        const node = nodes.find((item) => item.id === data.id);
        if (!node) refuse(`No execution node ${String(data.id)}.`);
        else {
          const entry: HealthEntry = {
            at: new Date().toISOString(),
            ok: true,
            status: "ready",
            available_tools: Object.keys(node.available_tools),
            missing_tools: node.missing_tools,
            warnings: [],
          };
          node.health_history = [...node.health_history, entry].slice(-30);
          node.status = "ready";
          record("check-node", { node_id: node.id, ok: true });
          return { node: clone(node), result: { ok: true, available_tools: node.available_tools, missing_tools: node.missing_tools, warnings: [], hostname: node.name, identity: node.username } };
        }
        return undefined;
      }
      case "/api/workflow-save": {
        const fields = (data.fields ?? {}) as Json;
        if (data.kind !== "scope") refuse("Fixture mode: only scope cards are kept.");
        if (fields.objective) overlay.objective = String(fields.objective);
        if (fields.target) {
          const target = String(fields.target);
          if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) refuse(`'${target}' does not appear to be an IPv4 or IPv6 address`);
          if (!overlay.allowed.includes(target)) overlay.allowed.push(target);
        }
        record("workflow-save", { kind: "scope" });
        return compose();
      }
      case "/api/workflow-command": {
        const command = String(data.command ?? "").trim();
        record(isScopeCommand(command) ? "scope-command" : "workflow-command", { command });
        const payload = await compose();
        if (isScopeCommand(command)) {
          const outcome = applyScopeCommand(command, { allowed: overlay.allowed, blocklist: overlay.controls.blocklist as string[] });
          if (!outcome.ok) return { ok: false, message: outcome.message };
          return { ok: true, message: outcome.message, workflow: payload.workflow, engagement: (await compose()).engagement };
        }
        return { ok: true, message: "Tools: Scope confirmed. Choose a tool.", workflow: { ...payload.workflow, label: "Tools", question: "Scope confirmed. Choose a tool." }, engagement: payload.engagement };
      }
      case "/api/agent-controls": {
        const split = (value: unknown) => (typeof value === "string" ? value.split(/\r?\n/) : (value as string[])).map((item) => item.trim()).filter(Boolean);
        for (const [key, value] of Object.entries(data)) {
          overlay.controls[key] = key === "allowlist" || key === "blocklist" ? split(value) : value;
        }
        record("update-agent-controls", { autonomy_mode: overlay.controls.autonomy_mode });
        return { engagement: (await compose()).engagement };
      }
      case "/api/admin-authority":
        Object.assign(overlay.admin, data);
        record("update-admin-authority", { admin_name: overlay.admin.admin_name });
        return { engagement: (await compose()).engagement };
      case "/api/ai-settings":
        if (data.default_ollama_instance_id && !(overlay.ai.ollama_instances as Array<{ id: string }>).some((item) => item.id === data.default_ollama_instance_id)) {
          refuse("No such Ollama instance.");
        }
        Object.assign(overlay.ai, data);
        record("update-ai-settings", data);
        return { engagement: (await compose()).engagement };
      case "/api/environment-profile":
        overlay.environment_profile = String(data.environment_profile);
        record("update-environment-profile", data);
        return { engagement: (await compose()).engagement };
      case "/api/operating-mode":
        overlay.operating_mode = String(data.operating_mode);
        record("set-operating-mode", data);
        return { engagement: (await compose()).engagement };
      case "/api/log-server": {
        const url = String(data.url ?? "").trim();
        if (url && !/^https?:\/\/\S+$/.test(url)) refuse("Log server URL must be an http or https URL.");
        Object.assign(overlay.log, data, {
          event_types: String(data.event_types ?? "").split(",").map((item) => item.trim()).filter(Boolean),
        });
        record("update-log-server", { url });
        return { engagement: (await compose()).engagement };
      }
      case "/api/ollama-models":
        return {
          base_url: String(data.base_url),
          models: [
            { name: "gpt-oss:20b", parameter_size: "20.9B", quantization_level: "MXFP4" },
            { name: "llama3.1:8b", parameter_size: "8.0B", quantization_level: "Q4_K_M" },
          ],
        };
      case "/api/chat": {
        const message = String(data.message ?? "");
        if (message.startsWith("/add-ollama ")) {
          const [, url, model, name] = message.split(" ");
          const instances = overlay.ai.ollama_instances as Array<Json>;
          const id = `OLL-${String(instances.length + 1).padStart(4, "0")}`;
          instances.push({ id, name: name ?? "ollama", base_url: url, default_model: model, enabled: true, notes: "" });
          record("chat-add-ollama", { id });
          return {
            response: { mode: "ai-settings", summary: `Registered Ollama instance ${id}.`, next_steps: [], warnings: [], candidate_commands: [], workflow: null, field_drafts: null },
            engagement: (await compose()).engagement,
          };
        }
        return base(method, path, body);
      }
      default:
        return base(method, path, body);
    }
  };
}
