// Development stand-in for the console server, answering from the captured fixtures. It is
// loaded only in `npm run dev` or a build with VITE_API_FIXTURES=1, never in the shipped build.
import { CHECKPOINTS, goalAuditLabel, OUTCOMES, plannerAuditLabel, RUN_LIMIT, RUN_STATES, workerAuditLabel } from "@/screens/oversight/model";
import { ApiError } from "./client";
import { fixtures } from "./fixtures";
import { applyScopeCommand, isScopeCommand } from "./mock-scope";
import { completedRun, failedRun, growingRun } from "./runs-fixtures";
import type { AuditEvent, ChatResponse, EngagementPayload, HealthEntry, InterceptJudge, McpState, InterceptRule, NotificationChannel, OversightAuditEvent, OversightPayload, ToolRun } from "./types";

type Json = Record<string, unknown>;

const BLANK_CHANNEL: NotificationChannel = {
  name: "",
  kind: "webhook",
  enabled: true,
  min_severity: "Info",
  include_keywords: [],
  exclude_keywords: [],
  on_status_change: true,
  allow_local: false,
  url: "",
  token_env: "",
  smtp_host: "",
  smtp_port: 587,
  smtp_user: "",
  password_env: "",
  mail_from: "",
  mail_to: [],
  use_tls: true,
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/**
 * `?scenario=active` turns the stopped demo into an active engagement with a running nuclei run
 * (steps, argv and growing output sizes), a published one and a failed one. The runs are invented.
 */
function initialState(scenario: string): EngagementPayload {
  const state = clone(fixtures.engagement);
  if (scenario !== "active") {
    return state;
  }
  const controls = state.engagement.agent_controls;
  controls.stopped = false;
  controls.frozen = false;
  const runs = [growingRun(102), completedRun(), failedRun()];
  state.tool_runs = runs.map((run) => ({ ...run, requested_by: state.engagement.operator }));
  return state;
}

function oversightFixture({ engagement, tool_runs }: EngagementPayload): OversightPayload {
  const audit = engagement.audit_log.flatMap((event, index) => {
    const workflow = event.action === "workflow-command" || event.action === "chat-workflow";
    const command = workflow && typeof event.details.command === "string" ? event.details.command : "";
    const projected: OversightAuditEvent = {
      seq: index + 1,
      action: command.startsWith("/objective ") ? "chat-workflow-objective" : event.action,
      timestamp: event.timestamp,
      details: {},
    };
    if (Object.hasOwn(CHECKPOINTS, command)) projected.details.command = command;
    if (event.action === "workflow-card-save" && event.details.kind === "scope") projected.details.kind = "scope";
    return goalAuditLabel(projected) || plannerAuditLabel(projected) || workerAuditLabel(projected) ? [projected] : [];
  });
  return {
    objective_recorded: Boolean(engagement.guided_workflow.objective.trim()),
    approvals: engagement.approval_requests.map(({ status }) => status),
    runs: tool_runs.slice(0, RUN_LIMIT).map(({ status, result }) => {
      const level = result.outcome?.level;
      return { status: Object.hasOwn(RUN_STATES, status) ? status : "unknown", outcome: level && Object.hasOwn(OUTCOMES, level) ? level : null };
    }),
    audit_log: audit.slice(-200),
  };
}

function reply(summary: string, mode: string, warnings: string[] = []): ChatResponse {
  return { mode, summary, next_steps: [], warnings, candidate_commands: [], workflow: null, field_drafts: null };
}

function runIds(body: Json): string[] {
  const raw = body.ids ?? body.id;
  return Array.isArray(raw) ? raw.map(String) : [String(raw ?? "")];
}

export function createMockServer(scenario = "") {
  const state = initialState(scenario);
  const mcp: McpState = { enabled: false, allowed_sources: [], tokens: [] };

  const audit = (action: string, details: Json = {}) => {
    const event: AuditEvent = { action, actor: state.engagement.operator, timestamp: new Date().toISOString(), details };
    state.engagement.audit_log.push(event);
  };

  const find = (id: string): ToolRun => {
    const run = state.tool_runs.find((item) => item.id === id);
    if (!run) throw new ApiError(400, `No tool run ${id}.`, "");
    return run;
  };

  // A running run's output keeps growing with the clock, as a slow tool's would.
  const tick = () => {
    for (const run of state.tool_runs) {
      if (run.status === "running" && run.live && run.steps.length) {
        const elapsed = Math.max(1, Math.floor((Date.now() - Date.parse(run.started_at)) / 1000));
        run.live = { ...growingRun(elapsed).live!, step: run.live.step };
      }
    }
  };

  const gate = () => {
    const controls = state.engagement.agent_controls;
    if (controls.stopped) throw new ApiError(400, "Agent actions are stopped for this engagement.", "");
    if (controls.frozen) throw new ApiError(400, "Agent actions are frozen. Resume to continue.", "");
  };

  const workflowCommand = (command: string): Json => {
    gate();
    if (isScopeCommand(command)) {
      const lists = {
        allowed: state.engagement.rules_of_engagement.allowed_assets,
        blocklist: state.engagement.agent_controls.blocklist,
      };
      const outcome = applyScopeCommand(command, lists);
      if (!outcome.ok) return { ok: false, message: outcome.message };
      if (outcome.working) {
        state.engagement.guided_workflow.selected_target = outcome.working;
        state.working_target = outcome.working;
        state.workflow.current_target = outcome.working;
      }
      audit("scope-command", { command });
      return { ok: true, message: outcome.message, workflow: clone(state.workflow), engagement: clone(state.engagement) };
    }
    audit("workflow-command", { command, phase: state.workflow.phase });
    const message = `${state.workflow.label}: fixture mode records ${command} without moving the guide.`;
    return { ok: true, message, workflow: clone(state.workflow), engagement: clone(state.engagement) };
  };

  return async function handle(method: string, path: string, body: unknown): Promise<unknown> {
    const route = path.split("?")[0];
    if (method === "GET" && route === "/api/oversight") return oversightFixture(state);
    const data = (body ?? {}) as Json;
    const controls = state.engagement.agent_controls;
    tick();
    if (method === "GET" && route === "/api/engagement") {
      return clone(state);
    }
    if (method === "GET" && route === "/api/tool-runs") {
      return { runs: clone(state.tool_runs) };
    }
    if (method === "GET" && route === "/api/events") {
      const log = state.engagement.audit_log;
      const cursor = new URLSearchParams(path.split("?")[1] ?? "").get("after");
      const after = cursor === null ? Math.max(0, log.length - 200) : Number(cursor);
      const chunk = log.slice(after, after + 200);
      return { events: chunk.map((event, index) => ({ seq: after + index + 1, ...event })), next: after + chunk.length, total: log.length };
    }
    if (method === "POST" && (route === "/api/freeze" || route === "/api/resume")) {
      const frozen = route === "/api/freeze";
      if (controls.stopped) {
        return {
          response: reply("Agent actions are already stopped.", "stopped", [
            "A stopped engagement cannot be resumed by freeze controls.",
          ]),
          engagement: clone(state.engagement),
        };
      }
      controls.frozen = frozen;
      audit(frozen ? "freeze-agent" : "resume-agent");
      return {
        response: reply(frozen ? "Agent actions are frozen." : "Agent actions resumed.", frozen ? "frozen" : "resumed"),
        engagement: clone(state.engagement),
      };
    }
    if (method === "POST" && route === "/api/stop") {
      controls.stopped = true;
      controls.frozen = false;
      for (const run of state.tool_runs) {
        if (run.status === "running" || run.status === "paused" || run.status === "approved") {
          run.status = "cancelled";
          delete run.live;
        }
      }
      audit("stop-agent");
      return {
        response: reply("Agent actions stopped for this engagement.", "stopped", [
          "Stop is terminal for this engagement's action workflow.",
        ]),
        engagement: clone(state.engagement),
      };
    }
    if (method === "POST" && route === "/api/tool-stop") {
      const run = find(String(data.id ?? ""));
      if (!["approved", "running", "paused"].includes(run.status)) {
        throw new ApiError(400, `Run ${run.id} is ${run.status}; only a queued, running or paused run can be stopped.`, path);
      }
      Object.assign(run, { status: "cancelled", error: "Stopped by the admin.", finished_at: new Date().toISOString() });
      delete run.live;
      audit("tool-stopped", { run_id: run.id, tool: run.tool });
      return { job: clone(run) };
    }
    if (method === "POST" && route === "/api/tool-prepare") {
      gate();
      const tool = state.tools.find((item) => item.name === data.tool);
      if (!tool) throw new ApiError(400, `Unknown tool ${String(data.tool)}.`, path);
      const options = (data.options ?? {}) as Record<string, string>;
      // The fixture resolves no adapter: the argv is the tool name and the values, for review only.
      const argv = [tool.name, ...Object.values(options).map(String)];
      const now = new Date().toISOString();
      const run: ToolRun = {
        ...completedRun(),
        id: crypto.randomUUID().replace(/-/g, ""),
        tool: tool.name,
        action: data.action === "import" ? "import" : "run",
        options,
        node_id: String(data.node_id ?? ""),
        host: String(data.node_id ?? "") || "console",
        targets: [],
        steps: [{ argv, outputs: [], timeout: 300, ok_exit_codes: [0], env: {}, container: "" }],
        argv: [argv],
        outputs: {},
        files: [],
        status: "pending",
        created_at: now,
        started_at: "",
        finished_at: "",
        requested_by: state.engagement.operator,
        approved_by: "",
        result: {},
      };
      state.tool_runs.push(run);
      audit("tool-prepared", { run_id: run.id, tool: run.tool });
      return { job: clone(run) };
    }
    if (method === "POST" && route === "/api/tool-approve") {
      gate();
      const runs = runIds(data).map(find);
      const refused = runs.find((run) => run.status !== "pending");
      if (refused) throw new ApiError(400, `Run ${refused.id} is ${refused.status}, not waiting for approval.`, path);
      let queue = Math.max(0, ...state.tool_runs.map((run) => run.queue ?? 0));
      for (const run of runs) {
        run.approved_by = state.engagement.operator;
        if (state.tool_runs.some((item) => item.status === "running")) {
          queue += 1;
          Object.assign(run, { status: "approved", queue });
        } else {
          Object.assign(run, { status: "running", started_at: new Date().toISOString(), live: { step: 0, elapsed: 0, sizes: {} } });
        }
        audit("tool-approved", { run_id: run.id, tool: run.tool });
      }
      return { jobs: clone(runs) };
    }
    if (method === "POST" && route === "/api/tool-discard") {
      const run = find(String(data.id ?? ""));
      if (run.status !== "pending") {
        throw new ApiError(400, `Run ${run.id} is ${run.status}; only a prepared run can be discarded.`, path);
      }
      run.status = "discarded";
      audit("tool-discarded", { run_id: run.id, tool: run.tool });
      return { job: clone(run) };
    }
    if (method === "POST" && route === "/api/node-check") {
      gate();
      const node = state.engagement.execution_nodes.find((item) => item.id === data.id);
      if (!node) throw new ApiError(400, `No execution node ${String(data.id)}.`, path);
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
      audit("check-node", { node_id: node.id, ok: true });
      return {
        node: clone(node),
        result: {
          ok: true,
          available_tools: node.available_tools,
          missing_tools: node.missing_tools,
          warnings: [],
          hostname: node.name,
          identity: node.username,
        },
      };
    }
    if (method === "GET" && route === "/api/finding-candidates") {
      return { finding_id: new URLSearchParams(path.split("?")[1] ?? "").get("id") ?? "", total: 0, strong: 0, candidates: [] };
    }
    if (method === "POST" && route === "/api/finding-case") {
      throw new ApiError(400, "Fixture mode: no console server is running; this change is not saved.", path);
    }
    if (method === "POST" && route === "/api/finding-retest") {
      throw new ApiError(400, "Fixture mode: no console server is running; no request was replayed.", path);
    }
    if (route === "/api/mcp") {
      if (method === "POST") {
        if (data.action === "enable" || data.action === "disable") mcp.enabled = data.action === "enable";
        if (data.action === "sources") mcp.allowed_sources = (data.sources as string[]) ?? [];
        if (data.action === "revoke-token") mcp.tokens = mcp.tokens.map((t) => (t.id === data.id ? { ...t, revoked: true } : t));
        if (data.action === "create-token") {
          const id = `t${mcp.tokens.length + 1}`;
          mcp.tokens = [...mcp.tokens, { id, name: String(data.name), scope: data.scope as "read" | "control", created_at: "", expires_at: "", revoked: false, last_used: "" }];
          return { mcp: clone(mcp), token: "rtmcp_fixture", token_id: id };
        }
        return { mcp: clone(mcp) };
      }
      return { mcp: clone(mcp), audit: [] };
    }
    if (route === "/api/autonomy") {
      const controls = state.engagement.agent_controls;
      const status = {
        mode: controls.autonomy_mode,
        active: controls.autonomy_mode === "autonomous",
        stopped: false,
        frozen: false,
        budget: controls.max_actions_per_run,
        used: 0,
        pending: 0,
        require_approval_for_commands: controls.require_approval_for_commands,
        judge_enabled: false,
      };
      if (method === "POST" && data.action === "tick") {
        return { result: { state: "idle", approved: [], held: [], denied: [], refused: [], used: 0, budget: status.budget }, status };
      }
      return { status };
    }
    if (method === "GET" && route === "/api/traffic") {
      return { exchanges: [], total: 0 };
    }
    if (method === "GET" && route === "/api/oast-poll") {
      return { interactions: [], next_after_id: 0 };
    }
    if (method === "POST" && route === "/api/notification-channel") {
      const channels = (state.engagement.notification_channels ??= []);
      if (data.action === "remove") {
        state.engagement.notification_channels = channels.filter((item) => item.name !== data.name);
        audit("notify-remove-channel", { name: data.name });
      } else if (data.action === "save") {
        const channel = data.channel as NotificationChannel;
        state.engagement.notification_channels = [...channels.filter((item) => item.name !== channel.name), { ...BLANK_CHANNEL, ...channel }];
        audit("notify-save-channel", { name: channel.name, kind: channel.kind });
      } else if (data.action === "test") {
        return {
          results: channels.map((item) => ({ channel: item.name, ok: false, error: "Fixture mode sends nothing." })),
          engagement: clone(state.engagement),
        };
      }
      return { engagement: clone(state.engagement) };
    }
    if (method === "POST" && route === "/api/intercept-rule") {
      const rules = (state.engagement.intercept_rules ??= []);
      if (data.action === "test") {
        const text = `${String(data.tool ?? "")} ${String(data.argv ?? "")}`;
        const hit = rules.find((item) => item.enabled && item.action === "deny" && text.includes(item.pattern));
        return { decision: hit ? { action: "deny", source: "rule", rule: hit.name, message: hit.message } : { action: "none", source: "none", rule: "", message: "" } };
      }
      if (data.action === "remove") {
        state.engagement.intercept_rules = rules.filter((item) => item.name !== data.name);
        audit("intercept-remove-rule", { name: data.name });
      } else if (data.action === "save") {
        const rule = data.rule as InterceptRule;
        state.engagement.intercept_rules = [...rules.filter((item) => item.name !== rule.name), rule];
        audit("intercept-save-rule", { name: rule.name });
      } else if (data.action === "judge") {
        state.engagement.intercept_judge = data.judge as InterceptJudge;
        audit("intercept-set-judge");
      }
      return { engagement: clone(state.engagement) };
    }
    if (method === "POST" && route === "/api/workflow-command") {
      return workflowCommand(String(data.command ?? "").trim());
    }
    if (method === "POST" && route === "/api/chat") {
      const message = String(data.message ?? "");
      audit("chat-message");
      return {
        response: reply(`Fixture mode: no console server is running, so "${message}" was not sent to the guide.`, "offline"),
        engagement: clone(state.engagement),
      };
    }
    throw new ApiError(400, "Fixture mode: no console server is running; this change is not saved.", path);
  };
}
