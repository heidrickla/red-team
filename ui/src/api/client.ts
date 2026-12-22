import type {
  ChatResponse,
  ControlResult,
  Engagement,
  EngagementPayload,
  IdentityDiff,
  EventsPayload,
  ExecutionNode,
  NodeBody,
  NodeCheckResult,
  NodeHostKey,
  NodeRemoved,
  NodeSetup,
  NodeSetupBody,
  AutonomyStatus,
  CaseCandidate,
  CaseVerdict,
  FindingRetest,
  DefectCounts,
  AutonomyTick,
  InterceptDecision,
  McpAuditEntry,
  McpState,
  InterceptJudge,
  InterceptRule,
  NotificationChannel,
  NotificationResult,
  OastPoll,
  OastToken,
  OllamaModelsPayload,
  OversightPayload,
  RepeaterBody,
  RepeaterResult,
  ToolAction,
  ToolRun,
  ToolRunsPayload,
  TrafficExchange,
  TrafficPayload,
  WorkflowCommandResult,
} from "./types";

/** The header web.py reads the per-launch token from (`TOKEN_HEADER`). */
export const TOKEN_HEADER = "X-RedTeam-Token";

/** A request the server answered with an error, carrying the server's own message. */
export class ApiError extends Error {
  readonly status: number;
  readonly path: string;

  constructor(status: number, message: string, path: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.path = path;
  }
}

let token = "";

/**
 * Takes the session token from the launch URL (`/?token=...`, then removes it from the address
 * bar) or from a `<meta name="redteam-token">` the server may render. When the server has
 * already swapped the URL token for its HttpOnly cookie, neither exists and the cookie is used.
 */
export function initSessionToken(win: Window = window): void {
  const url = new URL(win.location.href);
  const fromUrl = url.searchParams.get("token");
  if (fromUrl) {
    token = fromUrl;
    url.searchParams.delete("token");
    win.history.replaceState(win.history.state, "", url.pathname + url.search + url.hash);
    return;
  }
  const meta = win.document.querySelector<HTMLMetaElement>('meta[name="redteam-token"]');
  if (meta?.content) {
    token = meta.content;
  }
}

/** Sets the token directly; tests use it. */
export function setSessionToken(value: string): void {
  token = value;
}

type Fallback = (method: string, path: string, body: unknown) => Promise<unknown>;
let fallback: Fallback | null = null;
// Set once the fallback has answered, so later requests stop probing for a server.
let fellBack = false;
let ready: Promise<void> = Promise.resolve();

/** Requests wait for this, so a fallback being loaded is in place before the first one. */
export function setReady(promise: Promise<void>): void {
  ready = promise;
}

/**
 * A stand-in answering when no console server is behind the page (development only). With `only`,
 * it answers every request without probing for a server first.
 */
export function setFallback(handler: Fallback | null, only = false): void {
  fallback = handler;
  fellBack = only && handler !== null;
}

const GET_RETRIES = 2;
const RETRY_DELAY_MS = 400;

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isJson(response: Response): boolean {
  return (response.headers.get("content-type") ?? "").includes("application/json");
}

async function errorFrom(response: Response, path: string): Promise<ApiError> {
  let message = `${response.status} ${response.statusText}`.trim();
  if (isJson(response)) {
    try {
      const body = (await response.json()) as { error?: unknown };
      if (typeof body.error === "string" && body.error) {
        message = body.error;
      }
    } catch {
      // A malformed error body keeps the status line as the message.
    }
  }
  return new ApiError(response.status, message, path);
}

/**
 * One JSON request. A 4xx is the server refusing and is never retried; a GET is retried twice
 * on a network failure or 5xx, and a POST never is, since it may have taken effect.
 */
export async function request<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
  await ready;
  if (fallback && fellBack) {
    return (await fallback(method, path, body)) as T;
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) {
    headers[TOKEN_HEADER] = token;
  }
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
  }
  const init: RequestInit = {
    method,
    headers,
    credentials: "same-origin",
    body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
  };
  const attempts = method === "GET" ? GET_RETRIES + 1 : 1;
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    if (attempt > 0) {
      await delay(RETRY_DELAY_MS * attempt);
    }
    let response: Response;
    try {
      response = await fetch(path, init);
    } catch (error) {
      if (fallback) {
        fellBack = true;
        return (await fallback(method, path, body)) as T;
      }
      lastError = new ApiError(0, `The console server did not answer (${String(error)}).`, path);
      continue;
    }
    if (fallback && !isJson(response)) {
      fellBack = true;
      return (await fallback(method, path, body)) as T;
    }
    if (response.ok) {
      return (await response.json()) as T;
    }
    const failure = await errorFrom(response, path);
    if (response.status < 500) {
      throw failure;
    }
    lastError = failure;
  }
  throw lastError;
}

export function getEngagement(): Promise<EngagementPayload> {
  return request<EngagementPayload>("GET", "/api/engagement");
}

export function getOversight(): Promise<OversightPayload> {
  return request<OversightPayload>("GET", "/api/oversight");
}

export async function getToolRuns(): Promise<ToolRun[]> {
  return (await request<ToolRunsPayload>("GET", "/api/tool-runs")).runs;
}

/** Where a run's file downloads from; the cookie or token travels with the request. */
export function toolFileUrl(runId: string, file: string): string {
  return `/api/tool-file?${new URLSearchParams({ run: runId, file }).toString()}`;
}

/**
 * POST /api/tool-prepare. `node_id` goes beside `options` ("" is the console host); `options` are the
 * adapter's field values only.
 */
export async function prepareTool(
  tool: string,
  action: ToolAction,
  options: Record<string, unknown>,
  nodeId = "",
): Promise<ToolRun> {
  return (await request<{ job: ToolRun }>("POST", "/api/tool-prepare", { tool, action, node_id: nodeId, options })).job;
}

export async function startTool(id: string): Promise<ToolRun> {
  return (await request<{ job: ToolRun }>("POST", "/api/tool-start", { id })).job;
}

/** POST /api/tool-approve: the first run starts when the slot is free, the rest queue in order. */
export async function approveRuns(ids: readonly string[]): Promise<ToolRun[]> {
  const body = ids.length === 1 ? { id: ids[0] } : { ids: [...ids] };
  return (await request<{ jobs: ToolRun[] }>("POST", "/api/tool-approve", body)).jobs;
}

/** POST /api/tool-discard: drops a prepared run the admin will not approve. */
export async function discardRun(id: string): Promise<ToolRun> {
  return (await request<{ job: ToolRun }>("POST", "/api/tool-discard", { id })).job;
}

/**
 * POST /api/tool-stop: ends one queued, running or paused run and leaves the engagement active. The
 * reply is the run, still running when the worker has not wound the process down within a few seconds.
 */
export async function stopRun(id: string): Promise<ToolRun> {
  return (await request<{ job: ToolRun }>("POST", "/api/tool-stop", { id })).job;
}

/** POST /api/nodes: adds a node, or edits the one named by `id`. */
export async function saveNode(body: NodeBody): Promise<ExecutionNode> {
  return (await request<{ node: ExecutionNode }>("POST", "/api/nodes", body)).node;
}

/** POST /api/node-check: runs one node's health check now. */
export function checkNode(id: string): Promise<NodeCheckResult> {
  return request<NodeCheckResult>("POST", "/api/node-check", { id });
}

/** POST /api/node-host-key: the host key a machine shows, for a person to compare; nothing is pinned or changed. */
export function readHostKey(address: string, port: number, username: string): Promise<NodeHostKey> {
  return request<NodeHostKey>("POST", "/api/node-host-key", { address, port, username });
}

/** POST /api/node-setup: sets a machine up as a node, or updates the node named by `id`, in the background. */
export async function startNodeSetup(body: NodeSetupBody): Promise<NodeSetup> {
  return (await request<{ job: NodeSetup }>("POST", "/api/node-setup", body)).job;
}

/** GET /api/node-setup: the setup this console started last, if any. */
export async function getNodeSetup(): Promise<NodeSetup | null> {
  return (await request<{ job: NodeSetup | null }>("GET", "/api/node-setup")).job;
}

/** POST /api/node-remove: forgets a node; the reply lists what stays on its machine. */
export function removeNode(id: string): Promise<NodeRemoved> {
  return request<NodeRemoved>("POST", "/api/node-remove", { id });
}

/**
 * POST /api/workflow-command: a guide command (/confirm-scope, /add-target <entry>, /block <entry> ...).
 * A refusal the server answers with ok false throws, carrying the server's message.
 */
export async function workflowCommand(command: string): Promise<WorkflowCommandResult> {
  const result = await request<WorkflowCommandResult>("POST", "/api/workflow-command", { command });
  if (result.ok === false) {
    throw new ApiError(200, result.message || "The command was refused.", "/api/workflow-command");
  }
  return result;
}

/** GET /api/events: audit events after the cursor, or the newest ones with none. */
export function getEvents(after?: number): Promise<EventsPayload> {
  return request<EventsPayload>("GET", after === undefined ? "/api/events" : `/api/events?after=${after}`);
}

export function freeze(): Promise<ControlResult> {
  return request<ControlResult>("POST", "/api/freeze");
}

export function resume(): Promise<ControlResult> {
  return request<ControlResult>("POST", "/api/resume");
}

export function stop(): Promise<ControlResult> {
  return request<ControlResult>("POST", "/api/stop");
}

export function sendChat(message: string): Promise<{ response: ChatResponse; engagement: Engagement }> {
  return request("POST", "/api/chat", { message });
}

/** POST /api/workflow-save: a guided-workflow card; the reply carries the whole payload. */
export function saveWorkflowCard(
  kind: string,
  fields: Record<string, unknown>,
): Promise<EngagementPayload & { saved_id?: string }> {
  return request("POST", "/api/workflow-save", { kind, fields });
}

/** Selects the working target among the workflow's target choices. */
export function selectTarget(target: string): Promise<EngagementPayload> {
  return saveWorkflowCard("context", { target });
}

export async function saveAgentControls(payload: Record<string, unknown>): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/agent-controls", payload)).engagement;
}

export async function saveAdminAuthority(payload: Record<string, unknown>): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/admin-authority", payload)).engagement;
}

export async function saveAiSettings(payload: Record<string, unknown>): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/ai-settings", payload)).engagement;
}

export async function saveOperatingMode(mode: string): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/operating-mode", { operating_mode: mode })).engagement;
}

export async function saveEnvironmentProfile(profile: string): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/environment-profile", { environment_profile: profile }))
    .engagement;
}

export async function saveLogServer(payload: Record<string, unknown>): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/log-server", payload)).engagement;
}

/** POST /api/ollama-models: the models an Ollama server advertises; nothing is saved. */
export function discoverOllamaModels(baseUrl: string): Promise<OllamaModelsPayload> {
  return request("POST", "/api/ollama-models", { base_url: baseUrl });
}

/** GET /api/traffic: recorded exchanges without bodies, filtered by host, URL and body text. */
export function getTraffic(filter: { host?: string; contains?: string; body?: string; limit?: number } = {}): Promise<TrafficPayload> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filter)) {
    if (value !== undefined && value !== "") {
      query.set(key, String(value));
    }
  }
  const text = query.toString();
  return request("GET", `/api/traffic${text ? `?${text}` : ""}`);
}

export function getExchange(id: string): Promise<TrafficExchange> {
  return request("GET", `/api/traffic-exchange?id=${encodeURIComponent(id)}`);
}

/** POST /api/repeater-send: one hand-built request, admin-started and checked against scope. */
export function sendRepeater(body: RepeaterBody): Promise<RepeaterResult> {
  return request("POST", "/api/repeater-send", { ...body, headers: body.headers.split("\n").filter((line) => line.trim()) });
}

export function diffIdentity(baseline: string, comparison: string): Promise<IdentityDiff> {
  return request("POST", "/api/diff-identity", { baseline, comparison });
}

export function mintOastToken(label: string, ttlMinutes: number): Promise<OastToken> {
  return request("POST", "/api/oast-mint", { label, ttl_minutes: ttlMinutes });
}

export function pollOast(token: string, after = 0): Promise<OastPoll> {
  return request("GET", `/api/oast-poll?token=${encodeURIComponent(token)}&after=${after}`);
}

export async function saveNotificationChannel(channel: Partial<NotificationChannel> & { name: string; kind: string }): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/notification-channel", { action: "save", channel })).engagement;
}

export async function removeNotificationChannel(name: string): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/notification-channel", { action: "remove", name })).engagement;
}

export function testNotificationChannels(severity = "High"): Promise<{ results: NotificationResult[]; engagement: Engagement }> {
  return request("POST", "/api/notification-channel", { action: "test", severity });
}

export async function saveInterceptRule(rule: InterceptRule): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/intercept-rule", { action: "save", rule })).engagement;
}

export async function removeInterceptRule(name: string): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/intercept-rule", { action: "remove", name })).engagement;
}

export async function saveInterceptJudge(judge: InterceptJudge): Promise<Engagement> {
  return (await request<{ engagement: Engagement }>("POST", "/api/intercept-rule", { action: "judge", judge })).engagement;
}

export async function testIntercept(tool: string, argv: string): Promise<InterceptDecision> {
  return (await request<{ decision: InterceptDecision }>("POST", "/api/intercept-rule", { action: "test", tool, argv })).decision;
}

export async function getAutonomy(): Promise<AutonomyStatus> {
  return (await request<{ status: AutonomyStatus }>("GET", "/api/autonomy")).status;
}

export function tickAutonomy(plan = false): Promise<{ result: AutonomyTick; status: AutonomyStatus }> {
  return request("POST", "/api/autonomy", { action: "tick", plan });
}

export async function armAutonomy(): Promise<AutonomyStatus> {
  return (await request<{ status: AutonomyStatus }>("POST", "/api/autonomy", { action: "arm" })).status;
}

export function getMcp(): Promise<{ mcp: McpState; audit: McpAuditEntry[] }> {
  return request("GET", "/api/mcp");
}

export function changeMcp(body: Record<string, unknown>): Promise<{ mcp: McpState; token?: string; token_id?: string }> {
  return request("POST", "/api/mcp", body);
}

export function getCaseCandidates(findingId: string): Promise<{ finding_id: string; total: number; strong: number; candidates: CaseCandidate[] }> {
  return request("GET", `/api/finding-candidates?id=${encodeURIComponent(findingId)}`);
}

export function changeFindingCase(body: Record<string, unknown>): Promise<{ engagement: Engagement; defects: DefectCounts }> {
  return request("POST", "/api/finding-case", body);
}

export function changeFindingRetest(body: Record<string, unknown>): Promise<{ engagement: Engagement; retest?: FindingRetest }> {
  return request("POST", "/api/finding-retest", body);
}

export async function reviewCandidates(findingId: string): Promise<CaseVerdict[]> {
  return (await request<{ verdicts: CaseVerdict[] }>("POST", "/api/finding-case", { action: "review", finding_id: findingId })).verdicts;
}
