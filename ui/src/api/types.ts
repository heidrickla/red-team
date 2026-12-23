// Types for the console's JSON API, written against src/redteam_ai_toolkit/web.py and the
// fixtures captured from a real `serve-ui` in ./fixtures (fixtures.ts checks they compile).

/** Every kind an adapter field can have (adapters/base.py `FieldKind`). */
export const FIELD_KINDS = [
  "ip",
  "cidr",
  "origin",
  "ports",
  "port",
  "int",
  "choice",
  "domain",
  "server-name",
  "ad-domain",
  "k8s-node",
  "local-file",
  "node-path",
  "image",
  "run-ref",
  "aws-profile",
  "account",
  "aws-account",
  "regions",
  "asset",
] as const;

/** One input an adapter declares (adapters/base.py `Field.to_json`). */
export type FieldKind = (typeof FIELD_KINDS)[number];

export interface ToolField {
  name: string;
  kind: FieldKind;
  label: string;
  required: boolean;
  default: string;
  choices: string[];
  minimum: number;
  maximum: number;
}

export type ToolAction = "run" | "import";

export interface ToolTask {
  action: ToolAction;
  id: string;
  label: string;
  note: string;
}

export type ReadinessState = "ready" | "import" | "needs" | "not-ready" | "console-only" | "unavailable";

/** Readiness of a tool on one host (live_tools.py `_console_readiness`, `_node_readiness`). */
export interface HostReadiness {
  /** "console" or the execution node's id. */
  id: string;
  name: string;
  kind: "console" | "node";
  ready: boolean;
  /** One of ReadinessState; typed as a string so a new state from the server still renders. */
  state: string;
  reason: string;
  hostname: string;
}

/** What this build can do with a tool (live_tools.py `tool_capability`). */
export interface ToolCapability {
  actions: ToolAction[];
  declared: ToolAction[];
  ready: boolean;
  run_ready: boolean;
  local_run_ready: boolean;
  /** Execution node id to whether a run is ready there. */
  nodes: Record<string, boolean>;
  executable: string;
  status: string;
  requires_asset: boolean;
  /** Fields per implemented action. */
  fields: Partial<Record<ToolAction, ToolField[]>>;
  tasks: ToolTask[];
  /** The console host first, then each execution node. */
  hosts: HostReadiness[];
}

/** A catalog entry (tools.py `ToolDefinition.to_json`). */
export interface Tool {
  name: string;
  category: string;
  risk: string;
  summary: string;
  command_templates: string[];
  prerequisites: string[];
  evidence_outputs: string[];
  safety_notes: string[];
  actions: ToolAction[];
  /** The task group (adapters.group); the payload's task_groups list the groups in display order. */
  group: string;
  group_label: string;
  runtime: ToolCapability;
}

/** A task group (adapters.GROUPS) with its catalog tools, in the console's display order. */
export interface TaskGroup {
  id: string;
  label: string;
  tools: string[];
}

export interface Target {
  kind: string;
  value: string;
}

export interface RunStepOutput {
  name: string;
  cap: number;
  required: boolean;
}

/** One resolved process of a run (executors.py `plan_step`). */
export interface RunStep {
  argv: string[];
  outputs: RunStepOutput[];
  timeout: number;
  ok_exit_codes: number[];
  env: Record<string, string>;
  container: string;
}

export type RunStatus =
  | "pending"
  | "approved"
  | "running"
  | "paused"
  | "completed"
  | "failed"
  | "cancelled"
  | "interrupted"
  | "discarded";

/** Live progress written while a step runs (live_tools.py `_run_step`); dropped at the end. */
export interface RunLive {
  step: number;
  elapsed: number;
  /** The step's timeout in seconds. */
  limit?: number;
  sizes: Record<string, number>;
  caps?: Record<string, number>;
}

export type OutcomeColour = "green" | "amber" | "red" | "grey";

/** What a run found, kept on the run at publication by the adapter's outcome rule. */
export interface RunOutcome {
  level: OutcomeColour;
  headline: string;
  counts?: Record<string, number>;
}

export interface RunResultBody {
  outcome?: RunOutcome;
  [key: string]: unknown;
}

/** A managed tool run (live_tools.py `LiveTools.prepare` and its later updates). */
export interface ToolRun {
  id: string;
  tool: string;
  action: ToolAction;
  options: Record<string, unknown>;
  node_id: string;
  host: string;
  targets: Target[];
  inputs: Record<string, string>;
  steps: RunStep[];
  argv: string[][];
  outputs: Record<string, { sha256: string; bytes: number }>;
  files: string[];
  status: RunStatus;
  created_at: string;
  started_at: string;
  finished_at: string;
  requested_by: string;
  approved_by: string;
  result: RunResultBody;
  error: string;
  artifact_id: string;
  evidence_id: string;
  /** Set on approval: the run's place in the start queue. */
  queue?: number;
  live?: RunLive;
}

export type NodeStatus = "planned" | "ready" | "disabled" | "unreachable" | "mismatch";

/** One kept health check; a node keeps its last 30, newest last. */
export interface HealthEntry {
  at: string;
  ok: boolean;
  status: string;
  available_tools: string[];
  missing_tools: string[];
  warnings: string[];
}

export const HEALTH_HISTORY = 30;

/** An execution node (execution_nodes.py `ExecutionNode.to_json`). */
export interface ExecutionNode {
  id: string;
  name: string;
  runner_type: string;
  address: string;
  username: string;
  os_label: string;
  working_directory: string;
  allowed_tools: string[];
  available_tools: Record<string, string>;
  missing_tools: string[];
  last_health_check: Record<string, unknown>;
  health_check: string;
  max_runtime_seconds: number;
  status: NodeStatus;
  notes: string;
  port: number;
  identity_file: string;
  known_hosts_file: string;
  data_root: string;
  binaries: Record<string, string>;
  images: string[];
  run_user: string;
  health_history: HealthEntry[];
}

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "executed" | "superseded in 0.7.0";

/** A legacy node-command approval (approvals.py `ApprovalRequest`). */
export interface ApprovalRequest {
  id: string;
  node_id: string;
  command: string;
  requested_by: string;
  policy_decision: string;
  risk_summary: string;
  output_intent: string;
  output_path: string;
  target_asset_id: string;
  status: ApprovalStatus;
  requested_at: string;
  decided_at: string;
  decided_by: string;
  notes: string;
}

export interface AuditEvent {
  action: string;
  actor: string;
  timestamp: string;
  details: Record<string, unknown>;
}

/** A file kept as evidence (artifacts.py `EvidenceArtifact`). */
export interface EvidenceArtifact {
  id: string;
  title: string;
  artifact_type: string;
  path: string;
  sha256: string;
  source: string;
  linked_evidence_ids: string[];
  linked_finding_ids: string[];
  created_at: string;
  notes: string;
}

export interface Evidence {
  id: string;
  title: string;
  source: string;
  content: string;
  created_at: string;
  tags: string[];
}

export type Severity = "Info" | "Low" | "Medium" | "High" | "Critical";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  summary: string;
  impact: string;
  remediation: string;
  evidence_ids: string[];
  status: string;
  reproduction_steps: string[];
  retest_notes: string;
  attack_technique_ids: string[];
  owasp_category_ids: string[];
  cis_control_ids: string[];
  vuln_class?: string;
  asset_ids?: string[];
  poc_exchange_id?: string;
  control_exchange_id?: string;
  poc_marker?: string;
}

export interface FindingRetest {
  id: string;
  finding_id: string;
  verdict: "reproduced" | "fixed" | "inconclusive";
  summary: string;
  evidence: string;
  notes: string;
  method: "replay" | "manual";
  snapshot: Record<string, string>;
  created_at: string;
  requested_by: string;
}

export type CaseEvidenceOutcome = "supported" | "inconclusive" | "contradicted";

export interface CaseEvidenceReview {
  outcome: CaseEvidenceOutcome;
  summary: string;
  evidence_ids: string[];
  reviewer: string;
  reviewed_at: string;
}

export interface CaseEvidenceContext {
  context: string;
  current: boolean;
  evidence: { id: string; title: string }[];
}

export interface FindingCase {
  id: string;
  title: string;
  reason: string;
  member_ids: string[];
  severity: string;
  severity_reason: string;
  report: string;
  version: number;
  report_version: number;
  created_at: string;
  needs_report: boolean;
  evidence_review?: CaseEvidenceReview | null;
}

export interface CaseCandidate {
  finding_id: string;
  title: string;
  severity: string;
  vuln_class: string;
  summary: string;
  score: number;
  tier: "strong" | "weak";
  hit_reasons: string[];
  case_id: string;
}

export interface CaseVerdict {
  finding_id: string;
  other_id: string;
  verdict: "merged" | "independent" | "failed";
  reason: string;
  root_cause_evidence: string;
}

export interface DefectCounts {
  reports: number;
  defects: number;
  cases: number;
}

export interface AgentControls {
  autonomy_mode: "manual" | "suggest" | "plan" | "supervised" | "autonomous";
  require_approval_for_commands: boolean;
  allow_tool_execution: boolean;
  allow_network_actions: boolean;
  frozen: boolean;
  stopped: boolean;
  max_actions_per_run: number;
  allowlist: string[];
  blocklist: string[];
  notes: string;
}

export interface AdminAuthority {
  admin_name: string;
  require_admin_for_approvals: boolean;
  require_admin_for_freeze_resume_stop: boolean;
  require_admin_for_execution: boolean;
  notes: string;
}

export interface RulesOfEngagement {
  environment_profile: "lab" | "internal" | "external" | "production";
  operating_mode: "blue" | "red";
  allowed_assets: string[];
  allowed_techniques: string[];
  forbidden_actions: string[];
  notes: string;
}

export interface GuidedWorkflowState {
  objective: string;
  checkpoints: Record<string, string>;
  focus_phase: string;
  report_markdown: string;
  conversation: unknown[];
  selected_target: string;
  report_evidence_ids: string[];
  redact_report_headers?: boolean;
  evidence_targets: Record<string, string>;
}

export interface Engagement {
  name: string;
  operator: string;
  guided_workflow: GuidedWorkflowState;
  admin_authority: AdminAuthority;
  ai_settings: Record<string, unknown>;
  rules_of_engagement: RulesOfEngagement;
  agent_controls: AgentControls;
  log_server: Record<string, unknown>;
  attack_surface: { assets: Array<Record<string, unknown>> } & Record<string, unknown>;
  execution_nodes: ExecutionNode[];
  execution_runs: unknown[];
  evidence_artifacts: EvidenceArtifact[];
  lab_safety: Record<string, unknown>;
  approval_requests: ApprovalRequest[];
  test_cases: unknown[];
  exploration_threads: unknown[];
  evidence: Evidence[];
  findings: Finding[];
  notification_channels: NotificationChannel[];
  finding_cases?: FindingCase[];
  finding_retests?: FindingRetest[];
  intercept_rules: InterceptRule[];
  intercept_judge: InterceptJudge;
  audit_log: AuditEvent[];
}

export type StageStatus = "done" | "current" | "upcoming";

export interface WorkflowStage {
  id: string;
  label: string;
  status: StageStatus;
}

/** A next step the guide offers: a checkpoint command, or a place in the console to open. */
export interface WorkflowAction {
  label: string;
  command?: string;
  tab?: string;
  editor?: string;
}

/** The guided-workflow snapshot (workflow_ui.py `workflow_snapshot`); only the fields the shell reads are typed tightly. */
export interface WorkflowSnapshot {
  phase: string;
  phase_number: number;
  label: string;
  objective: string;
  question: string;
  paused: boolean;
  missing: string[];
  current_target: string;
  target_choices: string[];
  target_ambiguous: boolean;
  can_go_back: boolean;
  complete: boolean;
  stages: WorkflowStage[];
  actions: WorkflowAction[];
  [key: string]: unknown;
}

export interface CoverageLabel {
  id: string;
  name: string;
}

/** Framework coverage of the findings (report_generator.py `dashboard_coverage`). */
export interface Coverage {
  attack: { tactics: Array<CoverageLabel & { techniques: CoverageLabel[] }>; covered: number; total: number };
  owasp: { categories: CoverageLabel[]; covered: number; total: number };
  cis: { controls: CoverageLabel[]; covered: number; total: number };
}

/** GET /api/engagement (web.py `engagement_payload`). */
export interface EngagementPayload {
  engagement: Engagement;
  case_evidence?: Record<string, CaseEvidenceContext>;
  tools: Tool[];
  task_groups: TaskGroup[];
  /** The target the guide works on now; network fields start with it. */
  working_target: string;
  runbooks: Array<Record<string, unknown>>;
  scenarios: Array<Record<string, unknown>>;
  crypto_checks: Array<Record<string, unknown>>;
  knowledge_graph: Record<string, unknown>;
  attack_paths: Array<Record<string, unknown>>;
  coverage: Coverage;
  tool_runs: ToolRun[];
  /** The setup this console started last; absent from older servers. */
  node_setup?: NodeSetup | null;
  workflow: WorkflowSnapshot;
  report_preview: string;
}

/** GET /api/tool-runs. */
export interface ToolRunsPayload {
  runs: ToolRun[];
}

/** The reply to chat, freeze, resume and stop (web.py `ChatResponse`). */
export interface ChatResponse {
  mode: string;
  summary: string;
  next_steps: string[];
  warnings: string[];
  candidate_commands: string[];
  workflow: Record<string, unknown> | null;
  field_drafts: Record<string, unknown> | null;
}

export interface ControlResult {
  response: ChatResponse;
  engagement: Engagement;
}

/** POST /api/workflow-command. A refused scope entry answers 200 with ok false and the reason. */
export interface WorkflowCommandResult {
  ok?: boolean;
  message?: string;
  workflow?: WorkflowSnapshot;
  engagement?: Engagement;
}

/** POST /api/node-check: the node as now recorded and the check's own result. */
export interface NodeCheckResult {
  node: ExecutionNode;
  result: {
    ok: boolean;
    available_tools: Record<string, string>;
    missing_tools: string[];
    warnings: string[];
    hostname: string;
    identity: string;
  };
}

/** What POST /api/node-host-key answers (web.py): the key to compare and what a setup would do. */
export interface NodeHostKey {
  key: string;
  fingerprint: string;
  /** The command that prints the same fingerprint on the machine itself. */
  compare: string;
  changes: string[];
  name: string;
}

/** The body POST /api/node-setup takes: `id` to update a node, else the machine and the host key a person accepted. */
export type NodeSetupBody =
  | { id: string; password: string }
  | { name: string; address: string; port: number; username: string; host_key: string; password: string };

/** A setup running in the console (node_setup.py `SetupJob`). */
export interface NodeSetup {
  kind: "add" | "update";
  name: string;
  started_at: string;
  state: "running" | "done" | "failed";
  step: number;
  steps: string[];
  detail: string;
  error: string;
  /** Tools the provisioner could not install. */
  failed: string[];
  node_id: string;
  ready: boolean;
  warnings: string[];
  next_step: string;
}

export interface NodeRemoved {
  node: ExecutionNode;
  left: Array<{ what: string; clear: string }>;
}

/** The body POST /api/nodes takes (web.py `NODE_FIELDS` and `id` to edit). */
export interface NodeBody {
  id?: string;
  name: string;
  address: string;
  username: string;
  port: number;
  identity_file: string;
  known_hosts_file?: string;
  host_key?: string;
  working_directory?: string;
  data_root?: string;
  os_label?: string;
  notes?: string;
}

/** One audit event with its 1-based position in the log (web.py `events_after`). */
export type SequencedEvent = AuditEvent & { seq: number };

/** GET /api/events?after=n: events after n, oldest first, at most 200. */
export interface EventsPayload {
  events: SequencedEvent[];
  /** The cursor for the next request. */
  next: number;
  total: number;
}

/** Recorded engagement data returned by GET /api/oversight. */
export interface OversightPayload {
  objective_recorded: boolean;
  approvals: string[];
  runs: { status: string; outcome: string | null }[];
  audit_log: OversightAuditEvent[];
}

export interface OversightAuditEvent {
  seq: number;
  action: string;
  timestamp: string;
  details: { command?: string; kind?: string };
}

export interface OllamaModel {
  name: string;
  parameter_size: string;
  quantization_level: string;
}

/** POST /api/ollama-models (ai.py `discover_ollama_models`). */
export interface OllamaModelsPayload {
  base_url: string;
  models: OllamaModel[];
}

/** Every error the server sends as JSON. */
export interface ErrorBody {
  error: string;
}

/** A finding-notification destination. Credentials are named by environment variable, never stored. */
export interface NotificationChannel {
  name: string;
  kind: "webhook" | "email";
  enabled: boolean;
  min_severity: string;
  include_keywords: string[];
  exclude_keywords: string[];
  on_status_change: boolean;
  allow_local: boolean;
  url: string;
  token_env: string;
  smtp_host: string;
  smtp_port: number;
  smtp_user: string;
  password_env: string;
  mail_from: string;
  mail_to: string[];
  use_tls: boolean;
}

/** An ordered-by-strictness check on a tool run: deny beats ask beats allow. */
export interface InterceptRule {
  name: string;
  action: "allow" | "ask" | "deny";
  match_target: "tool_name" | "tool_input";
  match_type: "string" | "regex";
  pattern: string;
  message: string;
  enabled: boolean;
}

export interface InterceptJudge {
  enabled: boolean;
  fail_action: "ask" | "deny";
  timeout_seconds: number;
  retries: number;
  prompt: string;
}

export interface InterceptDecision {
  action: "allow" | "ask" | "deny" | "none";
  source: string;
  rule: string;
  message: string;
}

export interface AutonomyStatus {
  mode: string;
  active: boolean;
  stopped: boolean;
  frozen: boolean;
  budget: number;
  used: number;
  pending: number;
  require_approval_for_commands: boolean;
  judge_enabled: boolean;
}

export interface AutonomyTick {
  state: "idle" | "working" | "budget" | "stopped" | "frozen";
  approved: string[];
  held: Array<{ id: string; reason: string }>;
  denied: Array<{ id: string; reason: string }>;
  refused: Array<{ id?: string; tool?: string; reason: string }>;
  used: number;
  budget: number;
}

export interface McpToken {
  id: string;
  name: string;
  scope: "read" | "control";
  created_at: string;
  expires_at: string;
  revoked: boolean;
  last_used: string;
}

export interface McpState {
  enabled: boolean;
  allowed_sources: string[];
  tokens: McpToken[];
}

export interface McpAuditEntry {
  at: string;
  token: string;
  tool: string;
  ok: boolean;
  remote: string;
}

export interface NotificationResult {
  channel: string;
  ok: boolean;
  error?: string;
}

/** A recorded HTTP exchange as the list returns it (no bodies). */
export interface TrafficRow {
  id: string;
  ts: number;
  host: string;
  method: string;
  url: string;
  url_template: string;
  status: number;
  content_type: string;
  source: string;
  request_truncated: boolean;
  response_truncated: boolean;
}

/** One recorded exchange with its heads and bodies. */
export interface TrafficExchange extends TrafficRow {
  request_head: string;
  request_body: string;
  response_head: string;
  response_body: string;
}

export interface TrafficPayload {
  exchanges: TrafficRow[];
  total: number;
}

export interface RepeaterBody {
  method: string;
  url: string;
  headers: string;
  body: string;
  insecure: boolean;
}

export interface RepeaterResult {
  exchange_id: string;
  status: number;
  reason: string;
  elapsed_ms: number;
  headers: Array<[string, string]>;
  body: string;
  truncated: boolean;
  content_type: string;
}

export type IdentityVerdict =
  | "not_comparable"
  | "enforced"
  | "session_expired"
  | "shared"
  | "candidate_bola"
  | "inconclusive";

export interface IdentityDiff {
  verdict: IdentityVerdict;
  reason: string;
  endpoint: string;
}

export interface OastToken {
  token: string;
  label: string;
  expires: number;
  ttl_minutes: number;
}

export interface OastInteraction {
  id: number;
  token: string;
  ts: number;
  method: string;
  host: string;
  path: string;
  peer: string;
  user_agent: string;
}

export interface OastPoll {
  interactions: OastInteraction[];
  next_after_id: number;
}
