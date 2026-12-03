// The closed set of form fields a chat reply may draft (chat_fields.py FIELD_IDS: the forms' own field names), and the
// parser for the `field_drafts` a chat response carries. Field ids come from this schema only,
// never from the reply, so an unknown or prototype key cannot reach a form.

export interface DraftFieldSpec {
  label: string;
  // A settings field: a draft marks the unsaved settings form dirty.
  settings?: boolean;
  // Depends on the selected tool: refused while the tool selection differs from the drafted one.
  toolInput?: boolean;
}

export const CHAT_FIELDS: ReadonlyMap<string, DraftFieldSpec> = new Map<string, DraftFieldSpec>([
  ["tool", { label: "Tool" }],
  ["scope.target", { label: "Target IP" }],
  ["scope.objective", { label: "Objective" }],
  ["target", { label: "Tool target", toolInput: true }],
  ["ports", { label: "TCP ports", toolInput: true }],
  ["port", { label: "TLS port", toolInput: true }],
  ["path", { label: "Local input path", toolInput: true }],
  ["ollama.url", { label: "Ollama URL", settings: true }],
  ["ollama.name", { label: "Ollama name", settings: true }],
  ["logging.url", { label: "Log server URL", settings: true }],
  ["evidence", { label: "Evidence draft" }],
  ["finding", { label: "Finding draft" }],
]);

export const CHAT_FIELD_IDS: readonly string[] = [...CHAT_FIELDS.keys()];
export const TOOL_SELECT = "tool";
export const MAX_DRAFT_LENGTH = 2000;

export function isChatField(id: unknown): id is string {
  return typeof id === "string" && CHAT_FIELDS.has(id);
}

export function fieldLabel(id: string): string {
  return CHAT_FIELDS.get(id)?.label ?? id;
}

export interface DraftUpdate {
  field: string;
  value: string;
  source?: string;
}

export interface FieldDrafts {
  updates: DraftUpdate[];
  notices: string[];
}

/** Reads `field_drafts` from a chat response; keeps only known fields with string values of at most 2000 characters. */
export function parseFieldDrafts(raw: unknown): FieldDrafts | null {
  if (!raw || typeof raw !== "object") return null;
  const body = raw as { updates?: unknown; notices?: unknown };
  const updates: DraftUpdate[] = [];
  for (const item of Array.isArray(body.updates) ? body.updates : []) {
    if (!item || typeof item !== "object") continue;
    const { field, value, source } = item as Record<string, unknown>;
    if (!isChatField(field) || typeof value !== "string" || value.length > MAX_DRAFT_LENGTH) continue;
    updates.push(typeof source === "string" ? { field, value, source } : { field, value });
  }
  const notices = (Array.isArray(body.notices) ? body.notices : []).filter((n): n is string => typeof n === "string");
  if (!updates.length && !notices.length) return null;
  return { updates, notices };
}
