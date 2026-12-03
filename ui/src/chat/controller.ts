// The chat-to-form draft controller, ported from web.py APP_JS (applyChatFieldDrafts and its helpers).
// A chat reply proposes values; they fill only fields the user has not edited since the message was
// sent, carry a draft marker, and can be undone. Drafts write form values and nothing else: they never
// authorize targets, change controls, start tools, fetch models or save configuration.

import { CHAT_FIELD_IDS, CHAT_FIELDS, type DraftUpdate, type FieldDrafts, fieldLabel, isChatField, TOOL_SELECT } from "./fields";

/** Where drafts are written: the forms that own the chat fields, through whatever holds their values. */
export interface FieldHost {
  read(id: string): string;
  write(id: string, value: string): void;
  // The options of a select field, or null for free text.
  choices(id: string): readonly string[] | null;
}

export type Owner = "" | "chat" | "manual";

export interface FieldState {
  revision: number;
  owner: Owner;
  // The "Chat draft" marker is shown.
  draft: boolean;
  // A settings field holds a value the settings form has not saved.
  dirty: boolean;
}

export interface FieldSnapshot {
  value: string;
  revision: number;
}

/** Taken when a message is sent; a reply may only fill a field still as it was then. */
export interface Snapshot {
  fields: Record<string, FieldSnapshot>;
  autoFill: boolean;
  fillRevision: number;
}

export const STATUS = {
  filled: "Filled draft",
  matches: "Already matches",
  paused: "Paused by Freeze/Stop",
  autoOff: "Automatic filling is off",
  kept: "Kept your newer or manual value",
  tool: "Review the tool selection first",
  unavailable: "Not available under the current tool filter",
} as const;

export const MAPPED_NOTE = "Mapped from your message. Form drafts do not save settings, authorize targets, or run tools.";
export const UNDO_LABEL = "Undo these draft fills";
export const PAUSED_NOTICE = "Draft changes are paused by Freeze/Stop.";

export interface DraftRow {
  field: string;
  label: string;
  value: string;
  source?: string;
  status: string;
  // "Use chat value" was taken (the button is disabled).
  used: boolean;
}

interface UndoRecord {
  id: string;
  value: string;
  owner: Owner;
  dirty: boolean;
  revision: number;
  mappedValue: string;
}

/** One reply's drafts: the review rows, the server's notices and its undo. */
export interface DraftMapping {
  id: number;
  rows: DraftRow[];
  notices: string[];
  undone: boolean;
}

export interface DraftControllerOptions {
  host: FieldHost;
  // Freeze or Stop is in effect; read at every fill, explicit fill and undo.
  isPaused?: () => boolean;
  onNotice?: (text: string) => void;
  // A field changed through a draft or its undo (e.g. the Ollama URL invalidates the model catalog; it never fetches it).
  onMapped?: (id: string, value: string) => void;
}

export function countRows(rows: readonly DraftRow[]): { filled: number; kept: number; matched: number } {
  let filled = 0;
  let kept = 0;
  let matched = 0;
  for (const row of rows) {
    if (row.status === STATUS.filled) filled += 1;
    else if (row.status === STATUS.matches) matched += 1;
    else kept += 1;
  }
  return { filled, kept, matched };
}

export function mappingSummary(mapping: DraftMapping): string {
  const { filled, kept, matched } = countRows(mapping.rows);
  return `${filled} draft fields filled${kept ? ` · ${kept} left for review` : ""}${matched ? ` · ${matched} already match` : ""}`;
}

/** A row the user may still fill on purpose ("Use chat value for ..."). */
export function rowNeedsReview(row: DraftRow): boolean {
  return row.status !== STATUS.filled && row.status !== STATUS.matches;
}

export class DraftController {
  private options: DraftControllerOptions;
  private readonly states = new Map<string, FieldState>();
  private readonly maps = new Map<number, { mapping: DraftMapping; records: UndoRecord[]; updates: Map<string, DraftUpdate>; snapshot: Snapshot }>();
  private readonly listeners = new Set<() => void>();
  private nextId = 1;
  private version = 0;
  private autoFillOn = true;
  private fillRevision = 0;

  constructor(options: DraftControllerOptions) {
    this.options = options;
  }

  /** Replaces the callbacks; the host stays the one given at construction. */
  setCallbacks(callbacks: Omit<DraftControllerOptions, "host">): void {
    this.options = { ...callbacks, host: this.options.host };
  }

  get host(): FieldHost {
    return this.options.host;
  }

  // --- subscription, for useSyncExternalStore ---
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getVersion = (): number => this.version;

  private changed(): void {
    this.version += 1;
    for (const listener of this.listeners) listener();
  }

  // --- field state ---
  private state(id: string): FieldState {
    let state = this.states.get(id);
    if (!state) {
      state = { revision: 0, owner: "", draft: false, dirty: false };
      this.states.set(id, state);
    }
    return state;
  }

  fieldState(id: string): Readonly<FieldState> {
    return { ...this.state(id) };
  }

  isDraft(id: string): boolean {
    return this.states.get(id)?.draft ?? false;
  }

  isDirty(id: string): boolean {
    return this.states.get(id)?.dirty ?? false;
  }

  /** The form calls this on every user edit of a chat field: the field is the user's from now on. */
  noteManualEdit(id: string): void {
    if (!isChatField(id)) return;
    const state = this.state(id);
    state.owner = "manual";
    state.revision += 1;
    state.draft = false;
    this.changed();
  }

  get autoFill(): boolean {
    return this.autoFillOn;
  }

  /** "Fill draft fields from chat". A change while a reply is pending also stops that reply filling. */
  setAutoFill(on: boolean): void {
    if (on === this.autoFillOn) return;
    this.autoFillOn = on;
    this.fillRevision += 1;
    this.changed();
  }

  snapshot(): Snapshot {
    const fields: Record<string, FieldSnapshot> = {};
    for (const id of CHAT_FIELD_IDS) fields[id] = { value: this.host.read(id), revision: this.state(id).revision };
    return { fields, autoFill: this.autoFillOn, fillRevision: this.fillRevision };
  }

  private paused(): boolean {
    return this.options.isPaused?.() ?? false;
  }

  private setMapped(id: string, value: string): void {
    this.host.write(id, value);
    this.options.onMapped?.(id, value);
    if (CHAT_FIELDS.get(id)?.settings) this.state(id).dirty = true;
  }

  private fill(entry: { records: UndoRecord[]; updates: Map<string, DraftUpdate>; snapshot: Snapshot }, item: DraftUpdate, explicit: boolean): string {
    const { field, value } = item;
    const state = this.state(field);
    const before = entry.snapshot.fields[field];
    const current = this.host.read(field);
    const autoFill = entry.snapshot.autoFill && entry.snapshot.fillRevision === this.fillRevision;
    if (this.paused()) return STATUS.paused;
    if (current === value) return STATUS.matches;
    if (!explicit && (!autoFill || !this.autoFillOn)) return STATUS.autoOff;
    if (!explicit && (state.owner === "manual" || !before || state.revision !== before.revision || current !== before.value)) {
      return STATUS.kept;
    }
    const selectedTool = entry.updates.get(TOOL_SELECT)?.value;
    if (selectedTool && CHAT_FIELDS.get(field)?.toolInput && this.host.read(TOOL_SELECT) !== selectedTool) return STATUS.tool;
    const choices = this.host.choices(field);
    if (choices && !choices.includes(value)) return STATUS.unavailable;
    const record = { id: field, value: current, owner: state.owner, dirty: state.dirty };
    this.setMapped(field, value);
    state.owner = "chat";
    state.revision += 1;
    state.draft = true;
    entry.records.push({ ...record, revision: state.revision, mappedValue: value });
    return STATUS.filled;
  }

  /** Applies one reply's drafts against the snapshot taken when its message was sent. */
  apply(drafts: FieldDrafts | null, snapshot: Snapshot): DraftMapping | null {
    if (!drafts || (!drafts.updates.length && !drafts.notices.length)) return null;
    const updates = new Map<string, DraftUpdate>();
    for (const item of drafts.updates) {
      if (isChatField(item.field) && typeof item.value === "string" && item.value.length <= 2000) updates.set(item.field, item);
    }
    const entry = { records: [] as UndoRecord[], updates, snapshot, mapping: { id: this.nextId++, rows: [] as DraftRow[], notices: [...drafts.notices], undone: false } };
    for (const id of CHAT_FIELD_IDS) {
      const item = updates.get(id);
      if (!item) continue;
      const row: DraftRow = { field: id, label: fieldLabel(id), value: item.value, status: this.fill(entry, item, false), used: false };
      if (item.source !== undefined) row.source = item.source;
      entry.mapping.rows.push(row);
    }
    this.maps.set(entry.mapping.id, entry);
    this.changed();
    return entry.mapping;
  }

  mapping(id: number): DraftMapping | undefined {
    return this.maps.get(id)?.mapping;
  }

  /** "Use chat value for <field>": fills a protected field on purpose; Freeze and Stop still refuse it. */
  useChatValue(mappingId: number, field: string): string | null {
    const entry = this.maps.get(mappingId);
    const item = entry?.updates.get(field);
    if (!entry || !item) return null;
    const outcome = this.fill(entry, item, true);
    if (outcome !== STATUS.filled && outcome !== STATUS.matches) {
      this.options.onNotice?.(outcome);
      return outcome;
    }
    entry.mapping = {
      ...entry.mapping,
      rows: entry.mapping.rows.map((row) => (row.field === field ? { ...row, status: outcome, used: true } : row)),
    };
    this.changed();
    return outcome;
  }

  /** Restores each field this reply filled, unless it changed since; returns how many were restored, or null when paused. */
  undo(mappingId: number): number | null {
    const entry = this.maps.get(mappingId);
    if (!entry || entry.mapping.undone) return null;
    if (this.paused()) {
      this.options.onNotice?.(PAUSED_NOTICE);
      return null;
    }
    let restored = 0;
    for (const record of [...entry.records].reverse()) {
      const state = this.state(record.id);
      if (state.revision !== record.revision || this.host.read(record.id) !== record.mappedValue) continue;
      this.setMapped(record.id, record.value);
      state.owner = record.owner;
      state.revision += 1;
      state.dirty = record.dirty;
      state.draft = record.owner === "chat";
      restored += 1;
    }
    entry.mapping = { ...entry.mapping, undone: true };
    this.changed();
    this.options.onNotice?.(`Undid ${restored} draft fills. Later edits and saved values were kept.`);
    return restored;
  }

  /** The values of fields drafts or edits own, taken before a re-render from a poll. */
  snapshotMappedDrafts(): Array<[string, FieldSnapshot]> {
    return Object.entries(this.snapshot().fields).filter(([id]) => this.state(id).owner !== "");
  }

  /** Puts them back after the re-render; a select value the current options lack is left out. */
  restoreMappedDrafts(drafts: ReadonlyArray<readonly [string, FieldSnapshot]>): void {
    for (const [id, draft] of drafts) {
      const choices = this.host.choices(id);
      if (choices && !choices.includes(draft.value)) continue;
      this.host.write(id, draft.value);
    }
    this.changed();
  }

  /** Taken when a form submits a chat field: what clearSubmittedDraft compares against. */
  submitToken(id: string): { id: string; value: string; revision: number } {
    return { id, value: this.host.read(id).trim(), revision: this.state(id).revision };
  }

  /** After a successful save: empties the field and drops its marker, unless the user typed since the submit. */
  clearSubmittedDraft(id: string, value: string, revision: number): boolean {
    const state = this.state(id);
    if (this.host.read(id).trim() !== value || state.revision !== revision) return false;
    this.host.write(id, "");
    state.owner = "";
    state.revision += 1;
    state.dirty = false;
    state.draft = false;
    this.changed();
    return true;
  }
}

/** A FieldHost that holds the values itself; forms read and edit through it (see useDraftField). */
export class MemoryFieldHost implements FieldHost {
  private readonly values = new Map<string, string>();
  private readonly options = new Map<string, readonly string[] | null>();
  private readonly listeners = new Set<() => void>();
  private version = 0;

  read(id: string): string {
    return this.values.get(id) ?? "";
  }

  write(id: string, value: string): void {
    if (!isChatField(id)) return;
    this.values.set(id, value);
    this.version += 1;
    for (const listener of this.listeners) listener();
  }

  choices(id: string): readonly string[] | null {
    return this.options.get(id) ?? null;
  }

  /** A select field's current options; null makes it free text. */
  setChoices(id: string, choices: readonly string[] | null): void {
    this.options.set(id, choices);
  }

  has(id: string): boolean {
    return this.values.has(id);
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getVersion = (): number => this.version;
}
