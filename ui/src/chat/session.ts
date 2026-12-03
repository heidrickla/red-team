// The chat's state outside React: the exchanges, the draft controller and the engagement's Freeze/Stop
// state. It outlives the drawer's content, which unmounts when the drawer closes.

import { sendChat } from "@/api/client";
import type { AgentControls, ChatResponse, Engagement } from "@/api/types";

import { DraftController, type FieldHost, MemoryFieldHost } from "./controller";
import { parseFieldDrafts } from "./fields";

export interface Exchange {
  id: number;
  message: string;
  response?: ChatResponse;
  error?: string;
  // The draft mapping this reply produced, if any.
  mappingId?: number;
}

export type SendChat = (message: string) => Promise<{ response: ChatResponse; engagement: Engagement }>;
export type Controls = Pick<AgentControls, "frozen" | "stopped">;

export interface ChatSessionOptions {
  host?: FieldHost;
  onMapped?: (id: string, value: string) => void;
}

export class ChatSession {
  readonly drafts: DraftController;
  readonly host: FieldHost;
  private list: Exchange[] = [];
  private controls: Controls = { frozen: false, stopped: false };
  private sending = false;
  private lastNotice = "";
  private nextId = 1;
  private version = 0;
  private readonly listeners = new Set<() => void>();

  constructor(options: ChatSessionOptions = {}) {
    this.host = options.host ?? new MemoryFieldHost();
    this.drafts = new DraftController({
      host: this.host,
      isPaused: () => this.controls.frozen || this.controls.stopped,
      onNotice: (text) => {
        this.lastNotice = text;
        this.changed();
      },
      onMapped: options.onMapped,
    });
    // A draft change re-renders whoever watches the chat (the review cards read the controller).
    this.drafts.subscribe(() => this.changed());
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getVersion = (): number => this.version;

  private changed(): void {
    this.version += 1;
    for (const listener of this.listeners) listener();
  }

  get exchanges(): readonly Exchange[] {
    return this.list;
  }

  get busy(): boolean {
    return this.sending;
  }

  get notice(): string {
    return this.lastNotice;
  }

  get paused(): boolean {
    return this.controls.frozen || this.controls.stopped;
  }

  /** The engagement's Freeze/Stop state, from the shell's poll or the latest reply. */
  setControls(controls: Controls | undefined): void {
    if (!controls) return;
    if (controls.frozen === this.controls.frozen && controls.stopped === this.controls.stopped) return;
    this.controls = { frozen: controls.frozen, stopped: controls.stopped };
    this.changed();
  }

  private patch(id: number, change: Partial<Exchange>): void {
    this.list = this.list.map((item) => (item.id === id ? { ...item, ...change } : item));
    this.changed();
  }

  /**
   * Sends the message as typed; slash commands go to the server unchanged, and a retired command's
   * one-line answer comes back as the reply's summary. Returns the reply, or null on failure.
   */
  async send(message: string, send: SendChat = sendChat): Promise<ChatResponse | null> {
    const cleaned = message.trim();
    if (!cleaned || this.sending) return null;
    // Taken before the request, so edits made while the reply is pending are protected.
    const snapshot = this.drafts.snapshot();
    const id = this.nextId++;
    this.sending = true;
    this.list = [...this.list, { id, message: cleaned }];
    this.changed();
    try {
      const { response, engagement } = await send(cleaned);
      this.setControls(engagement?.agent_controls);
      const mapping = this.drafts.apply(parseFieldDrafts(response.field_drafts), snapshot);
      this.patch(id, mapping ? { response, mappingId: mapping.id } : { response });
      return response;
    } catch (error) {
      this.patch(id, { error: error instanceof Error ? error.message : String(error) });
      return null;
    } finally {
      this.sending = false;
      this.changed();
    }
  }

  dismissNotice(): void {
    if (!this.lastNotice) return;
    this.lastNotice = "";
    this.changed();
  }
}

/** The console's one chat session; screens bind their chat fields to its host (useDraftField). */
export const appChat = new ChatSession();
