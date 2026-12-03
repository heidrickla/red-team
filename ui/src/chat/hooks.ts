// React bindings for the chat session and its draft controller.

import { createContext, useCallback, useContext, useEffect, useState, useSyncExternalStore } from "react";

import { DraftController, type DraftControllerOptions, MemoryFieldHost } from "./controller";
import { appChat, type ChatSession } from "./session";

/** The chat session in use; the console's one session unless a test or story provides another. */
export const ChatSessionContext = createContext<ChatSession>(appChat);

/** The session, re-rendering on every exchange, draft and Freeze/Stop change. */
export function useChatSession(): ChatSession {
  const session = useContext(ChatSessionContext);
  useSyncExternalStore(session.subscribe, session.getVersion, session.getVersion);
  return session;
}

/** The session's draft controller, re-rendering on every draft change. */
export function useDrafts() {
  return useChatSession().drafts;
}

/** Whether a field shows the "Chat draft" marker. */
export function useDraftMarker(id: string): boolean {
  return useDrafts().isDraft(id);
}

const noHost = () => () => {};
const zero = () => 0;

export interface DraftFieldBinding {
  value: string;
  // Shows "Chat draft · review before saving" beside the field.
  draft: boolean;
  dirty: boolean;
  // For the field's own onChange: a user edit, protected from later drafts.
  onChange: (value: string) => void;
}

/**
 * Binds a form field to a chat field held by the session's MemoryFieldHost: the form shows `value`
 * and calls `onChange` on user edits. Drafts write the host, never through `onChange`.
 */
export function useDraftField(id: string): DraftFieldBinding {
  const session = useChatSession();
  const host = session.host instanceof MemoryFieldHost ? session.host : null;
  useSyncExternalStore(host ? host.subscribe : noHost, host ? host.getVersion : zero, host ? host.getVersion : zero);
  const onChange = useCallback(
    (value: string) => {
      session.host.write(id, value);
      session.drafts.noteManualEdit(id);
    },
    [session, id],
  );
  return { value: session.host.read(id), draft: session.drafts.isDraft(id), dirty: session.drafts.isDirty(id), onChange };
}

/**
 * A draft controller of a component's own (the host fixed at mount), re-rendering on every draft change.
 * The callbacks follow the latest props, so a new isPaused takes effect after the render that passed it.
 */
export function useDraftController(options: DraftControllerOptions): DraftController {
  const [controller] = useState(() => new DraftController(options));
  const { isPaused, onNotice, onMapped } = options;
  useEffect(() => {
    controller.setCallbacks({ isPaused, onNotice, onMapped });
  }, [controller, isPaused, onNotice, onMapped]);
  useSyncExternalStore(controller.subscribe, controller.getVersion, controller.getVersion);
  return controller;
}
