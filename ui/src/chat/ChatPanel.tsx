// Goblin's body for the shell's chat drawer: the exchanges with reply cards and draft reviews, and the
// v0 composer with the "Fill draft fields from chat" option.

import { ArrowUpIcon } from "lucide-react";
import { motion } from "motion/react";
import { type KeyboardEvent, useContext, useEffect, useState } from "react";

import { Textarea } from "@/components/vendor/v0-ai-chat/textarea";
import { useAutoResizeTextarea } from "@/components/vendor/v0-ai-chat/use-auto-resize-textarea";
import { cn } from "@/lib/utils";
import { ShellContext } from "@/shell/context";

import { DraftReview } from "./DraftReview";
import { useChatSession } from "./hooks";
import { ResponseCard } from "./ResponseCard";
import type { Controls, SendChat } from "./session";

export interface ChatPanelProps {
  /** Called after each reply, so the shell reloads what the chat may have changed. */
  onReply?: () => void;
  /** Freeze/Stop state; read from the shell's engagement when left out. */
  controls?: Controls;
  /** Opens the form holding a drafted field. */
  onReviewField?: (id: string) => void;
  /** The request; sendChat unless a test replaces it. */
  send?: SendChat;
}

export function ChatPanel({ onReply, controls, onReviewField, send }: ChatPanelProps) {
  const session = useChatSession();
  const shell = useContext(ShellContext);
  const current = controls ?? shell?.engagement.data?.engagement.agent_controls;
  const [value, setValue] = useState("");
  const { textareaRef, adjustHeight } = useAutoResizeTextarea({ minHeight: 60, maxHeight: 200 });
  const frozen = current?.frozen;
  const stopped = current?.stopped;

  useEffect(() => {
    if (frozen !== undefined && stopped !== undefined) session.setControls({ frozen, stopped });
  }, [session, frozen, stopped]);

  const submit = async () => {
    const message = value.trim();
    if (!message || session.busy) return;
    setValue("");
    adjustHeight(true);
    const response = await session.send(message, send);
    // A failed send gives the message back, unless the user has started another.
    if (!response) setValue((typed) => typed || message);
    else onReply?.();
    textareaRef.current?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void submit();
    }
  };

  return (
    <>
      <ol className="flex-1 space-y-3 overflow-y-auto p-4" aria-label="Chat" aria-live="polite">
        {session.exchanges.length === 0 ? (
          <li className="text-[12.5px] text-subtle">Ask what to do next, or describe what you want to test.</li>
        ) : null}
        {session.exchanges.map((item) => (
          <motion.li
            key={item.id}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.2, ease: [0.23, 1, 0.32, 1] }}
            className="space-y-2"
          >
            <p className="ml-8 whitespace-pre-line rounded-card bg-raised px-3 py-2 text-[13px]">{item.message}</p>
            {item.response ? (
              <ResponseCard response={item.response} />
            ) : item.error ? (
              <p role="alert" className="mr-8 rounded-card border border-serious/30 bg-serious/10 px-3 py-2 text-[13px] text-serious">
                {item.error}
              </p>
            ) : (
              <p className="mr-8 text-[12.5px] text-subtle">Waiting for the guide</p>
            )}
            {item.mappingId !== undefined ? (
              <DraftReview drafts={session.drafts} mappingId={item.mappingId} onReviewField={onReviewField} />
            ) : null}
          </motion.li>
        ))}
      </ol>
      {session.notice ? (
        <div role="status" className="mx-3 mb-2 flex items-start gap-2 rounded-card border border-border bg-raised px-3 py-2 text-[12.5px]">
          <p className="flex-1">{session.notice}</p>
          <button type="button" className="bare text-subtle hover:text-foreground" onClick={() => session.dismissNotice()}>
            Dismiss
          </button>
        </div>
      ) : null}
      <div className="border-t border-border p-3">
        <label className="mb-2 flex items-center gap-2 text-[12px] text-muted-foreground">
          <input
            type="checkbox"
            checked={session.drafts.autoFill}
            onChange={(event) => session.drafts.setAutoFill(event.target.checked)}
          />
          Fill draft fields from chat
        </label>
        <div className="relative rounded-xl border border-input bg-sunken focus-within:border-primary">
          <Textarea
            ref={textareaRef}
            value={value}
            aria-label="Message Goblin"
            onChange={(event) => {
              setValue(event.target.value);
              adjustHeight();
            }}
            onKeyDown={onKeyDown}
            placeholder="Ask Goblin, or type a slash command"
            className="min-h-[60px] w-full resize-none overflow-hidden border-none bg-transparent px-4 py-3 text-sm text-foreground placeholder:text-sm placeholder:text-subtle focus:outline-none focus-visible:ring-0 focus-visible:ring-offset-0"
          />
          <div className="flex items-center justify-between p-3 pt-0">
            <span className="text-[11.5px] text-subtle">Enter to send · Shift+Enter for a new line</span>
            <button
              type="button"
              onClick={() => void submit()}
              disabled={!value.trim() || session.busy}
              className={cn(
                "flex items-center gap-1 rounded-lg border border-input px-1.5 py-1.5 text-sm transition-colors hover:border-primary",
                value.trim() ? "bg-primary text-primary-foreground" : "text-subtle",
              )}
            >
              <ArrowUpIcon aria-hidden="true" className="size-4" />
              <span className="sr-only">{session.busy ? "Sending" : "Send"}</span>
            </button>
          </div>
        </div>
      </div>
    </>
  );
}
