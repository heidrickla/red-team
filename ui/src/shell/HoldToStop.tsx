import { motion } from "motion/react";
import { type KeyboardEvent, useCallback, useEffect, useRef, useState } from "react";

import { cn } from "@/lib/utils";

export const HOLD_MS = 1_500;
// How long the confirm step waits before it falls back to the hold.
const ARMED_MS = 6_000;
const HINT_MS = 2_000;

export interface HoldToStopProps {
  onConfirm: () => void;
  label?: string;
  confirmLabel?: string;
  holdMs?: number;
  disabled?: boolean;
  className?: string;
}

type Phase = "idle" | "holding" | "armed";

/**
 * Stop needs a 1.5 s press and then one confirming click: a short press only shows how to use it,
 * so a stray click can never end the engagement.
 */
export function HoldToStop({
  onConfirm,
  label = "Hold to stop",
  confirmLabel = "Confirm stop",
  holdMs = HOLD_MS,
  disabled = false,
  className,
}: HoldToStopProps) {
  const [phase, setPhase] = useState<Phase>("idle");
  const [hint, setHint] = useState(false);
  const holdTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const resetTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const clearTimers = useCallback(() => {
    clearTimeout(holdTimer.current);
    clearTimeout(resetTimer.current);
  }, []);

  useEffect(() => clearTimers, [clearTimers]);

  const begin = useCallback(() => {
    if (disabled || phase !== "idle") {
      return;
    }
    clearTimers();
    setHint(false);
    setPhase("holding");
    holdTimer.current = setTimeout(() => {
      setPhase("armed");
      resetTimer.current = setTimeout(() => setPhase("idle"), ARMED_MS);
    }, holdMs);
  }, [clearTimers, disabled, holdMs, phase]);

  const release = useCallback(() => {
    if (phase !== "holding") {
      return;
    }
    clearTimers();
    setPhase("idle");
    setHint(true);
    resetTimer.current = setTimeout(() => setHint(false), HINT_MS);
  }, [clearTimers, phase]);

  const onKeyDown = (event: KeyboardEvent) => {
    if ((event.key === " " || event.key === "Enter") && !event.repeat) {
      event.preventDefault();
      begin();
    }
  };
  const onKeyUp = (event: KeyboardEvent) => {
    if (event.key === " " || event.key === "Enter") {
      release();
    }
  };

  if (phase === "armed") {
    return (
      <span className={cn("inline-flex items-center gap-1", className)}>
        <button
          type="button"
          autoFocus
          onClick={() => {
            clearTimers();
            setPhase("idle");
            onConfirm();
          }}
          className="h-7 rounded-full tracking-[.06em] bg-serious px-3 text-[12.5px] font-semibold text-primary-foreground"
        >
          {confirmLabel}
        </button>
        <button
          type="button"
          onClick={() => {
            clearTimers();
            setPhase("idle");
          }}
          className="h-7 rounded-full tracking-[.06em] px-2.5 text-[12.5px] text-muted-foreground hover:text-foreground"
        >
          Cancel
        </button>
      </span>
    );
  }

  return (
    <button
      type="button"
      disabled={disabled}
      aria-describedby={hint ? "hold-to-stop-hint" : undefined}
      onPointerDown={(event) => {
        if (event.button === 0) {
          begin();
        }
      }}
      onPointerUp={release}
      onPointerLeave={release}
      onPointerCancel={release}
      onKeyDown={onKeyDown}
      onKeyUp={onKeyUp}
      onBlur={release}
      className={cn(
        "relative h-7 overflow-hidden rounded-full bg-serious/14 px-3 text-[12.5px] font-semibold text-serious ring-1 ring-inset ring-serious/30 select-none disabled:opacity-45",
        className,
      )}
    >
      {phase === "holding" ? (
        <motion.span
          aria-hidden="true"
          className="absolute inset-y-0 left-0 bg-serious/30"
          initial={{ width: "0%" }}
          animate={{ width: "100%" }}
          transition={{ duration: holdMs / 1000, ease: "linear" }}
        />
      ) : null}
      <span className="relative">{hint ? `Hold ${holdMs / 1000} s` : label}</span>
      {hint ? (
        <span id="hold-to-stop-hint" role="status" className="sr-only">
          Press and hold for {holdMs / 1000} seconds to stop.
        </span>
      ) : null}
    </button>
  );
}
