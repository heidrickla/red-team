import { motion } from "motion/react";
import { useEffect, useState } from "react";

import type { EngagementPayload } from "@/api/types";
import { cn } from "@/lib/utils";
import {
  currentRun,
  engagementState,
  formatBytes,
  formatElapsed,
  runElapsed,
  runOutputBytes,
} from "@/shell/derive";
import { HoldToStop } from "@/shell/HoldToStop";

// The status island's reshape spring (vendor/status-island MORPH).
const MORPH = { type: "spring", duration: 0.45, bounce: 0.18 } as const;

const LABELS = { active: "Active", frozen: "Frozen", stopped: "Stopped" } as const;

function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) {
      return;
    }
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}

export interface EngagementIslandProps {
  payload: EngagementPayload;
  onFreeze: () => void;
  onResume: () => void;
  onStop: () => void;
  busy?: boolean;
}

/** The engagement's state on every screen, with its two global controls. */
export function EngagementIsland({ payload, onFreeze, onResume, onStop, busy = false }: EngagementIslandProps) {
  const state = engagementState(payload);
  const run = state === "stopped" ? undefined : currentRun(payload.tool_runs);
  const now = useNow(run?.status === "running" && !run.live);
  const bytes = run ? runOutputBytes(run) : undefined;

  return (
    <motion.div
      layout
      transition={MORPH}
      role="status"
      aria-label="Engagement state"
      data-state={state}
      className="ml-auto flex h-[38px] items-center gap-2.5 rounded-full bg-raised pr-[5px] pl-3.5 text-[13px] whitespace-nowrap shadow-[0_0_0_1px_var(--line2)] max-sm:h-auto max-sm:max-w-full max-sm:flex-wrap max-sm:rounded-card max-sm:py-1.5 max-sm:whitespace-normal"
    >
      <span
        aria-hidden="true"
        className={cn(
          "size-2 rounded-full",
          state === "active" && "bg-ok shadow-[0_0_8px_var(--ok)]",
          state === "frozen" && "bg-warn shadow-[0_0_8px_var(--warn)]",
          state === "stopped" && "bg-serious shadow-[0_0_8px_var(--bad)]",
        )}
      />
      <span className="font-semibold">{LABELS[state]}</span>
      <span aria-hidden="true" className="h-[18px] w-px bg-border" />
      {state === "stopped" ? (
        <span className="text-subtle" title="Stop is terminal for every action in this engagement.">
          No action can run; reading, export and the report still work
        </span>
      ) : run ? (
        <>
          <span className="text-subtle tabular-nums">
            {run.tool} on {run.host || "console host"}
            {run.status === "paused" ? ", paused" : ""}
          </span>
          <span className="text-subtle tabular-nums" data-testid="island-elapsed">
            {formatElapsed(runElapsed(run, now))}
          </span>
          {bytes !== undefined ? <span className="text-subtle tabular-nums">{formatBytes(bytes)}</span> : null}
        </>
      ) : (
        <span className="text-subtle">{state === "frozen" ? "Agent actions paused" : "No run in progress"}</span>
      )}
      {state !== "stopped" ? (
        <>
          <span aria-hidden="true" className="h-[18px] w-px bg-border" />
          {state === "frozen" ? (
            <button
              type="button"
              disabled={busy}
              onClick={onResume}
              className="h-7 rounded-full tracking-[.06em] bg-primary px-3 text-[12.5px] font-semibold text-primary-foreground disabled:opacity-45"
            >
              Resume
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={onFreeze}
              className="h-7 rounded-full tracking-[.06em] bg-raised px-3 text-[12.5px] font-semibold hover:bg-raised-hover disabled:opacity-45"
            >
              Freeze
            </button>
          )}
          <HoldToStop onConfirm={onStop} disabled={busy} />
        </>
      ) : null}
    </motion.div>
  );
}
