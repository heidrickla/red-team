// Small presentational pieces of the Tasks screen, styled from the design tokens only.
import type { ButtonHTMLAttributes } from "react";

import type { OutcomeLevel } from "./types";
import { cn } from "@/lib/utils";
import { formatElapsed } from "@/shell/derive";

import type { Readiness, RowResult, RowState } from "./model";

type Variant = "primary" | "raised" | "ghost";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-primary font-semibold text-primary-foreground hover:bg-primary/90",
  raised: "bg-raised text-foreground hover:bg-raised-hover",
  ghost: "text-muted-foreground hover:bg-raised hover:text-foreground",
};

export function Btn({
  variant = "raised",
  className,
  type = "button",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      className={cn(
        "inline-flex h-7 items-center justify-center gap-1.5 whitespace-nowrap rounded-button px-2.5 text-[12.5px] font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-45",
        VARIANTS[variant],
        className,
      )}
      type={type}
      {...props}
    />
  );
}

const LEVEL_PILL: Record<OutcomeLevel, string> = {
  serious: "bg-serious/12 text-serious",
  attention: "bg-warn/10 text-warn",
  unavailable: "bg-warn/10 text-warn",
  ok: "bg-ok/10 text-ok",
  info: "bg-transparent text-muted-foreground ring-1 ring-inset ring-border",
};

export function Dot({ className }: { className: string }) {
  return <i aria-hidden className={cn("inline-block size-2 flex-none rounded-full", className)} />;
}

export function ResultPill({ result }: { result?: RowResult }) {
  if (!result) {
    return <span className="text-[12.5px] text-subtle/70">none yet</span>;
  }
  return (
    <span
      className={cn("inline-flex h-[22px] max-w-full items-center gap-1.5 rounded-full px-2.5 text-[12px] font-medium", LEVEL_PILL[result.level])}
      data-level={result.level}
      title={result.headline}
    >
      {result.level === "info" ? null : <i aria-hidden className="inline-block size-[7px] flex-none rounded-full bg-current" />}
      <span className="truncate">{result.headline}</span>
    </span>
  );
}

export function HostCell({ readiness }: { readiness?: Readiness }) {
  if (!readiness) {
    return null;
  }
  const { state, label, reason } = readiness;
  if (state === "console-only" || state === "unavailable") {
    return (
      <span className="text-[12px] text-subtle/70" data-readiness={state} title={reason}>
        {label}
      </span>
    );
  }
  const good = state === "ready" || state === "import";
  return (
    <span
      className={cn("inline-flex max-w-full items-center gap-[5px] text-[12px]", good ? "text-muted-foreground" : "text-subtle")}
      data-readiness={state}
      title={reason}
    >
      <i
        aria-hidden
        className={cn("inline-block size-[7px] flex-none rounded-full", good ? "bg-ok" : "ring-[1.5px] ring-inset ring-subtle")}
      />
      <span className="truncate">{label}</span>
    </span>
  );
}

export function StateCell({ state }: { state: RowState }) {
  switch (state.kind) {
    case "running": {
      const elapsed = state.elapsed ?? 0;
      const share = state.limit ? Math.min(100, Math.round((elapsed / state.limit) * 100)) : 0;
      return (
        <span className="flex items-center gap-2 text-[12.5px] text-foreground" title={state.limit ? `Limit ${formatElapsed(state.limit)}` : "Running"}>
          <span className="tabular-nums">{formatElapsed(elapsed)}</span>
          <span className="h-[5px] w-[70px] overflow-hidden rounded-full bg-raised" aria-hidden>
            <i className="block h-full rounded-full bg-primary" style={{ width: `${share}%` }} />
          </span>
        </span>
      );
    }
    case "awaiting":
      return (
        <span className="inline-flex h-[22px] items-center rounded-full bg-primary px-2.5 text-[12px] font-medium text-primary-foreground">
          {state.label}
        </span>
      );
    case "could-not-run":
    case "stale":
      return <span className="text-[12.5px] text-warn">{state.label}</span>;
    case "done":
    case "queued":
    case "paused":
      return <span className="text-[12.5px] text-muted-foreground">{state.label}</span>;
    case "ready":
      return <span className="text-[12.5px] text-foreground">{state.label}</span>;
    default:
      return <span className="text-[12.5px] text-subtle">{state.label}</span>;
  }
}
