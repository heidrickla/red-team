import type { ReactNode } from "react";

import type { RunStatus } from "@/api/types";
import { cn } from "@/lib/utils";
import { type ResultLevel, type RunResult, STATE_LABELS } from "@/screens/runs/format";

export function Card({ title, aside, children, className }: { title: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cn("card rounded-card border border-border bg-card p-4", className)}>
      <div className="mb-3 flex items-baseline gap-2">
        <h2 className="card-title">
            <i aria-hidden="true" />{title}</h2>
        {aside ? <div className="ml-auto text-[12px] text-muted-foreground">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}

const LEVEL_TEXT: Record<ResultLevel, string> = {
  ok: "text-ok",
  warn: "text-warn",
  serious: "text-serious",
  info: "text-muted-foreground",
};
const LEVEL_DOT: Record<ResultLevel, string> = { ok: "bg-ok", warn: "bg-warn", serious: "bg-serious", info: "bg-subtle" };

export function ResultPill({ result }: { result: RunResult | undefined }) {
  if (!result) {
    return <span className="text-subtle">Pending</span>;
  }
  return (
    <span className={cn("inline-flex max-w-full items-center gap-1.5", LEVEL_TEXT[result.level])} data-level={result.level}>
      <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", LEVEL_DOT[result.level])} />
      <span className="truncate">{result.headline}</span>
    </span>
  );
}

export function StatePill({ status }: { status: RunStatus }) {
  const live = status === "running" || status === "paused";
  return (
    <span
      data-status={status}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[12px] font-medium ring-1 ring-inset",
        live ? "bg-raised text-foreground ring-primary/40" : "bg-raised/60 text-muted-foreground ring-border",
      )}
    >
      <span aria-hidden="true" className={cn("size-1.5 rounded-full", live ? "bg-primary" : "bg-subtle")} />
      {STATE_LABELS[status]}
    </span>
  );
}

export function Meter({ value, max, label }: { value: number; max: number | undefined; label: string }) {
  const percent = max && max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={max ?? undefined}
      aria-valuenow={value}
      className="h-1.5 overflow-hidden rounded-full bg-raised"
    >
      <div className={cn("h-full rounded-full", percent > 80 ? "bg-warn" : "bg-ok")} style={{ width: `${Math.max(percent, value > 0 ? 0.6 : 0)}%` }} />
    </div>
  );
}
