// Components the Approvals, Evidence, Findings and Report screens share (F8).
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";
import { remediationGroup, statusMeaning } from "@/screens/findings/status";

export function SeverityBadge({ severity }: { severity: string }) {
  const tone =
    severity === "Critical" || severity === "High"
      ? "border-serious/40 bg-serious/10 text-serious"
      : severity === "Medium"
        ? "border-warn/40 bg-warn/10 text-warn"
        : "border-border bg-raised text-muted-foreground";
  return (
    <span className={cn("inline-flex items-center rounded-full border px-2 py-px text-[12px] font-medium", tone)}>{severity}</span>
  );
}

export type Tone = "neutral" | "info" | "ok" | "warn" | "serious";

export function Pill({ children, tone = "neutral", title }: { children: ReactNode; tone?: Tone; title?: string }) {
  const classes = {
    neutral: "border-border bg-raised text-muted-foreground",
    info: "border-primary/40 bg-primary/10 text-primary",
    ok: "border-ok/40 bg-ok/10 text-ok",
    warn: "border-warn/40 bg-warn/10 text-warn",
    serious: "border-serious/40 bg-serious/10 text-serious",
  }[tone];
  return (
    <span title={title} className={cn("inline-flex shrink-0 items-center rounded-full border px-2 py-px text-[12px] whitespace-nowrap", classes)}>
      {children}
    </span>
  );
}

const GROUP_TONE = { open: "warn", fixed: "info", resolved: "ok" } as const;

/** A finding's recorded status as its own word; the tone repeats its remediation group, which the screen also names in text. */
export function StatusPill({ status }: { status: string }) {
  return (
    <Pill tone={GROUP_TONE[remediationGroup(status)]} title={statusMeaning(status)}>
      {status || "No status"}
    </Pill>
  );
}

/** The small label above a value, in the theme's key-value style (mono, upper case, spaced). */
export function FieldLabel({ children, as: Tag = "dt", className }: { children: ReactNode; as?: "dt" | "h3" | "h4" | "span" | "p"; className?: string }) {
  return <Tag className={cn("font-mono text-[11px] font-semibold tracking-[.12em] text-subtle uppercase", className)}>{children}</Tag>;
}

export function ScreenHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 id="screen-title" className="text-[20px] font-semibold">
          {title}
        </h1>
        {subtitle ? <p className="mt-0.5 text-muted-foreground">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Card({ className, children, ...rest }: { className?: string; children: ReactNode } & React.ComponentProps<"section">) {
  return (
    <section className={cn("card rounded-card border border-border bg-card p-4", className)} {...rest}>
      {children}
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-card border border-dashed border-border p-6 text-center text-[13px] text-muted-foreground">{children}</div>;
}

const BUTTON = "inline-flex h-8 items-center justify-center gap-1.5 rounded-button px-3 text-[13px] font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50";

/** The one white primary button of a view. */
export function PrimaryButton({ className, ...props }: React.ComponentProps<"button">) {
  return <button type="button" className={cn(BUTTON, "bg-primary text-primary-foreground hover:bg-primary/90", className)} {...props} />;
}

export function GhostButton({ className, ...props }: React.ComponentProps<"button">) {
  return (
    <button type="button" className={cn(BUTTON, "border border-border text-foreground hover:bg-raised", className)} {...props} />
  );
}
