// Pieces the Scope, Nodes, Audit log, Library and Settings screens share.
import type { ReactNode } from "react";

import { Button } from "@/libs/origin/ui/button";
import { cn } from "@/lib/utils";

export function Page({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby="screen-title" className="flex flex-col gap-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 id="screen-title" className="text-[20px] font-semibold">
            {title}
          </h1>
          {subtitle ? <p className="mt-0.5 text-muted-foreground">{subtitle}</p> : null}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

export function Card({
  title,
  hint,
  actions,
  children,
  className,
}: {
  title?: string;
  hint?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("card rounded-card border border-border bg-card p-4", className)}>
      {title ? (
        <div className="mb-3 flex items-start justify-between gap-3">
          <div>
            <h2 className="card-title">
            <i aria-hidden="true" />{title}</h2>
            {hint ? <p className="mt-0.5 text-[12px] text-muted-foreground">{hint}</p> : null}
          </div>
          {actions}
        </div>
      ) : null}
      {children}
    </div>
  );
}

export function Field({
  label,
  hint,
  error,
  htmlFor,
  className,
  children,
}: {
  label: string;
  hint?: string;
  error?: string | null;
  htmlFor: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <label htmlFor={htmlFor} className="text-[12px] font-medium">
        {label}
      </label>
      {children}
      {error ? (
        <p id={`${htmlFor}-error`} className="text-[12px] text-serious">
          {error}
        </p>
      ) : hint ? (
        <p className="text-[12px] text-subtle">{hint}</p>
      ) : null}
    </div>
  );
}

export function CheckRow({
  id,
  label,
  hint,
  checked,
  onChange,
}: {
  id: string;
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex items-start gap-2.5">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        className="mt-0.5 size-4 accent-ok"
      />
      <label htmlFor={id} className="text-[13px]">
        {label}
        {hint ? <span className="block text-[12px] text-subtle">{hint}</span> : null}
      </label>
    </div>
  );
}

export function SaveBar({
  label,
  dirty,
  saving,
  error,
  saved,
  onSave,
  onDiscard,
}: {
  label: string;
  dirty: boolean;
  saving: boolean;
  error: string | null;
  saved: string | null;
  onSave: () => void;
  onDiscard: () => void;
}) {
  return (
    <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-border pt-3">
      <Button type="button" size="sm" disabled={!dirty || saving} onClick={onSave}>
        {saving ? "Saving" : label}
      </Button>
      <Button type="button" size="sm" variant="ghost" disabled={!dirty || saving} onClick={onDiscard}>
        Discard changes
      </Button>
      {error ? (
        <p role="alert" className="text-[12px] text-serious">
          {error}
        </p>
      ) : saved && !dirty ? (
        <p role="status" className="text-[12px] text-ok">
          {saved}
        </p>
      ) : dirty ? (
        <p className="text-[12px] text-subtle">Unsaved changes</p>
      ) : null}
    </div>
  );
}

