// Shared pieces of the field widgets, drawn after docs/ui-mockup.html (.inp, .tag, .segf).

import { type KeyboardEvent, type ReactNode, useState } from "react";
import { cn } from "@/lib/utils";

export function Frame({ invalid, className, children }: { invalid?: boolean; className?: string; children: ReactNode }) {
  return (
    <div
      className={cn(
        "flex h-[34px] min-w-0 items-center gap-1.5 rounded-button border border-border bg-card px-2.5 text-[13px] text-foreground",
        "focus-within:border-ring",
        invalid && "border-serious",
        className,
      )}
      data-invalid={invalid ? "true" : undefined}
    >
      {children}
    </div>
  );
}

export const bareInput = "h-full min-w-0 flex-1 bg-transparent outline-none placeholder:text-subtle";
export const monoInput = "font-mono text-[12.5px]";

export function Prefix({ children }: { children: ReactNode }) {
  return <span className="shrink-0 font-mono text-[12px] text-subtle">{children}</span>;
}

export function End({ children }: { children: ReactNode }) {
  return <span className="ml-auto shrink-0 whitespace-nowrap font-sans text-[11.5px] text-subtle">{children}</span>;
}

export function Tag({ children, onRemove, label }: { children: ReactNode; onRemove: () => void; label: string }) {
  return (
    <span className="inline-flex h-[22px] shrink-0 items-center gap-1 rounded-[5px] bg-raised px-[7px] font-mono text-[12px]">
      {children}
      <button
        aria-label={`Remove ${label}`}
        className="bare text-subtle hover:text-foreground"
        onClick={onRemove}
        type="button"
      >
        x
      </button>
    </span>
  );
}

// A comma-joined value edited as tokens; Enter, comma or leaving the box adds what was typed.
export function TokenInput({
  value,
  onChange,
  inputId,
  describedBy,
  invalid,
  limit,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  inputId: string;
  describedBy: string;
  invalid: boolean;
  limit: number;
  placeholder: string;
}) {
  const [draft, setDraft] = useState("");
  const tokens = value.split(",").map((item) => item.trim()).filter(Boolean);
  const commit = (text: string) => {
    const added = text.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean);
    if (added.length) onChange([...tokens, ...added.filter((item) => !tokens.includes(item))].join(","));
    setDraft("");
  };
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Enter" || event.key === ",") {
      event.preventDefault();
      commit(draft);
    } else if (event.key === "Backspace" && draft === "" && tokens.length) {
      onChange(tokens.slice(0, -1).join(","));
    }
  };
  return (
    <Frame invalid={invalid}>
      {tokens.map((token, index) => (
        <Tag key={`${index}-${token}`} label={token} onRemove={() => onChange(tokens.filter((_, other) => other !== index).join(","))}>
          {token}
        </Tag>
      ))}
      <input
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        className={cn(bareInput, monoInput, "w-12")}
        id={inputId}
        onBlur={() => commit(draft)}
        onChange={(event) => setDraft(event.target.value)}
        onKeyDown={onKeyDown}
        placeholder={tokens.length ? "" : placeholder}
        value={draft}
      />
      <End>
        {tokens.length} of {limit}
      </End>
    </Frame>
  );
}

// The mockup's segmented control (.segf); an optional field clears when its chosen segment is pressed again.
export function Segmented({
  options,
  value,
  onChange,
  labelledBy,
  describedBy,
  optional,
}: {
  options: string[];
  value: string;
  onChange: (value: string) => void;
  labelledBy: string;
  describedBy: string;
  optional: boolean;
}) {
  return (
    <div
      aria-describedby={describedBy}
      aria-labelledby={labelledBy}
      className="flex h-[34px] overflow-hidden rounded-button border border-border"
      role="radiogroup"
    >
      {options.map((option) => {
        const on = option === value;
        return (
          <button
            aria-checked={on}
            className={cn(
              "grid flex-1 place-items-center border-r border-border px-1 text-[12.5px] text-muted-foreground last:border-r-0",
              on && "bg-primary font-semibold text-primary-foreground",
            )}
            key={option}
            onClick={() => onChange(on && optional ? "" : option)}
            role="radio"
            type="button"
          >
            {option}
          </button>
        );
      })}
    </div>
  );
}

export function NativeSelect({
  inputId,
  describedBy,
  invalid,
  value,
  onChange,
  placeholder,
  options,
}: {
  inputId: string;
  describedBy: string;
  invalid: boolean;
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  options: { value: string; label: string }[];
}) {
  return (
    <Frame invalid={invalid} className="px-0">
      <select
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        className={cn(bareInput, "bg-card px-2.5 text-foreground")}
        id={inputId}
        onChange={(event) => onChange(event.target.value)}
        value={value}
      >
        <option value="">{placeholder}</option>
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </Frame>
  );
}
