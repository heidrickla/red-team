import { ChevronDown, MessageCircle, SunMoon } from "lucide-react";

import type { EngagementPayload } from "@/api/types";
import {
  Stepper,
  StepperIndicator,
  StepperItem,
  StepperSeparator,
} from "@/components/vendor/stepper/stepper";
import { cn } from "@/lib/utils";
import { EngagementIsland, type EngagementIslandProps } from "@/shell/EngagementIsland";

/** The five engagement phases; only the current one shows its name. */
export function PhaseStepper({ payload }: { payload: EngagementPayload }) {
  const { stages, phase_number: current } = payload.workflow;
  return (
    <Stepper
      value={current}
      aria-label="Engagement phases"
      className="w-auto shrink-0 data-[orientation=horizontal]:w-auto"
    >
      {stages.map((stage, index) => {
        const step = index + 1;
        const isCurrent = stage.status === "current";
        return (
          <StepperItem key={stage.id} step={step} completed={stage.status === "done"} className="text-[12.5px]">
            <span
              className={cn(
                "flex items-center gap-2 whitespace-nowrap",
                isCurrent ? "font-semibold text-foreground" : stage.status === "done" ? "text-muted-foreground" : "text-subtle",
              )}
              aria-current={isCurrent ? "step" : undefined}
              title={stage.label}
            >
              <StepperIndicator
                asChild
                className="size-[22px] bg-raised text-[11.5px] font-semibold text-muted-foreground data-[state=active]:ring-4 data-[state=active]:ring-primary/25"
              >
                {step}
              </StepperIndicator>
              {isCurrent ? stage.label : <span className="sr-only">{stage.label}</span>}
            </span>
            {step < stages.length ? <StepperSeparator className="mx-1.5 my-0 rounded-full bg-raised group-data-[orientation=horizontal]/stepper:w-3 group-data-[orientation=horizontal]/stepper:flex-none" /> : null}
          </StepperItem>
        );
      })}
    </Stepper>
  );
}

export function TargetSelect({
  payload,
  onSelect,
  disabled,
}: {
  payload: EngagementPayload;
  onSelect: (target: string) => void;
  disabled?: boolean;
}) {
  const { target_choices: choices, current_target: current } = payload.workflow;
  const options = current && !choices.includes(current) ? [current, ...choices] : choices;
  return (
    <label className="relative inline-flex h-8 shrink-0 items-center gap-2 rounded-button border border-border pr-2 pl-2.5 text-[13px] whitespace-nowrap has-[select:focus-visible]:outline-2 has-[select:focus-visible]:outline-offset-2 has-[select:focus-visible]:outline-primary">
      <span className="text-subtle">Target</span>
      <select
        aria-label="Working target"
        value={current}
        disabled={disabled || options.length === 0}
        onChange={(event) => onSelect(event.target.value)}
        className="cursor-pointer appearance-none bg-transparent pr-5 font-mono text-[12.5px] text-foreground outline-none disabled:cursor-default"
      >
        {options.length === 0 ? <option value="">None authorized</option> : null}
        {options.map((target) => (
          <option key={target} value={target} className="bg-popover">
            {target}
          </option>
        ))}
      </select>
      <ChevronDown aria-hidden="true" className="pointer-events-none absolute right-2 size-3.5 text-subtle" />
    </label>
  );
}

export interface TopBarProps extends Omit<EngagementIslandProps, "payload"> {
  payload: EngagementPayload | undefined;
  page: string;
  onSelectTarget: (target: string) => void;
  chatOpen: boolean;
  onToggleChat: () => void;
}

function ThemeToggle() {
  return (
    <button
      type="button"
      data-theme-toggle
      aria-label="Switch between dark and light"
      title="Switch to light"
      className="inline-flex size-8 shrink-0 items-center justify-center rounded-button bg-raised p-0 hover:bg-raised-hover"
    >
      <SunMoon aria-hidden="true" className="size-4" strokeWidth={1.75} />
    </button>
  );
}

// One row from the lg breakpoint, where it sticks to the top; on narrow screens it wraps and scrolls away.
const HEADER_CLASS =
  "z-5 flex min-h-[60px] flex-wrap items-center gap-x-3 gap-y-2 border-b border-border bg-page/85 px-4 py-2 sm:px-6 lg:sticky lg:top-0 lg:h-[60px] lg:flex-nowrap lg:py-0";

export function OversightTopBar({ page }: { page: string }) {
  return (
    <header className={HEADER_CLASS}>
      <nav aria-label="Breadcrumb" className="mr-auto text-muted-foreground">
        Oversight / <b className="font-semibold text-foreground">{page}</b>
      </nav>
      <ThemeToggle />
    </header>
  );
}

export function TopBar({ payload, page, onSelectTarget, chatOpen, onToggleChat, ...island }: TopBarProps) {
  return (
    <header className={HEADER_CLASS}>
      <nav aria-label="Breadcrumb" className="min-w-0 truncate whitespace-nowrap text-muted-foreground">
        {payload?.engagement.name ?? "Red Team"} / <b className="font-semibold text-foreground">{page}</b>
      </nav>
      {payload ? (
        <>
          <TargetSelect payload={payload} onSelect={onSelectTarget} disabled={payload.engagement.agent_controls.stopped} />
          <PhaseStepper payload={payload} />
          <EngagementIsland payload={payload} {...island} />
        </>
      ) : (
        <span className="ml-auto" />
      )}
      <ThemeToggle />
      <button
        type="button"
        aria-label={chatOpen ? "Close Goblin chat" : "Open Goblin chat"}
        aria-expanded={chatOpen}
        title="Goblin"
        onClick={onToggleChat}
        className="inline-flex size-8 shrink-0 items-center justify-center rounded-button bg-raised p-0 hover:bg-raised-hover"
      >
        <MessageCircle aria-hidden="true" className="size-4" strokeWidth={1.75} />
      </button>
    </header>
  );
}
