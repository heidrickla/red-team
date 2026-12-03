import { useState } from "react";

import { cn } from "@/lib/utils";
import { describeCheck } from "./describe";
import { HEALTH_HISTORY as HISTORY, type HealthEntry } from "@/api/types";

function barTone(entry: HealthEntry): string {
  if (entry.ok) return "bg-ok";
  return entry.status === "mismatch" ? "bg-warn" : "bg-serious";
}

/** The last 30 health checks of a node, oldest on the left, empty slots before the first check. */
export function HealthBars({ history }: { history: readonly HealthEntry[] }) {
  const [shown, setShown] = useState<number | null>(null);
  const kept = history.slice(-HISTORY);
  const empty = HISTORY - kept.length;
  const passed = kept.filter((entry) => entry.ok).length;
  const summary = kept.length
    ? `Last ${kept.length} checks: ${passed} passed, ${kept.length - passed} did not`
    : "No health check has run yet";
  const detail = shown === null || !kept[shown - empty] ? summary : describeCheck(kept[shown - empty]);

  return (
    <div>
      <div role="img" aria-label={summary} className="flex h-8 items-stretch gap-[3px]" onPointerLeave={() => setShown(null)}>
        {Array.from({ length: HISTORY }, (_, slot) => {
          const entry = slot >= empty ? kept[slot - empty] : undefined;
          return (
            <span
              key={slot}
              data-check={entry ? (entry.ok ? "ok" : "failed") : "none"}
              onPointerEnter={() => setShown(entry ? slot : null)}
              className={cn("min-w-0 flex-1 rounded-[3px] transition-opacity", entry ? barTone(entry) : "bg-raised", shown !== null && shown !== slot && "opacity-60")}
            />
          );
        })}
      </div>
      <p aria-live="polite" className="mt-1.5 truncate text-[12px] tabular-nums text-subtle">
        {detail}
      </p>
    </div>
  );
}
