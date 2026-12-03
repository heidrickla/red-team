import { useEffect, useMemo, useState } from "react";

import type { ToolRun } from "@/api/types";
import { useShell } from "@/shell/context";

/** Every run in the engagement payload, newest first. */
export function useRuns(): { runs: ToolRun[] | undefined; loaded: boolean } {
  const { data } = useShell().engagement;
  const source = data?.tool_runs;
  const runs = useMemo(() => {
    if (!source) {
      return undefined;
    }
    return [...source].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  }, [source]);
  return { runs, loaded: data !== undefined };
}

/** The clock, ticking every second while `active`. */
export function useNow(active: boolean): number {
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
