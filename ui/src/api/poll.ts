import { useCallback, useEffect, useRef, useState } from "react";

import { getEngagement } from "./client";
import type { EngagementPayload, RunStatus, ToolRun } from "./types";

export const FAST_POLL_MS = 1_000;
export const SLOW_POLL_MS = 10_000;

/** Runs the console is still moving: prepared or queued to start, running, or held by Freeze. */
export const LIVE_RUN_STATUSES: ReadonlySet<RunStatus> = new Set<RunStatus>(["pending", "approved", "running", "paused"]);

/** Every second while any run is live, every ten seconds otherwise. */
export function pollInterval(runs: readonly ToolRun[] | undefined): number {
  return runs?.some((run) => LIVE_RUN_STATUSES.has(run.status)) ? FAST_POLL_MS : SLOW_POLL_MS;
}

export interface PollerOptions<T> {
  load: () => Promise<T>;
  intervalFor: (last: T | undefined) => number;
  onValue: (value: T) => void;
  onError: (error: unknown) => void;
  doc?: Document;
}

/**
 * Loads, waits the interval the last value asks for, and loads again. A hidden tab stops the
 * timer; becoming visible loads at once. One load is in flight at a time.
 */
export function createPoller<T>({ load, intervalFor, onValue, onError, doc = document }: PollerOptions<T>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let last: T | undefined;
  let inFlight = false;
  let again = false;
  let stopped = true;

  const clear = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  };

  const schedule = () => {
    clear();
    if (!stopped && !doc.hidden) {
      timer = setTimeout(tick, intervalFor(last));
    }
  };

  async function tick(): Promise<void> {
    clear();
    if (stopped || doc.hidden) {
      return;
    }
    if (inFlight) {
      again = true;
      return;
    }
    inFlight = true;
    try {
      last = await load();
      if (!stopped) {
        onValue(last);
      }
    } catch (error) {
      if (!stopped) {
        onError(error);
      }
    } finally {
      inFlight = false;
    }
    if (again) {
      again = false;
      void tick();
    } else {
      schedule();
    }
  }

  const onVisibility = () => {
    if (doc.hidden) {
      clear();
    } else {
      void tick();
    }
  };

  return {
    start() {
      if (!stopped) {
        return;
      }
      stopped = false;
      doc.addEventListener("visibilitychange", onVisibility);
      void tick();
    },
    stop() {
      stopped = true;
      clear();
      doc.removeEventListener("visibilitychange", onVisibility);
    },
    /** Loads now instead of at the next interval. */
    refresh(): Promise<void> {
      return tick();
    },
    /** Takes a value a mutation returned, so the cadence follows it until the next load. */
    accept(value: T) {
      last = value;
      schedule();
    },
  };
}

export interface EngagementState {
  data: EngagementPayload | undefined;
  error: unknown;
  refresh: () => void;
  /** Applies a whole payload a mutation returned (workflow-save does). */
  apply: (payload: EngagementPayload) => void;
}

/** The engagement payload, kept current by polling at the cadence of its runs. */
export function useEngagement(load: () => Promise<EngagementPayload> = getEngagement): EngagementState {
  const [data, setData] = useState<EngagementPayload>();
  const [error, setError] = useState<unknown>();
  const poller = useRef<ReturnType<typeof createPoller<EngagementPayload>> | null>(null);

  useEffect(() => {
    const instance = createPoller<EngagementPayload>({
      load,
      intervalFor: (last) => pollInterval(last?.tool_runs),
      onValue: (value) => {
        setData(value);
        setError(undefined);
      },
      onError: setError,
    });
    poller.current = instance;
    instance.start();
    return () => {
      instance.stop();
      poller.current = null;
    };
  }, [load]);

  const refresh = useCallback(() => {
    void poller.current?.refresh();
  }, []);

  const apply = useCallback((payload: EngagementPayload) => {
    setData(payload);
    poller.current?.accept(payload);
  }, []);

  return { data, error, refresh, apply };
}
