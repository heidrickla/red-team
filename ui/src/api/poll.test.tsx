import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "./fixtures";
import { createPoller, FAST_POLL_MS, pollInterval, SLOW_POLL_MS } from "./poll";
import type { EngagementPayload, RunStatus, ToolRun } from "./types";

function run(status: RunStatus): ToolRun {
  return { ...({} as ToolRun), id: "a".repeat(32), tool: "nmap", status };
}

function payload(...statuses: RunStatus[]): EngagementPayload {
  return { ...fixtures.engagement, tool_runs: statuses.map(run) };
}

class FakeDocument extends EventTarget {
  hidden = false;
  setHidden(hidden: boolean) {
    this.hidden = hidden;
    this.dispatchEvent(new Event("visibilitychange"));
  }
}

describe("pollInterval", () => {
  it("is one second while a run is running, paused or waiting to start", () => {
    for (const status of ["running", "paused", "pending", "approved"] as const) {
      expect(pollInterval([run("completed"), run(status)])).toBe(FAST_POLL_MS);
    }
  });

  it("is ten seconds when every run is finished or there are none", () => {
    expect(pollInterval([])).toBe(SLOW_POLL_MS);
    expect(pollInterval(undefined)).toBe(SLOW_POLL_MS);
    expect(pollInterval([run("completed"), run("failed"), run("cancelled"), run("interrupted")])).toBe(SLOW_POLL_MS);
  });
});

describe("createPoller", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("switches cadence with run state and pauses while the tab is hidden", async () => {
    const answers = [payload("running"), payload("running"), payload("completed"), payload("completed")];
    const load = vi.fn(async () => answers[Math.min(load.mock.calls.length - 1, answers.length - 1)]);
    const doc = new FakeDocument();
    const poller = createPoller<EngagementPayload>({
      load,
      intervalFor: (last) => pollInterval(last?.tool_runs),
      onValue: () => {},
      onError: () => {},
      doc: doc as unknown as Document,
    });

    poller.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(load).toHaveBeenCalledTimes(1);

    // Running: the next load comes after one second.
    await vi.advanceTimersByTimeAsync(FAST_POLL_MS - 1);
    expect(load).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(load).toHaveBeenCalledTimes(2);

    // Still running, then the third load sees it finished.
    await vi.advanceTimersByTimeAsync(FAST_POLL_MS);
    expect(load).toHaveBeenCalledTimes(3);

    // Finished: nothing for ten seconds.
    await vi.advanceTimersByTimeAsync(SLOW_POLL_MS - 1);
    expect(load).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(load).toHaveBeenCalledTimes(4);

    // Hidden: no loads at all; visible again: one at once.
    doc.setHidden(true);
    await vi.advanceTimersByTimeAsync(SLOW_POLL_MS * 3);
    expect(load).toHaveBeenCalledTimes(4);
    doc.setHidden(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(load).toHaveBeenCalledTimes(5);

    poller.stop();
    await vi.advanceTimersByTimeAsync(SLOW_POLL_MS * 2);
    expect(load).toHaveBeenCalledTimes(5);
  });

  it("keeps polling after a failed load", async () => {
    const load = vi.fn().mockRejectedValueOnce(new Error("down")).mockResolvedValue(payload());
    const onError = vi.fn();
    const poller = createPoller<EngagementPayload>({
      load,
      intervalFor: (last) => pollInterval(last?.tool_runs),
      onValue: () => {},
      onError,
      doc: new FakeDocument() as unknown as Document,
    });
    poller.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(onError).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(SLOW_POLL_MS);
    expect(load).toHaveBeenCalledTimes(2);
    poller.stop();
  });
});
