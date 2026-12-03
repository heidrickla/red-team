// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { type ReactNode, useEffect, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { completedRun, failedRun, growingRun } from "@/api/runs-fixtures";
import { fixtures } from "@/api/fixtures";
import { setSessionToken } from "@/api/client";
import type { EngagementPayload, ToolRun } from "@/api/types";
import { RunPage } from "@/screens/runs/RunPage";
import { RunsScreen } from "@/screens/runs/RunsScreen";
import { ShellContext } from "@/shell/context";
import { EngagementIsland } from "@/shell/EngagementIsland";
import { HOLD_MS } from "@/shell/HoldToStop";

function payloadWith(runs: ToolRun[]): EngagementPayload {
  const payload = JSON.parse(JSON.stringify(fixtures.engagement)) as EngagementPayload;
  payload.engagement.agent_controls.stopped = false;
  payload.engagement.agent_controls.frozen = false;
  payload.tool_runs = runs;
  return payload;
}

const handle: { set: (payload: EngagementPayload) => void } = { set: () => undefined };

function Harness({ initial, go = () => undefined, children }: { initial: EngagementPayload; go?: (path: string) => void; children: ReactNode }) {
  const [data, setData] = useState(initial);
  useEffect(() => {
    handle.set = setData;
  }, []);
  const refresh = vi.fn();
  return (
    <ShellContext.Provider
      value={{ engagement: { data, error: undefined, refresh, apply: setData }, go, notify: vi.fn() }}
    >
      <EngagementIsland payload={data} onFreeze={vi.fn()} onResume={vi.fn()} onStop={vi.fn()} />
      {children}
    </ShellContext.Provider>
  );
}

function renderRun(run: ToolRun, extra: ToolRun[] = []) {
  return render(
    <Harness initial={payloadWith([run, ...extra])}>
      <RunPage route={{ screen: "run", id: run.id }} />
    </Harness>,
  );
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

beforeEach(() => setSessionToken(""));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("the run page of a running run", () => {
  it("shows sizes growing across two polls", () => {
    const first = growingRun(30);
    renderRun(first);
    const before = screen.getByTestId("size-nuclei.jsonl").textContent;
    expect(before).toContain("of 8 MiB");
    expect(screen.getByTestId("elapsed").textContent).toBe("00:30");
    act(() => handle.set(payloadWith([growingRun(90)])));
    const after = screen.getByTestId("size-nuclei.jsonl").textContent;
    expect(after).not.toBe(before);
    expect(screen.getByTestId("elapsed").textContent).toBe("01:30");
    expect(screen.getByTestId("output-total").textContent).toBe("218 KB");
  });

  it("shows the elapsed time against the limit, the command and the typed options", () => {
    renderRun(growingRun(30));
    expect(screen.getByText("of 15:00 limit")).toBeTruthy();
    expect(screen.getByTestId("argv").textContent).toContain("nuclei -jsonl -o nuclei.jsonl");
    expect(screen.getByText("https://203.0.113.5:443")).toBeTruthy();
    expect(screen.getByText("Step 1 of 1")).toBeTruthy();
  });

  it("Stop this run posts the run id to the stop route and the engagement stays active", async () => {
    const run = growingRun(30);
    const calls: Array<{ url: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
        return json({ job: { ...run, status: "cancelled", live: undefined } });
      }),
    );
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderRun(run);
    const island = screen.getByRole("status", { name: "Engagement state" });
    expect(island.dataset.state).toBe("active");

    const stop = screen.getByRole("button", { name: "Hold to stop this run" });
    fireEvent.pointerDown(stop, { button: 0 });
    await act(async () => {
      vi.advanceTimersByTime(HOLD_MS + 50);
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm stop this run" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ url: "/api/tool-stop", body: { id: run.id } });

    act(() => handle.set(payloadWith([{ ...run, status: "cancelled", live: undefined }])));
    expect(within(screen.getByRole("status", { name: "Engagement state" })).getByText("Active")).toBeTruthy();
    expect(screen.getByRole("status", { name: "Engagement state" }).dataset.state).toBe("active");
    expect(calls.every((call) => call.url !== "/api/stop")).toBe(true);
  });
});

describe("the run page of a finished run", () => {
  it("lists every file of a completed run with a download link", () => {
    const run = completedRun();
    renderRun(run);
    expect(screen.getAllByTestId("output-row")).toHaveLength(run.files.length);
    for (const file of run.files) {
      const link = screen.getByRole("link", { name: `Download ${file}` });
      expect(link.getAttribute("href")).toBe(`/api/tool-file?run=${run.id}&file=${encodeURIComponent(file)}`);
    }
    expect(screen.queryByRole("button", { name: "Hold to stop this run" })).toBeNull();
    expect(screen.getByText("3 medium")).toBeTruthy();
  });

  it("shows a running run's outputs with partial sizes and no download until it is published", () => {
    const running = { ...growingRun(30), files: ["stdout.txt"] };
    renderRun(running);
    expect(screen.getAllByTestId("output-row")).toHaveLength(3);
    expect(screen.getByTestId("size-nuclei.jsonl").textContent).toBe("18 KB of 8 MiB");
    expect(screen.queryAllByRole("link", { name: /^Download / })).toHaveLength(0);
    cleanup();
    renderRun(failedRun());
    expect(screen.queryAllByRole("link", { name: /^Download / })).toHaveLength(0);
  });

  it("shows a failed run's error and never a green result", () => {
    const run = failedRun();
    renderRun(run);
    expect(screen.getByTestId("run-error").textContent).toBe(run.error);
    expect(document.querySelector('[data-level="ok"]')).toBeNull();
    expect(document.querySelector('[data-level="warn"]')).toBeTruthy();
  });

  it("lists earlier runs of the same tool, not the run itself", () => {
    renderRun(completedRun(), [failedRun()]);
    expect(screen.getAllByTestId("earlier-run")).toHaveLength(1);
  });

  it("says so for a run the engagement does not have", () => {
    render(
      <Harness initial={payloadWith([])}>
        <RunPage route={{ screen: "run", id: "nope" }} />
      </Harness>,
    );
    expect(screen.getByText("No such run")).toBeTruthy();
  });
});

describe("the Runs table", () => {
  it("lists runs, filters by state and links to the run page", () => {
    const go = vi.fn();
    render(
      <Harness initial={payloadWith([growingRun(10), completedRun(), failedRun()])} go={go}>
        <RunsScreen />
      </Harness>,
    );
    expect(screen.getAllByTestId("run-row")).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: /^Failed/ }));
    const rows = screen.getAllByTestId("run-row");
    expect(rows).toHaveLength(1);
    expect(rows[0].dataset.status).toBe("failed");
    fireEvent.click(within(rows[0]).getByRole("link"));
    expect(go).toHaveBeenCalledWith(`/runs/${failedRun().id}`);
  });
});
