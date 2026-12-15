// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import type { EngagementPayload, ToolRun } from "@/api/types";
import { EngagementIsland } from "@/shell/EngagementIsland";
import { HOLD_MS, HoldToStop } from "@/shell/HoldToStop";
import { matchRoute } from "@/shell/routes";
import { Sidebar } from "@/shell/Sidebar";

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function runningRun(): ToolRun {
  return {
    ...({} as ToolRun),
    id: "b".repeat(32),
    tool: "nuclei",
    action: "run",
    host: "kali-lab-01",
    status: "running",
    started_at: new Date(Date.now() - 102_000).toISOString(),
    outputs: {},
    live: { step: 0, elapsed: 102, sizes: { "stdout.txt": 200_000, "nuclei.jsonl": 52_928 } },
  };
}

function withControls(frozen: boolean, stopped: boolean, runs: ToolRun[] = []): EngagementPayload {
  const payload = clone(fixtures.engagement);
  payload.engagement.agent_controls.frozen = frozen;
  payload.engagement.agent_controls.stopped = stopped;
  payload.tool_runs = runs;
  return payload;
}

afterEach(cleanup);

describe("EngagementIsland", () => {
  const handlers = () => ({ onFreeze: vi.fn(), onResume: vi.fn(), onStop: vi.fn() });

  it("shows Active with the current run, its elapsed time and output size, and offers Freeze", () => {
    const h = handlers();
    render(<EngagementIsland payload={withControls(false, false, [runningRun()])} {...h} />);
    const island = screen.getByRole("status", { name: "Engagement state" });
    expect(island.dataset.state).toBe("active");
    expect(within(island).getByText("Active")).toBeTruthy();
    expect(within(island).getByText("nuclei on kali-lab-01")).toBeTruthy();
    expect(within(island).getByText("01:42")).toBeTruthy();
    expect(within(island).getByText("247 KB")).toBeTruthy();
    fireEvent.click(within(island).getByRole("button", { name: "Freeze" }));
    expect(h.onFreeze).toHaveBeenCalledTimes(1);
    expect(within(island).getByRole("button", { name: "Hold to stop" })).toBeTruthy();
  });

  it("shows Frozen and offers Resume instead of Freeze", () => {
    const h = handlers();
    render(<EngagementIsland payload={withControls(true, false)} {...h} />);
    const island = screen.getByRole("status", { name: "Engagement state" });
    expect(island.dataset.state).toBe("frozen");
    expect(within(island).getByText("Frozen")).toBeTruthy();
    expect(within(island).queryByRole("button", { name: "Freeze" })).toBeNull();
    fireEvent.click(within(island).getByRole("button", { name: "Resume" }));
    expect(h.onResume).toHaveBeenCalledTimes(1);
  });

  it("shows Stopped from the captured demo engagement, says what still works, and has no controls", () => {
    render(<EngagementIsland payload={fixtures.engagement} {...handlers()} />);
    const island = screen.getByRole("status", { name: "Engagement state" });
    expect(island.dataset.state).toBe("stopped");
    expect(within(island).getByText("Stopped")).toBeTruthy();
    expect(within(island).getByText(/reading, export and the report still work/)).toBeTruthy();
    expect(within(island).queryAllByRole("button")).toHaveLength(0);
  });
});

describe("HoldToStop", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("refuses a short press", () => {
    const onConfirm = vi.fn();
    render(<HoldToStop onConfirm={onConfirm} />);
    const button = screen.getByRole("button", { name: "Hold to stop" });
    fireEvent.pointerDown(button, { button: 0 });
    act(() => vi.advanceTimersByTime(HOLD_MS - 200));
    fireEvent.pointerUp(button);
    act(() => vi.advanceTimersByTime(HOLD_MS));
    expect(screen.queryByRole("button", { name: "Confirm stop" })).toBeNull();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("fires only after the full hold and one confirming click", () => {
    const onConfirm = vi.fn();
    render(<HoldToStop onConfirm={onConfirm} />);
    fireEvent.pointerDown(screen.getByRole("button", { name: "Hold to stop" }), { button: 0 });
    act(() => vi.advanceTimersByTime(HOLD_MS));
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm stop" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: "Hold to stop" })).toBeTruthy();
  });

  it("works from the keyboard with the same hold", () => {
    const onConfirm = vi.fn();
    render(<HoldToStop onConfirm={onConfirm} />);
    const button = screen.getByRole("button", { name: "Hold to stop" });
    fireEvent.keyDown(button, { key: " " });
    act(() => vi.advanceTimersByTime(HOLD_MS));
    fireEvent.keyUp(button, { key: " " });
    fireEvent.click(screen.getByRole("button", { name: "Confirm stop" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});

describe("Sidebar", () => {
  it("takes its counts from the payload", () => {
    const payload = clone(fixtures.engagement);
    payload.tool_runs = [runningRun(), { ...runningRun(), id: "c".repeat(32), status: "pending" }];
    payload.engagement.approval_requests = [{ ...({} as EngagementPayload["engagement"]["approval_requests"][number]), id: "a1", status: "pending" }];
    payload.engagement.evidence = [{ id: "E-1", title: "t", source: "s", content: "c", created_at: "", tags: [] }];
    render(<Sidebar payload={payload} current="tasks" go={() => {}} />);
    expect(screen.getByTestId("count-tasks").textContent).toBe(String(payload.tools.length + 4));
    expect(screen.getByTestId("count-runs").textContent).toBe("1 running");
    expect(screen.getByTestId("count-approvals").textContent).toBe("2");
    expect(screen.getByTestId("count-evidence").textContent).toBe("1");
    expect(screen.queryByTestId("count-findings")).toBeNull();
    expect(screen.getByRole("link", { name: /Tasks/ }).getAttribute("aria-current")).toBe("page");
  });

  it("shows the captured demo's counts: 41 tasks and nothing pending", () => {
    render(<Sidebar payload={fixtures.engagement} current="runs" go={() => {}} />);
    expect(screen.getByTestId("count-tasks").textContent).toBe("41");
    expect(screen.queryByTestId("count-approvals")).toBeNull();
    expect(screen.queryByTestId("count-runs")).toBeNull();
  });

  it("navigates without a page load", () => {
    const go = vi.fn();
    render(<Sidebar payload={fixtures.engagement} current="tasks" go={go} />);
    fireEvent.click(screen.getByRole("link", { name: /Audit log/ }), { button: 0 });
    expect(go).toHaveBeenCalledWith("/audit");
  });

  it("folds the screens behind a Menu button that says whether it is open, and closes on navigation", () => {
    const go = vi.fn();
    render(<Sidebar payload={fixtures.engagement} current="tasks" go={go} />);
    const menu = screen.getByRole("button", { name: "Menu" });
    const nav = screen.getByRole("navigation", { name: "Screens", hidden: true });
    expect(menu.getAttribute("aria-controls")).toBe(nav.id);
    expect(menu.getAttribute("aria-expanded")).toBe("false");
    expect(nav.classList.contains("hidden")).toBe(true);
    fireEvent.click(menu);
    expect(menu.getAttribute("aria-expanded")).toBe("true");
    expect(nav.classList.contains("hidden")).toBe(false);
    fireEvent.click(screen.getByRole("link", { name: /Findings/ }), { button: 0 });
    expect(go).toHaveBeenCalledWith("/findings");
    expect(menu.getAttribute("aria-expanded")).toBe("false");
  });
});

describe("routes", () => {
  it("keeps the screen when a hash names a finding or a query is present", () => {
    expect(matchRoute("/findings#FND-0004")).toEqual({ screen: "findings" });
    expect(matchRoute("/report?scenario=active")).toEqual({ screen: "report" });
    expect(matchRoute("/runs/abc#x")).toEqual({ screen: "run", id: "abc" });
    expect(matchRoute("/nowhere#FND-0001")).toBeUndefined();
  });
});
