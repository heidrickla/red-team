// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { OversightPayload } from "@/api/types";
import { Shell } from "@/shell/Shell";
import { stubFetch } from "../settings/testkit";

const timestamp = "2026-12-07T20:00:00Z";
const excluded = "private.example";
const event = (seq: number, action: string, details = {}) => ({ seq, action, timestamp, details });

const snapshot: OversightPayload = {
  objective_recorded: true,
  approvals: ["denied"],
  runs: [
    { status: "pending", outcome: null },
    { status: "completed", outcome: "amber" },
    { status: excluded, outcome: excluded },
  ],
  audit_log: [
    event(8, "chat-workflow-objective", { objective: excluded }),
    event(12, "tool-approved", { host: excluded }),
    event(15, "chat-crypto-review", { prompt: excluded }),
    event(16, "autonomy-denied", { reason: excluded }),
    event(18, "workflow-command", { command: "/review-report" }),
    event(19, "workflow-command", { command: excluded }),
    event(20, excluded),
    ...Array.from({ length: 11 }, (_, index) => event(21 + index, "tool-completed", { output: excluded })),
  ],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("read-only oversight", () => {
  it("uses only the oversight GET across all three pages and displays bounded recorded data", async () => {
    const calls = stubFetch(() => ({ body: snapshot }));
    const go = vi.fn();
    const view = render(<Shell path="/goals" go={go} />);
    expect(await screen.findByText("Objective recorded.")).toBeTruthy();
    expect(screen.getByText("Individual goal execution status is unavailable.")).toBeTruthy();
    expect(screen.getByText("Awaiting approval").parentElement?.textContent).toBe("Awaiting approval1");
    expect(screen.getByText("Denied").parentElement?.textContent).toBe("Denied1");
    expect(within(screen.getByRole("table")).getByText("8")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Goals" }).getAttribute("aria-current")).toBe("page");
    fireEvent.click(screen.getByRole("link", { name: "Planner" }), { button: 0 });
    expect(go).toHaveBeenCalledWith("/planner");

    view.rerender(<Shell path="/planner" go={go} />);
    const plannerAudit = within(screen.getByRole("table"));
    expect(plannerAudit.getByText("18")).toBeTruthy();
    expect(plannerAudit.getByText("15")).toBeTruthy();
    expect(plannerAudit.getByText("16")).toBeTruthy();
    expect(screen.queryByText("19")).toBeNull();
    expect(view.container.textContent).not.toContain(excluded);

    view.rerender(<Shell path="/worker" go={go} />);
    expect(screen.getByText("Amber").parentElement?.textContent).toBe("Amber1");
    expect(screen.getByText("Unknown status").parentElement?.textContent).toBe("Unknown status1");
    expect(screen.getByText(/Showing 10 of 12 matching events/)).toBeTruthy();
    expect(within(screen.getByRole("table")).getAllByText("Run completed")).toHaveLength(10);
    expect(within(screen.getByRole("table")).getByText("31")).toBeTruthy();
    const skip = screen.getByRole("link", { name: "Skip to content" });
    fireEvent.click(skip);
    expect(document.activeElement?.id).toBe("main");
    expect(document.activeElement?.tagName).toBe("MAIN");
    // Read only: the only buttons are the narrow-screen Menu toggle and the theme switch.
    expect(screen.getAllByRole("button").map((button) => button.getAttribute("aria-label") ?? button.textContent)).toEqual(["Menu", "Switch between dark and light"]);
    expect(view.container.textContent).not.toContain(excluded);
    expect(calls).toEqual([{ method: "GET", path: "/api/oversight", body: undefined }]);
  });

  it("distinguishes empty records from unavailable records and hides API errors", async () => {
    stubFetch(() => ({ body: { objective_recorded: false, approvals: [], runs: [], audit_log: [] } }));
    const empty = render(<Shell path="/goals" go={vi.fn()} />);
    expect(await screen.findByText("No objective recorded.")).toBeTruthy();
    expect(screen.getByText("No matching audit events in this window.")).toBeTruthy();
    empty.unmount();

    stubFetch(() => ({ status: 403, body: { error: excluded } }));
    const unavailable = render(<Shell path="/goals" go={vi.fn()} />);
    expect((await screen.findByRole("alert")).textContent).toBe("Engagement records unavailable.");
    expect(screen.queryByText("No objective recorded.")).toBeNull();
    expect(unavailable.container.textContent).not.toContain(excluded);
  });
});
