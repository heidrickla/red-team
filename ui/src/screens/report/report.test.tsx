// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import { mockFetch, renderScreen } from "@/screens/report/harness";
import { ReportScreen } from "@/screens/report/ReportScreen";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const REPORT_LINES = ["# Demo Engagement Security Report", "", "## Findings", "- FND-0001 Telnet service exposed"];

describe("Report", () => {
  it("renders the stored Markdown as a preview with the selections beside it", () => {
    renderScreen(<ReportScreen />, reviewScenario(fixtures.engagement));
    const preview = screen.getByRole("region", { name: "Report preview" });
    expect(within(preview).getByRole("heading", { name: "Demo Engagement Security Report" })).toBeTruthy();
    expect(within(preview).getByRole("heading", { name: "Limitations" })).toBeTruthy();
    const table = within(preview).getByRole("table");
    expect(within(table).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual(["Group", "Task", "Host", "State", "Color", "Headline"]);
    expect(within(table).getByRole("cell", { name: "red (serious)" })).toBeTruthy();
    expect(within(preview).queryByText(/\|---/)).toBeNull();
    expect(within(preview).getByText("23/tcp open telnet").tagName).toBe("BLOCKQUOTE");
    expect(within(screen.getByRole("region", { name: "Findings in the report" })).getAllByRole("listitem")).toHaveLength(4);
    const boxes = within(screen.getByRole("region", { name: "Evidence in the report" })).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.filter((box) => box.checked)).toHaveLength(2);
  });

  it("Generate asks the server for a fresh report and shows what it returns", async () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.report_preview = "";
    const calls = mockFetch({
      "/api/chat": { response: { mode: "report", summary: "Generated Markdown report preview.", next_steps: REPORT_LINES, warnings: [] }, engagement: {} },
    });
    const { refresh } = renderScreen(<ReportScreen />, payload);
    expect(screen.getAllByText(/No current report/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ path: "/api/chat", body: { message: "/generate-report" } });
    expect(await screen.findByRole("heading", { name: "Findings" })).toBeTruthy();
    expect(refresh).toHaveBeenCalled();
  });

  it("Download saves the preview as report.md", () => {
    const create = vi.fn(() => "blob:report");
    const revoke = vi.fn();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke }));
    let saved: { name: string; href: string } | undefined;
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved = { name: this.download, href: this.href };
    });
    renderScreen(<ReportScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(screen.getByRole("button", { name: "Download" }));
    expect(saved).toEqual({ name: "report.md", href: "blob:report" });
    const blob = (create.mock.calls[0] as unknown as [Blob])[0];
    expect(blob.type).toContain("text/markdown");
    expect(blob.size).toBeGreaterThan(200);
    expect(revoke).toHaveBeenCalledWith("blob:report");
  });

  it("keeps Download off until a current report exists", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.report_preview = "";
    renderScreen(<ReportScreen />, payload);
    expect((screen.getByRole("button", { name: "Download" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("Mark reviewed posts the workflow command", async () => {
    const calls = mockFetch({ "/api/workflow-command": { workflow: {}, engagement: {} } });
    renderScreen(<ReportScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ path: "/api/workflow-command", body: { command: "/review-report" } });
  });

  it("shows the server's refusal of a checkpoint command", async () => {
    const calls = mockFetch({ "/api/workflow-command": { ok: false, message: "Generate the report before reviewing it." } });
    const { notify } = renderScreen(<ReportScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
    await waitFor(() => expect(notify).toHaveBeenCalledWith(expect.objectContaining({ body: "Generate the report before reviewing it." })));
    expect(calls.map((call) => call.path)).toEqual(["/api/workflow-command"]);
  });

  it("changes the evidence selection through the report-evidence card", async () => {
    const calls = mockFetch({ "/api/workflow-save": {} });
    renderScreen(<ReportScreen />, reviewScenario(fixtures.engagement));
    const boxes = within(screen.getByRole("region", { name: "Evidence in the report" })).getAllByRole("checkbox");
    fireEvent.click(boxes[0]);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ kind: "report-evidence", fields: { evidence_id: "EVD-0001", included: true } });
  });

  it("holds Generate while stopped but keeps the preview readable", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.agent_controls.stopped = true;
    renderScreen(<ReportScreen />, payload);
    expect((screen.getByRole("button", { name: "Generate" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Download" }) as HTMLButtonElement).disabled).toBe(false);
  });
});
