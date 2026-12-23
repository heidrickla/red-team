// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import { mockFetch, renderScreen } from "@/screens/report/harness";
import { readingScenario } from "@/screens/report/reading-fixture";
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
    expect(within(screen.getByRole("region", { name: "Remediation status" })).getAllByRole("link")).toHaveLength(4);
    const boxes = within(screen.getByRole("region", { name: /Evidence in the report/ })).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.filter((box) => box.checked)).toHaveLength(2);
  });

  it("Generate asks the server for a fresh report and refreshes the saved preview", async () => {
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
    await waitFor(() => expect(refresh).toHaveBeenCalled());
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
    const boxes = within(screen.getByRole("region", { name: /Evidence in the report/ })).getAllByRole("checkbox");
    fireEvent.click(boxes[0]);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ kind: "report-evidence", fields: { evidence_id: "EVD-0001", included: true } });
  });

  it("defaults to redaction and applies the server's stale preview when changed", async () => {
    const previous = reviewScenario(fixtures.engagement);
    const updated = structuredClone(previous);
    updated.engagement.guided_workflow.redact_report_headers = false;
    updated.report_preview = "";
    const calls = mockFetch({ "/api/workflow-save": updated });
    const { apply } = renderScreen(<ReportScreen />, previous);
    const option = screen.getByRole<HTMLInputElement>("checkbox", { name: /Redact HTTP credential headers/ });
    expect(option.checked).toBe(true);
    fireEvent.click(option);
    expect((screen.getByRole("button", { name: "Download" }) as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() => expect(apply).toHaveBeenCalledWith(updated));
    expect(calls[0].body).toEqual({ kind: "report-options", fields: { redact_report_headers: false } });
  });

  it("holds Generate while stopped but keeps the preview readable", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.agent_controls.stopped = true;
    renderScreen(<ReportScreen />, payload);
    expect((screen.getByRole("button", { name: "Generate" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Download" }) as HTMLButtonElement).disabled).toBe(false);
  });
});

describe("Reading the report", () => {
  it("lists every finding under its remediation status, in words, each linking to its status", () => {
    renderScreen(<ReportScreen />, readingScenario(fixtures.engagement));
    const status = screen.getByRole("region", { name: "Remediation status" });
    expect(within(status).getByText("5 open, 1 fixed awaiting retest, 2 resolved.")).toBeTruthy();
    expect(within(status).getAllByRole("heading").map((item) => item.textContent)).toEqual(["Remediation status", "Open (5)", "Fixed, awaiting retest (1)", "Resolved (2)"]);
    const fixed = within(screen.getByRole("region", { name: "Fixed, awaiting retest (1)" }));
    expect(fixed.getByRole("link", { name: /FND-0003 Telnet service exposed/ }).getAttribute("href")).toBe("/findings#FND-0003");
    expect(fixed.getByText("Fixed")).toBeTruthy();
  });

  it("turns each finding heading in the preview into a link and lists the sections", () => {
    renderScreen(<ReportScreen />, readingScenario(fixtures.engagement));
    const preview = screen.getByRole("region", { name: "Report preview" });
    const heading = within(preview).getByRole("heading", { name: "FND-0004 TLS 1.0 accepted on api.example.test" });
    expect(within(heading).getByRole("link").getAttribute("href")).toBe("/findings#FND-0004");
    const sections = within(within(preview).getByRole("navigation", { name: "Report sections" })).getAllByRole("link");
    expect(sections.map((link) => link.textContent)).toContain("Findings");
    expect(sections[0].getAttribute("href")).toBe("#report-executive-summary");
    expect(preview.querySelector("#report-executive-summary")).not.toBeNull();
  });

  it("labels every Markdown table cell with its column, for the phone layout", () => {
    renderScreen(<ReportScreen />, readingScenario(fixtures.engagement));
    const table = within(screen.getByRole("region", { name: "Report preview" })).getByRole("table");
    const cells = within(table).getAllByRole("cell").slice(0, 6);
    expect(cells.map((cell) => cell.getAttribute("data-l"))).toEqual(["Group", "Task", "Host", "State", "Color", "Headline"]);
    expect(table.classList.contains("reflow")).toBe(true);
  });

  it("opens a finding from the preview, remembering the place and marking the history entry", () => {
    const { go } = renderScreen(<ReportScreen />, readingScenario(fixtures.engagement), { url: "/report" });
    fireEvent.click(within(screen.getByRole("heading", { name: /^FND-0004/ })).getByRole("link"));
    expect(go).toHaveBeenCalledWith("/findings#FND-0004");
    expect(JSON.parse(window.sessionStorage.getItem("redteam.report.place") ?? "{}")).toEqual({ scrollY: 0, key: "preview:FND-0004" });
    expect(window.history.state).toEqual({ fromReport: true });
  });

  it("lets a modified click open the finding the browser's way", () => {
    const { go } = renderScreen(<ReportScreen />, readingScenario(fixtures.engagement));
    fireEvent.click(within(screen.getByRole("heading", { name: /^FND-0004/ })).getByRole("link"), { ctrlKey: true });
    expect(go).not.toHaveBeenCalled();
  });

  it("comes back to the remembered line with focus on the link the reader followed, once", () => {
    const scroll = vi.fn();
    vi.stubGlobal("scrollTo", scroll);
    renderScreen(<ReportScreen />, readingScenario(fixtures.engagement), {
      url: "/report",
      session: { "redteam.report.place": JSON.stringify({ scrollY: 1208, key: "status:FND-0002" }) },
    });
    expect(scroll).toHaveBeenCalledWith({ top: 1208, behavior: "instant" });
    expect(document.activeElement?.textContent).toBe("FND-0002 Admin panel accepts a password without a second factor");
    expect(window.sessionStorage.getItem("redteam.report.place")).toBeNull();
  });
});
