// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import { EvidenceScreen } from "@/screens/evidence/EvidenceScreen";
import { mockFetch, renderScreen } from "@/screens/report/harness";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Evidence", () => {
  it("lists the fixture newest first", () => {
    renderScreen(<EvidenceScreen />, reviewScenario(fixtures.engagement));
    const list = screen.getByRole("list", { name: "Evidence records" });
    const ids = within(list)
      .getAllByRole("button")
      .map((button) => /EVD-\d+/.exec(button.textContent ?? "")?.[0]);
    expect(ids).toEqual(["EVD-0005", "EVD-0004", "EVD-0003", "EVD-0002", "EVD-0001"]);
  });

  it("shows source, linked run, asset, content and files for the chosen record", () => {
    renderScreen(<EvidenceScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(within(screen.getByRole("list", { name: "Evidence records" })).getByText("nmap service scan of 203.0.113.5"));
    const detail = screen.getByRole("region", { name: "Evidence detail" });
    expect(within(detail).getByText(/nmap run on kali-lab-01/)).toBeTruthy();
    expect(within(detail).getByText("lab web host (203.0.113.5)")).toBeTruthy();
    expect(within(detail).getByText(/BusyBox telnetd/)).toBeTruthy();
    const file = within(detail).getByRole("link", { name: /nmap\.xml/ }) as HTMLAnchorElement;
    expect(file.getAttribute("href")).toContain("/api/tool-file?run=");
    expect(within(detail).getByText(/FND-0001 Telnet service exposed/)).toBeTruthy();
  });

  it("posts the draft finding with its title, severity and the evidence id", async () => {
    const calls = mockFetch({ "/api/workflow-save": { saved_id: "FND-0005" } });
    const { apply, notify } = renderScreen(<EvidenceScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(screen.getByRole("button", { name: /Draft finding from this evidence/ }));
    const form = screen.getByRole("form", { name: "Draft finding" });
    fireEvent.change(within(form).getByLabelText("Finding title"), { target: { value: "Nuclei flags weak headers" } });
    fireEvent.change(within(form).getByLabelText("Severity"), { target: { value: "Low" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save draft finding" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({
      path: "/api/workflow-save",
      body: { kind: "finding", fields: { title: "Nuclei flags weak headers", severity: "Low", evidence_ids: ["EVD-0005"] } },
    });
    await waitFor(() => expect(apply).toHaveBeenCalled());
    expect(notify.mock.calls[0][0].title).toBe("Draft finding FND-0005 saved");
  });

  it("toggles Include in report through the report-evidence card", async () => {
    const calls = mockFetch({ "/api/workflow-save": {} });
    renderScreen(<EvidenceScreen />, reviewScenario(fixtures.engagement));
    const box = screen.getByLabelText("Include in report") as HTMLInputElement;
    expect(box.checked).toBe(false);
    fireEvent.click(box);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ kind: "report-evidence", fields: { evidence_id: "EVD-0005", included: true } });
  });

  it("marks records already in the report and unticks one on request", async () => {
    const calls = mockFetch({ "/api/workflow-save": {} });
    renderScreen(<EvidenceScreen />, reviewScenario(fixtures.engagement));
    expect(screen.getAllByText("In report")).toHaveLength(2);
    fireEvent.click(within(screen.getByRole("list", { name: "Evidence records" })).getByText("TLS handshake against 203.0.113.5:443"));
    fireEvent.click(screen.getByLabelText("Include in report"));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ kind: "report-evidence", fields: { evidence_id: "EVD-0003", included: false } });
  });

  it("disables drafting while the engagement is stopped", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.agent_controls.stopped = true;
    renderScreen(<EvidenceScreen />, payload);
    expect((screen.getByRole("button", { name: /Draft finding from this evidence/ }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getAllByText(/stopped; nothing can be changed/).length).toBeGreaterThan(0);
  });

  it("offers Evidence reviewed when the guide asks for it and posts the command", async () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.workflow.actions = [{ label: "Evidence reviewed", command: "/review-evidence" }];
    const calls = mockFetch({ "/api/workflow-command": { workflow: {}, engagement: {} } });
    renderScreen(<EvidenceScreen />, payload);
    fireEvent.click(screen.getByRole("button", { name: "Evidence reviewed" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ path: "/api/workflow-command", body: { command: "/review-evidence" } });
  });
});
