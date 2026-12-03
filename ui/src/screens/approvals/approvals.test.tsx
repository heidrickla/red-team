// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import { ApprovalsScreen } from "@/screens/approvals/ApprovalsScreen";
import { mockFetch, renderScreen } from "@/screens/report/harness";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const pending = (payload = reviewScenario(fixtures.engagement)) => payload.tool_runs.filter((run) => run.status === "pending");

describe("Approvals", () => {
  it("shows each prepared run as a card with the resolved command", () => {
    renderScreen(<ApprovalsScreen />, reviewScenario(fixtures.engagement));
    const card = screen.getByRole("region", { name: "nmap run" });
    expect(within(card).getByLabelText("Command for nmap").textContent).toContain("nmap -sV -p 1-1024 -oX nmap.xml 203.0.113.5");
    expect(within(card).getByRole("button", { name: "Approve" })).toBeTruthy();
    expect(within(card).getByRole("button", { name: "Discard" })).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Approve" })).toHaveLength(2);
  });

  it("posts the approval for one run when its Approve is pressed", async () => {
    const payload = reviewScenario(fixtures.engagement);
    const calls = mockFetch({ "/api/tool-approve": { jobs: [] } });
    const { refresh } = renderScreen(<ApprovalsScreen />, payload);
    const card = screen.getByRole("region", { name: "nmap run" });
    fireEvent.click(within(card).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ path: "/api/tool-approve", body: { id: pending(payload)[0].id } });
    await waitFor(() => expect(refresh).toHaveBeenCalled());
  });

  it("approves every prepared run in one batch and discards one by id", async () => {
    const payload = reviewScenario(fixtures.engagement);
    const calls = mockFetch({ "/api/tool-approve": { jobs: [] }, "/api/tool-discard": { job: {} } });
    renderScreen(<ApprovalsScreen />, payload);
    fireEvent.click(screen.getByRole("button", { name: "Approve all (2)" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ ids: pending(payload).map((run) => run.id) });
    fireEvent.click(within(screen.getByRole("region", { name: "naabu run" })).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1]).toEqual({ path: "/api/tool-discard", body: { id: pending(payload)[1].id } });
  });

  it("shows the server's refusal as a notification", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "Resume the engagement before approving a tool run." }), { status: 400, headers: { "content-type": "application/json" } })));
    const { notify } = renderScreen(<ApprovalsScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(within(screen.getByRole("region", { name: "nmap run" })).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(notify).toHaveBeenCalled());
    expect(notify.mock.calls[0][0]).toMatchObject({ body: "Resume the engagement before approving a tool run.", tone: "error" });
  });

  it("lists queued runs in start order, whatever order the payload holds them", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.tool_runs.reverse();
    renderScreen(<ApprovalsScreen />, payload);
    const queue = screen.getByRole("region", { name: "Queued runs" });
    const names = within(queue).getAllByRole("listitem").map((item) => item.textContent ?? "");
    expect(names[0]).toContain("testssl");
    expect(names[1]).toContain("tcp-connect");
  });

  it("shows node commands read-only as superseded in 0.7.0", () => {
    renderScreen(<ApprovalsScreen />, reviewScenario(fixtures.engagement));
    const legacy = screen.getByRole("region", { name: "Node commands" });
    expect(within(legacy).getAllByText("Superseded in 0.7.0")).toHaveLength(2);
    expect(within(legacy).getByText("curl -sI https://203.0.113.5")).toBeTruthy();
    expect(within(legacy).queryByRole("button")).toBeNull();
  });

  it("holds Approve while the engagement is frozen and says why", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.agent_controls.frozen = true;
    renderScreen(<ApprovalsScreen />, payload);
    for (const button of screen.getAllByRole("button", { name: "Approve" })) {
      expect((button as HTMLButtonElement).disabled).toBe(true);
    }
    expect(screen.getAllByText(/frozen; resume it/).length).toBeGreaterThan(0);
  });

  it("says plainly when nothing is prepared", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.tool_runs = [];
    payload.engagement.approval_requests = [];
    renderScreen(<ApprovalsScreen />, payload);
    expect(screen.getByText("Nothing waits for approval.")).toBeTruthy();
  });
});
