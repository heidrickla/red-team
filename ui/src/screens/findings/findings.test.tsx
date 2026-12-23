// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import type { FindingCase } from "@/api/types";
import { CasePanel } from "@/screens/findings/CasePanel";
import { FindingsScreen } from "@/screens/findings/FindingsScreen";
import { renderScreen } from "@/screens/report/harness";
import { readingScenario } from "@/screens/report/reading-fixture";

afterEach(cleanup);

const order = () => screen.getAllByTestId("finding-row").map((row) => row.getAttribute("data-finding-id"));

describe("Findings", () => {
  it("sorts by severity, most severe first, whatever order the payload holds", () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.findings.reverse();
    renderScreen(<FindingsScreen />, payload);
    expect(order()).toEqual(["FND-0001", "FND-0002", "FND-0003", "FND-0004"]);
    const header = screen.getByRole("columnheader", { name: /Severity/ });
    expect(header.getAttribute("aria-sort")).toBe("descending");
  });

  it("reverses the order when the Severity header is pressed and sorts by title on request", () => {
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(within(screen.getByRole("columnheader", { name: /Severity/ })).getByRole("button"));
    expect(order()).toEqual(["FND-0004", "FND-0003", "FND-0002", "FND-0001"]);
    fireEvent.click(within(screen.getByRole("columnheader", { name: /Title/ })).getByRole("button"));
    expect(order()).toEqual(["FND-0004", "FND-0003", "FND-0001", "FND-0002"].sort((a, b) => titles[a].localeCompare(titles[b])));
  });

  it("resolves ATT&CK, OWASP and CIS labels for the chosen finding", () => {
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    const detail = screen.getByRole("region", { name: "Finding detail" });
    expect(within(detail).getByText("Telnet service exposed")).toBeTruthy();
    expect(within(detail).getByText("Remote Services")).toBeTruthy();
    expect(within(detail).getByText("Security Misconfiguration")).toBeTruthy();
    expect(within(detail).getByText(/Secure Configuration of Enterprise Assets/)).toBeTruthy();
    expect(within(detail).getByText("nmap service scan of 203.0.113.5")).toBeTruthy();
    expect(within(detail).getByText("Disable telnetd and use SSH with key authentication.")).toBeTruthy();
  });

  it("flags an evidence link that points at no record", () => {
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(screen.getByText("Certificate expires within 30 days"));
    expect(within(screen.getByRole("region", { name: "Finding detail" })).getByText(/Missing: this link points at no evidence record/)).toBeTruthy();
  });

  it("says plainly when no finding is drafted", () => {
    renderScreen(<FindingsScreen />, fixtures.engagement);
    expect(screen.getByText("No findings drafted.")).toBeTruthy();
  });
});

const titles: Record<string, string> = {
  "FND-0001": "Telnet service exposed",
  "FND-0002": "TLS 1.0 accepted on 443",
  "FND-0003": "Missing security headers",
  "FND-0004": "Certificate expires within 30 days",
};

describe("Finding cases", () => {
  it("keeps severity provisional and requires evidence for a supported review", async () => {
    const payload = reviewScenario(fixtures.engagement);
    payload.engagement.finding_cases = [{
      id: "CASE-0001", title: "Shared configuration", reason: "Same application setting",
      member_ids: ["FND-0001", "FND-0002"], severity: "High", severity_reason: "", report: "",
      version: 1, report_version: 0, created_at: "", needs_report: true,
    }];
    payload.case_evidence = {
      "CASE-0001": { context: "current-evidence", current: false, evidence: [{ id: "EVD-0001", title: "Config snapshot" }] },
    };
    const calls: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "POST") calls.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify({ candidates: [], engagement: payload.engagement }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }));
    renderScreen(<FindingsScreen />, payload);
    expect(screen.getByText("High · Provisional")).toBeTruthy();
    const form = within(screen.getByRole("form", { name: "Evidence review" }));
    fireEvent.change(form.getByLabelText("Evidence outcome"), { target: { value: "supported" } });
    fireEvent.change(form.getByLabelText("What the evidence establishes"), { target: { value: "Configuration confirms the setting." } });
    const save = form.getByRole<HTMLButtonElement>("button", { name: "Save evidence review" });
    expect(save.disabled).toBe(true);
    fireEvent.click(form.getByRole("checkbox", { name: "EVD-0001 Config snapshot" }));
    fireEvent.click(save);
    await waitFor(() => expect(calls).toEqual([{
      action: "evidence-review", case_id: "CASE-0001", version: 1, context: "current-evidence",
      outcome: "supported", summary: "Configuration confirms the setting.", evidence_ids: ["EVD-0001"],
    }]));
  });

  it("keeps an unsaved report draft when an evidence review is saved, and drops it when the report changes", () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ candidates: [] }), { status: 200, headers: { "content-type": "application/json" } })));
    const finding = reviewScenario(fixtures.engagement).engagement.findings[0];
    const held = {
      id: "CASE-0001", title: "Shared configuration", reason: "Same application setting", member_ids: [finding.id, "FND-0002"],
      severity: "High", severity_reason: "", report: "", version: 1, report_version: 0, created_at: "", needs_report: true,
    };
    const panel = (own: FindingCase, context: string, current: boolean) => (
      <CasePanel finding={finding} cases={[own]} caseEvidence={{ "CASE-0001": { context, current, evidence: [] } }} onChanged={() => undefined} />
    );
    const report = () => screen.getByLabelText<HTMLTextAreaElement>("Unified report", { selector: "textarea" }).value;
    const { rerender } = render(panel(held, "first", false));
    fireEvent.change(screen.getByLabelText("Unified report", { selector: "textarea" }), { target: { value: "Draft text" } });

    const reviewed: FindingCase = {
      ...held, version: 2,
      evidence_review: { outcome: "supported", summary: "Shown by the probe.", evidence_ids: [], reviewer: "analyst", reviewed_at: "2026-12-07T00:00:00Z" },
    };
    rerender(panel(reviewed, "first", true));
    expect(screen.getByText("High · Evidence reviewed")).toBeTruthy();
    expect(screen.getByLabelText<HTMLTextAreaElement>("What the evidence establishes").value).toBe("Shown by the probe.");
    expect(report()).toBe("Draft text");

    rerender(panel({ ...reviewed, version: 3, report_version: 3, report: "Saved elsewhere" }, "second", false));
    expect(report()).toBe("Saved elsewhere");
    expect(screen.getByText("High · Provisional")).toBeTruthy();
    expect(screen.getByText(/changed. Review it again/)).toBeTruthy();
  });

  it("lists candidates and merges the ones picked with a reason", async () => {
    const calls: Array<{ method: string; path: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ method: init?.method ?? "GET", path: String(url), body: init?.body ? JSON.parse(String(init.body)) : undefined });
        const body = String(url).includes("finding-candidates")
          ? { finding_id: "FND-0001", total: 1, strong: 1, candidates: [{ finding_id: "FND-0002", title: "Same bug", severity: "High", vuln_class: "x", summary: "", score: 7, tier: "strong", hit_reasons: ["same vulnerability class", "asset overlap"], case_id: "" }] }
          : { engagement: reviewScenario(fixtures.engagement).engagement, defects: { reports: 4, defects: 3, cases: 1 } };
        return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
      }),
    );
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    const list = await screen.findByRole("list", { name: "Candidates" });
    expect(within(list).getByText("strong")).toBeTruthy();
    const merge = screen.getByRole("button", { name: "Merge selected" }) as HTMLButtonElement;
    expect(merge.disabled).toBe(true);
    fireEvent.click(within(list).getByRole("checkbox"));
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "same /search parameter" } });
    fireEvent.click(merge);
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({ action: "merge", finding_ids: ["FND-0001", "FND-0002"], reason: "same /search parameter" });
  });

  it("shows judge verdicts as proposals and merges only on the second press", async () => {
    const calls: Array<{ method: string; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        calls.push({ method: init?.method ?? "GET", body });
        const reply = String(url).includes("finding-candidates")
          ? { finding_id: "FND-0001", total: 1, strong: 1, candidates: [{ finding_id: "FND-0002", title: "Same bug", severity: "High", vuln_class: "x", summary: "", score: 7, tier: "strong", hit_reasons: ["asset overlap"], case_id: "" }] }
          : body?.action === "review"
            ? { verdicts: [{ finding_id: "FND-0001", other_id: "FND-0002", verdict: "merged", reason: "One query builder", root_cause_evidence: "Endpoint: /s; Parameter: q; Missing check: binding" }] }
            : { engagement: reviewScenario(fixtures.engagement).engagement, defects: { reports: 4, defects: 3, cases: 1 } };
        return new Response(JSON.stringify(reply), { status: 200, headers: { "content-type": "application/json" } });
      }),
    );
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    fireEvent.click(await screen.findByRole("button", { name: "Ask the judge" }));
    const list = await screen.findByRole("list", { name: "Judge verdicts" });
    expect(within(list).getByText("merged")).toBeTruthy();
    expect(calls.filter((call) => call.method === "POST").map((call) => (call.body as { action: string }).action)).toEqual(["review"]);
    fireEvent.click(screen.getByRole("button", { name: "Merge the pairs the judge approved" }));
    await waitFor(() => expect(calls.filter((call) => call.method === "POST")).toHaveLength(2));
    expect(calls.filter((call) => call.method === "POST")[1].body).toEqual({
      action: "merge",
      finding_ids: ["FND-0001", "FND-0002"],
      reason: "Endpoint: /s; Parameter: q; Missing check: binding",
    });
  });
});

describe("Finding retests", () => {
  it("saves the proof, replays it and lists the verdict with its evidence", async () => {
    const calls: Array<{ method: string; body: unknown }> = [];
    const scenario = reviewScenario(fixtures.engagement);
    scenario.engagement.findings[0] = { ...scenario.engagement.findings[0], poc_exchange_id: "X-1" };
    scenario.engagement.finding_retests = [
      { id: "RT-0001", finding_id: scenario.engagement.findings[0].id, verdict: "fixed", summary: "Proof no longer works", evidence: "Replay returned 404", notes: "", method: "replay", snapshot: {}, created_at: "", requested_by: "analyst" },
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ method: init?.method ?? "GET", body: init?.body ? JSON.parse(String(init.body)) : undefined });
        const body = String(url).includes("finding-candidates") ? { finding_id: "x", total: 0, strong: 0, candidates: [] } : { engagement: scenario.engagement };
        return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
      }),
    );
    renderScreen(<FindingsScreen />, scenario);
    const list = await screen.findByRole("list", { name: "Retests" });
    expect(within(list).getByText("fixed")).toBeTruthy();
    expect(within(list).getByText("Replay returned 404")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Replay the proof request" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({ finding_id: scenario.engagement.findings[0].id, action: "run", notes: "" });
  });

  it("keeps the replay button off until a proof exchange is saved", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ finding_id: "x", total: 0, strong: 0, candidates: [] }), { status: 200, headers: { "content-type": "application/json" } })));
    renderScreen(<FindingsScreen />, reviewScenario(fixtures.engagement));
    const button = (await screen.findByRole("button", { name: "Replay the proof request" })) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });
});

describe("Remediation status from the report", () => {
  afterEach(() => vi.unstubAllGlobals());

  const detail = () => within(screen.getByRole("region", { name: "Finding detail" }));

  it("opens the finding the URL names, says its status in words and puts focus on it", () => {
    vi.stubGlobal("scrollTo", vi.fn());
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings#FND-0003", state: { fromReport: true } });
    const heading = detail().getByRole("heading", { level: 2 });
    expect(heading.textContent).toBe("Telnet service exposed on 192.0.2.31");
    expect(document.activeElement).toBe(heading);
    const status = within(screen.getByRole("region", { name: "Remediation status" }));
    expect(status.getByText("Fixed, awaiting retest.")).toBeTruthy();
    expect(status.getByText("A fix is reported; no retest has confirmed it.")).toBeTruthy();
    expect(status.getByText("No retest recorded.")).toBeTruthy();
  });

  it("names the newest retest and its verdict", () => {
    vi.stubGlobal("scrollTo", vi.fn());
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings#FND-0004" });
    const status = within(screen.getByRole("region", { name: "Remediation status" }));
    expect(status.getByText("Resolved.")).toBeTruthy();
    expect(status.getByText("fixed")).toBeTruthy();
    expect(status.getByText(/TLSv1.0 refused/)).toBeTruthy();
  });

  it("goes back to the report through history when the report opened the finding", () => {
    vi.stubGlobal("scrollTo", vi.fn());
    const back = vi.spyOn(window.history, "back").mockImplementation(() => undefined);
    const { go } = renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings#FND-0003", state: { fromReport: true } });
    fireEvent.click(screen.getByRole("link", { name: "Back to report" }));
    expect(back).toHaveBeenCalledTimes(1);
    expect(go).not.toHaveBeenCalled();
    back.mockRestore();
  });

  it("offers no way back to a report the reader did not come from", () => {
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings" });
    expect(screen.queryByRole("link", { name: "Back to report" })).toBeNull();
  });

  it("keeps the chosen finding in the URL", () => {
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings", state: { fromReport: true } });
    fireEvent.click(screen.getByRole("link", { name: "Session cookie lacks the SameSite attribute" }));
    expect(window.location.hash).toBe("#FND-0007");
    expect(window.history.state).toEqual({ fromReport: true });
    expect(screen.getByRole("link", { name: /Session cookie lacks the SameSite attribute/ }).closest("tr")?.getAttribute("aria-current")).toBe("true");
  });

  it("filters by remediation status and keeps the filter and sort for the tab", () => {
    const view = renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings" }).view;
    fireEvent.click(screen.getByRole("button", { name: "Resolved (2)" }));
    expect(order()).toEqual(["FND-0004", "FND-0006"]);
    fireEvent.click(within(screen.getByRole("columnheader", { name: /Title/ })).getByRole("button"));
    expect(order()).toEqual(["FND-0006", "FND-0004"]);
    view.unmount();
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), { url: "/findings", session: "keep" });
    expect(screen.getByRole("button", { name: "Resolved (2)" }).getAttribute("aria-pressed")).toBe("true");
    expect(order()).toEqual(["FND-0006", "FND-0004"]);
  });

  it("never hides the finding a link names behind the remembered filter", () => {
    vi.stubGlobal("scrollTo", vi.fn());
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement), {
      url: "/findings#FND-0001",
      session: { "redteam.findings.view": JSON.stringify({ sorting: [{ id: "severity", desc: true }], filter: "resolved" }) },
    });
    expect(screen.getByRole("button", { name: "All (8)" }).getAttribute("aria-pressed")).toBe("true");
    expect(detail().getByRole("heading", { level: 2 }).textContent).toBe("SQL injection in the order search on shop.example.test");
  });

  it("labels each cell with its column for the phone layout", () => {
    renderScreen(<FindingsScreen />, readingScenario(fixtures.engagement));
    const cells = within(screen.getAllByTestId("finding-row")[0]).getAllByRole("cell");
    expect(cells.map((cell) => cell.getAttribute("data-l"))).toEqual(["Severity", "ID", "Title", "Status", "Evidence", "Mappings"]);
  });
});
