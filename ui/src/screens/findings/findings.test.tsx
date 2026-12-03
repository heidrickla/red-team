// @vitest-environment jsdom
import { cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { fixtures } from "@/api/fixtures";
import { reviewScenario } from "@/api/review-scenario";
import { FindingsScreen } from "@/screens/findings/FindingsScreen";
import { renderScreen } from "@/screens/report/harness";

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
