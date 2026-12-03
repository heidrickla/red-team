// @vitest-environment jsdom
import { cleanup, fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import type { AuditEvent } from "@/api/types";
import { payloadWith, renderScreen } from "../settings/testkit";
import { AuditScreen } from "./AuditScreen";
import { filterEvents, NO_FILTER } from "./filter";


afterEach(cleanup);

const at = (minute: number) => new Date(Date.UTC(2026, 10, 6, 10, minute)).toISOString();
const LOG: AuditEvent[] = [
  { actor: "avery", action: "init-engagement", timestamp: at(0), details: { name: "Demo" } },
  { actor: "avery", action: "add-node", timestamp: at(5), details: { node_id: "EXN-0001", name: "kali-lab-01" } },
  { actor: "agent", action: "chat-message", timestamp: at(9), details: { goal: "scan the web tier" } },
  { actor: "avery", action: "check-node", timestamp: at(7), details: { node_id: "EXN-0001", ok: false } },
];

const rows = () => within(screen.getByRole("table", { name: "Audit log" })).getAllByRole("row").slice(1);
const actions = () => rows().map((row) => within(row).getAllByRole("cell")[2].textContent);

function show() {
  renderScreen(<AuditScreen />, payloadWith((payload) => {
    payload.engagement.audit_log = LOG;
  }));
}

describe("Audit log", () => {
  it("lists events newest first", () => {
    show();
    expect(actions()).toEqual(["chat-message", "check-node", "add-node", "init-engagement"]);
    expect(screen.getByRole("status").textContent).toBe("4 events");
  });

  it("filters by actor", () => {
    show();
    fireEvent.change(screen.getByLabelText("Filter by actor"), { target: { value: "agent" } });
    expect(actions()).toEqual(["chat-message"]);
    expect(screen.getByRole("status").textContent).toBe("1 of 4 events");
  });

  it("filters by action and combines it with the actor", () => {
    show();
    fireEvent.change(screen.getByLabelText("Filter by action"), { target: { value: "add-node" } });
    expect(actions()).toEqual(["add-node"]);
    fireEvent.change(screen.getByLabelText("Filter by actor"), { target: { value: "agent" } });
    expect(screen.getByText("No event matches these filters.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(rows()).toHaveLength(4);
  });

  it("searches the action, the actor and the details", () => {
    show();
    fireEvent.change(screen.getByLabelText("Search the audit log"), { target: { value: "web tier" } });
    expect(actions()).toEqual(["chat-message"]);
    fireEvent.change(screen.getByLabelText("Search the audit log"), { target: { value: "EXN-0001" } });
    expect(actions()).toEqual(["check-node", "add-node"]);
  });

  it("filterEvents is pure and keeps log order for equal times", () => {
    const same: AuditEvent[] = [
      { actor: "a", action: "first", timestamp: at(1), details: {} },
      { actor: "a", action: "second", timestamp: at(1), details: {} },
    ];
    expect(filterEvents(same, NO_FILTER).map((event) => event.action)).toEqual(["second", "first"]);
    expect(same.map((event) => event.action)).toEqual(["first", "second"]);
  });
});
