// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setFallback } from "@/api/client";
import { payloadWith, renderScreen, stubFetch } from "../settings/testkit";
import { classify, entryFor } from "./kinds";
import { ScopeScreen } from "./ScopeScreen";


afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setFallback(null);
});

const ENTRIES: Array<[string, string, string]> = [
  ["203.0.113.5", "ip", "IP"],
  ["203.0.113.0/28", "cidr", "CIDR"],
  ["domain:lab.example.com", "domain", "domain"],
  ["path:/srv/lab/artifacts", "path", "path"],
  ["image:registry.lab/app", "image", "image"],
  ["aws:111122223333", "aws", "aws"],
  ["ad:corp.lab.example", "ad", "ad"],
  ["k8s-node:worker-1", "k8s-node", "k8s-node"],
  ["fuzzing of the login form", "text", "text"],
];

const scoped = (missing: string[] = []) =>
  payloadWith((payload) => {
    payload.engagement.rules_of_engagement.allowed_assets = ENTRIES.map(([entry]) => entry);
    payload.engagement.guided_workflow.objective = "Map the lab";
    payload.workflow.missing = missing;
  });

describe("Scope", () => {
  it("shows a kind badge for every kind of authorized entry", () => {
    renderScreen(<ScopeScreen />, scoped());
    const list = screen.getByRole("list", { name: "Authorized targets" });
    for (const [entry, kind, label] of ENTRIES) {
      const row = list.querySelector(`[data-entry="${entry}"]`);
      expect(row, entry).toBeTruthy();
      const badge = row?.querySelector("[data-kind]");
      expect(badge?.getAttribute("data-kind")).toBe(kind);
      expect(badge?.textContent).toBe(label);
    }
  });

  it("classifies bare addresses as IP and keeps the stored form for the rest", () => {
    expect(classify("203.0.113.5")).toMatchObject({ kind: "ip", value: "203.0.113.5" });
    expect(classify("fe80::1")).toMatchObject({ kind: "ip" });
    expect(classify("203.0.113.0/28")).toMatchObject({ kind: "cidr", value: "203.0.113.0/28" });
    expect(entryFor("domain", " Lab.Example.COM ")).toBe("domain:lab.example.com");
    expect(entryFor("ip", "203.0.113.9")).toBe("203.0.113.9");
    expect(() => entryFor("aws", "1234")).toThrow(/Invalid aws target/);
  });

  it("adds and authorizes typed targets through the scope commands", async () => {
    const calls = stubFetch(() => ({ body: { ok: true, message: "203.0.113.9 is now in the authorized scope.", workflow: {}, engagement: {} } }));
    renderScreen(<ScopeScreen />, scoped());
    const form = screen.getByRole("form", { name: "Add authorized target" });
    fireEvent.change(within(form).getByLabelText("Entry"), { target: { value: "203.0.113.9" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add target" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ method: "POST", path: "/api/workflow-command", body: { command: "/add-target 203.0.113.9" } });
    expect(await within(form).findByText("203.0.113.9 is now in the authorized scope.")).toBeTruthy();
    fireEvent.change(within(form).getByLabelText("Kind"), { target: { value: "domain" } });
    fireEvent.change(within(form).getByLabelText("Entry"), { target: { value: "Lab.Example.com" } });
    fireEvent.click(within(form).getByRole("button", { name: "Authorize only" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1].body).toEqual({ command: "/allow domain:lab.example.com" });
  });

  it("removes an authorized target through /remove-target", async () => {
    const calls = stubFetch(() => ({ body: { ok: true, message: "203.0.113.5 is no longer in the authorized scope." } }));
    renderScreen(<ScopeScreen />, scoped());
    const list = screen.getByRole("list", { name: "Authorized targets" });
    fireEvent.click(within(list).getByRole("button", { name: "Remove 203.0.113.5" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ command: "/remove-target 203.0.113.5" });
    expect(within(list).queryByRole("button", { name: "Remove fuzzing of the login form" })).toBeNull();
  });

  it("refuses a malformed entry before sending it, and shows the server's refusal by the form", async () => {
    const calls = stubFetch(() => ({ body: { ok: false, message: "203.0.113.1 is blocklisted; remove the block before authorizing it." } }));
    renderScreen(<ScopeScreen />, scoped());
    const form = screen.getByRole("form", { name: "Add authorized target" });
    fireEvent.change(within(form).getByLabelText("Kind"), { target: { value: "aws" } });
    fireEvent.change(within(form).getByLabelText("Entry"), { target: { value: "12" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add target" }));
    expect(await within(form).findByText("Invalid aws target.")).toBeTruthy();
    expect(calls).toHaveLength(0);
    fireEvent.change(within(form).getByLabelText("Kind"), { target: { value: "ip" } });
    fireEvent.change(within(form).getByLabelText("Entry"), { target: { value: "203.0.113.1" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add target" }));
    expect(await within(form).findByText("203.0.113.1 is blocklisted; remove the block before authorizing it.")).toBeTruthy();
    expect(calls[0].body).toEqual({ command: "/add-target 203.0.113.1" });
  });

  it("saves the objective as a scope card", async () => {
    const calls = stubFetch(() => ({ body: scoped() }));
    renderScreen(<ScopeScreen />, scoped());
    fireEvent.change(screen.getByLabelText("Objective"), { target: { value: "Validate the web tier" } });
    fireEvent.click(screen.getByRole("button", { name: "Save objective" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ kind: "scope", fields: { objective: "Validate the web tier" } });
  });

  it("blocks and unblocks typed entries through /block and /remove-block", async () => {
    const payload = scoped();
    payload.engagement.agent_controls.blocklist = ["203.0.113.1", "credential dumping"];
    const calls = stubFetch(() => ({ body: { ok: true, message: "Done." } }));
    renderScreen(<ScopeScreen />, payload);
    const form = screen.getByRole("form", { name: "Add to Block list" });
    fireEvent.change(within(form).getByLabelText("Kind"), { target: { value: "image" } });
    fireEvent.change(within(form).getByLabelText("Entry"), { target: { value: "registry.lab/prod-db" } });
    fireEvent.click(within(form).getByRole("button", { name: "Block" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({ method: "POST", path: "/api/workflow-command", body: { command: "/block image:registry.lab/prod-db" } });
    const list = screen.getByRole("list", { name: "Block list" });
    fireEvent.click(within(list).getByRole("button", { name: "Remove 203.0.113.1" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1].body).toEqual({ command: "/remove-block 203.0.113.1" });
    expect(within(list).queryByRole("button", { name: "Remove credential dumping" })).toBeNull();
  });

  it("confirms scope through the workflow command route", async () => {
    const calls = stubFetch(() => ({ body: { workflow: { label: "Tools", question: "Scope confirmed." } } }));
    const view = renderScreen(<ScopeScreen />, scoped());
    fireEvent.click(screen.getByRole("button", { name: "Confirm scope" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Tools: Scope confirmed."));
    expect(calls).toEqual([{ method: "POST", path: "/api/workflow-command", body: { command: "/confirm-scope" } }]);
    expect(view.refresh).toHaveBeenCalled();
  });

  it("will not offer to confirm while the objective or a target is missing", () => {
    renderScreen(<ScopeScreen />, scoped(["Objective"]));
    expect((screen.getByRole("button", { name: "Confirm scope" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/Missing before it can be confirmed: Objective/)).toBeTruthy();
  });
});
