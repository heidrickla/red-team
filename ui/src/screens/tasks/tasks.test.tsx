// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { EngagementPayload } from "@/api/types";
import { formValues, initialValues } from "@/fields";
import type { FieldSpec } from "@/fields/types";
import { ShellContext, type ShellContextValue } from "@/shell/context";

import { buildRows, hostsOf, readinessOn } from "./model";
import { TasksScreen } from "./TasksScreen";
import { activePayload, demoPayload, run, tool } from "./testing";

interface Posted {
  path: string;
  body: Record<string, unknown>;
}

let posted: Posted[] = [];

function reply(path: string, body: Record<string, unknown>): unknown {
  if (path === "/api/tool-prepare") {
    return { job: run(String(body.tool), "pending") };
  }
  if (path === "/api/tool-approve") {
    const ids = (body.ids as string[] | undefined) ?? [String(body.id)];
    return { jobs: ids.map((id) => ({ ...run("nmap", "running"), id })) };
  }
  return { job: run("nmap", "discarded") };
}

beforeEach(() => {
  posted = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body ?? "{}")) as Record<string, unknown>;
      posted.push({ path, body });
      return new Response(JSON.stringify(reply(path, body)), { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderScreen(payload: EngagementPayload) {
  const value: ShellContextValue = {
    engagement: { data: payload, error: undefined, refresh: vi.fn(), apply: vi.fn() },
    go: vi.fn(),
    notify: vi.fn(),
  };
  render(
    <ShellContext.Provider value={value}>
      <TasksScreen />
    </ShellContext.Provider>,
  );
  return value;
}

function taskRows(): string[] {
  return Array.from(document.querySelectorAll<HTMLTableRowElement>("tr[data-row]")).map((row) => row.dataset.row ?? "");
}

function rowOf(name: string): HTMLTableRowElement {
  const row = document.querySelector<HTMLTableRowElement>(`tr[data-row="${name}"]`);
  if (!row) throw new Error(`No row ${name}`);
  return row;
}

describe("rows from the catalog", () => {
  it("lists all 34 catalog tools exactly once, each in a design group, plus the four checkpoints", () => {
    const payload = demoPayload();
    expect(payload.tools).toHaveLength(34);
    const rows = buildRows(payload);
    const tools = rows.filter((row) => row.kind === "tool").map((row) => row.name);
    expect(tools.sort()).toEqual(payload.tools.map((item) => item.name).sort());
    expect(new Set(tools).size).toBe(34);
    expect(rows).toHaveLength(38);
    const ids = new Set<string>(payload.task_groups.map((group) => group.id));
    expect(rows.every((row) => ids.has(row.group))).toBe(true);
  });

  it("orders the groups as the design does, Engagement first with its checkpoints and native tasks", () => {
    const payload = demoPayload();
    const rows = buildRows(payload);
    const order = [...new Set(rows.map((row) => row.group))];
    expect(order).toEqual(payload.task_groups.map((group) => group.id));
    expect(rows.filter((row) => row.group === "engagement").map((row) => row.name)).toEqual([
      "Confirm scope",
      "Review evidence",
      "Review findings",
      "mitre-attack",
      "report-builder",
      "Review report",
    ]);
    const group = (name: string) => rows.find((row) => row.name === name)?.group;
    expect(group("kube-bench")).toBe("kubernetes");
    expect(group("burp-suite")).toBe("imports");
    expect(group("bloodhound")).toBe("active-directory");
    expect(group("gitleaks")).toBe("supply-chain");
    expect(group("testssl")).toBe("tls");
  });

  it("groups by the payload's task_groups, not the catalog category", () => {
    const payload = demoPayload();
    const network = payload.task_groups.find((group) => group.id === "network")!;
    const recon = payload.task_groups.find((group) => group.id === "recon")!;
    network.tools = network.tools.filter((name) => name !== "naabu");
    recon.tools.push("naabu");
    const row = buildRows(payload).find((item) => item.name === "naabu");
    expect(row?.group).toBe("recon");
    expect(row?.groupLabel).toBe("Recon");
    expect(tool(payload, "naabu").category).not.toBe("recon");
  });

  it("shows the console host's hostname in the host choice", () => {
    const payload = activePayload(["nmap"]);
    expect(hostsOf(payload)[0].detail).toBe("redteam-console");
  });

  it("renders every catalog tool as exactly one row", () => {
    const payload = demoPayload();
    renderScreen(payload);
    const names = taskRows();
    for (const item of payload.tools) {
      expect(names.filter((name) => name === item.name)).toHaveLength(1);
    }
    expect(names).toHaveLength(38);
    for (const group of payload.task_groups) {
      expect(screen.getByRole("row", { name: group.label })).toBeTruthy();
    }
  });
});

describe("filters and search", () => {
  it("narrows to what can run now, what has results and what needs install", () => {
    const payload = activePayload(["nmap"]);
    payload.tool_runs = [run("tcp-connect", "completed")];
    renderScreen(payload);
    const bar = screen.getByRole("group", { name: "Filter tasks" });

    fireEvent.click(within(bar).getByRole("button", { name: /^Can run now/ }));
    let names = taskRows();
    expect(names).toEqual(expect.arrayContaining(["tcp-connect", "nmap", "burp-suite", "Confirm scope"]));
    expect(names).not.toContain("naabu");
    expect(names).not.toContain("Review report");

    fireEvent.click(within(bar).getByRole("button", { name: /^Has results/ }));
    expect(taskRows()).toEqual(["tcp-connect"]);

    fireEvent.click(within(bar).getByRole("button", { name: /^Needs install/ }));
    names = taskRows();
    expect(names).toEqual(expect.arrayContaining(["naabu", "prowler", "httpx"]));
    expect(names).not.toContain("nmap");
    expect(names).not.toContain("tcp-connect");
    expect(names).not.toContain("burp-suite");
    expect(names).not.toContain("Confirm scope");

    fireEvent.click(within(bar).getByRole("button", { name: /^All/ }));
    expect(taskRows()).toHaveLength(38);
    fireEvent.change(screen.getByLabelText("Find a task or tool"), { target: { value: "nucl" } });
    expect(taskRows()).toEqual(["nuclei"]);
  });
});

describe("the row form", () => {
  it("renders nmap's fields through FieldForm and posts its values() with the chosen host", async () => {
    const payload = activePayload(["nmap"]);
    renderScreen(payload);
    fireEvent.click(within(rowOf("nmap")).getByRole("button", { name: "Run" }));
    const form = screen.getByRole("region", { name: "nmap form" });
    expect((within(form).getByLabelText("Target IP") as HTMLInputElement).value).toBe("203.0.113.5");
    expect(within(form).getByText("In scope: authorized 203.0.113.5")).toBeTruthy();
    expect(form.querySelector('[data-field="ports"][data-kind="ports"]')).toBeTruthy();
    const kali = within(form).getByRole("radio", { name: /kali-lab-01/ }) as HTMLInputElement;
    expect(kali.checked).toBe(true);
    expect((within(form).getByRole("radio", { name: /Console host/ }) as HTMLInputElement).disabled).toBe(true);

    fireEvent.click(within(form).getByRole("button", { name: "Prepare" }));
    await waitFor(() => expect(posted).toHaveLength(1));

    const fields = tool(payload, "nmap").runtime.fields.run as FieldSpec[];
    const context = {
      workingTarget: "203.0.113.5",
      allowedAssets: ["203.0.113.5"],
      assets: [],
      runs: [],
      nodeDataRoot: "/opt/redteam/data",
      hostLabel: "kali-lab-01",
    };
    const expected = formValues(fields, initialValues(fields, context), context);
    expect(expected).toEqual({ target: "203.0.113.5", ports: "22,80,443" });
    expect(posted[0]).toEqual({
      path: "/api/tool-prepare",
      body: { tool: "nmap", action: "run", node_id: "kali-lab-01", options: expected },
    });
  });

  it("refuses to post while a required field is invalid", async () => {
    const payload = activePayload(["nmap"]);
    payload.working_target = "";
    renderScreen(payload);
    fireEvent.click(within(rowOf("nmap")).getByRole("button", { name: "Run" }));
    const form = screen.getByRole("region", { name: "nmap form" });
    fireEvent.click(within(form).getByRole("button", { name: "Prepare" }));
    expect(await within(form).findByText("Correct the fields marked above, then prepare again.")).toBeTruthy();
    expect(posted).toHaveLength(0);
  });

  it("prepares the selected rows with their default inputs on a ready host", async () => {
    renderScreen(activePayload(["nmap"]));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select tcp-connect" }));
    fireEvent.click(screen.getByRole("button", { name: /^Prepare selected/ }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0].body).toEqual({
      tool: "tcp-connect",
      action: "run",
      node_id: "",
      options: { target: "203.0.113.5", ports: "22,80,443" },
    });
  });
});

describe("approval cards", () => {
  it("shows a prepared run's command and starts it through the approve route", async () => {
    const payload = activePayload(["nmap"]);
    const pending = run("nmap", "pending", {
      node_id: "kali-lab-01",
      host: "kali-lab-01",
      steps: [
        {
          argv: ["nmap", "-sT", "-Pn", "-p", "22,80,443", "-oX", "nmap.xml", "203.0.113.5"],
          outputs: [],
          timeout: 600,
          ok_exit_codes: [0],
          env: {},
          container: "",
        },
      ],
    });
    payload.tool_runs = [pending];
    renderScreen(payload);
    const card = screen.getByRole("article", { name: "Run nmap on kali-lab-01" });
    expect(within(card).getByText("nmap -sT -Pn -p 22,80,443 -oX nmap.xml 203.0.113.5")).toBeTruthy();
    expect(within(card).getByText(/Prepared by avery/)).toBeTruthy();
    fireEvent.click(within(card).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toEqual({ path: "/api/tool-approve", body: { id: pending.id } });

    fireEvent.click(within(card).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[1]).toEqual({ path: "/api/tool-discard", body: { id: pending.id } });
    expect(within(rowOf("nmap")).getByText("Awaiting approval")).toBeTruthy();
  });

  it("describes a built-in run by its values, since it starts no external program", () => {
    const payload = activePayload(["tcp-connect"]);
    payload.tool_runs = [run("tcp-connect", "pending", { options: { target: "192.0.2.10", ports: [22, 80] } })];
    renderScreen(payload);
    const card = screen.getByRole("article", { name: /^Run tcp-connect on / });
    expect(within(card).getByText("Runs inside the console; no external program starts.")).toBeTruthy();
    expect(within(card).getByText("target: 192.0.2.10")).toBeTruthy();
    expect(within(card).getByText("ports: 22, 80")).toBeTruthy();
    expect(within(card).queryByText(/no resolved command/)).toBeNull();
  });

  it("approves several prepared runs as one batch", async () => {
    const payload = activePayload(["nmap"]);
    payload.tool_runs = [run("nmap", "pending"), run("tcp-connect", "pending")];
    renderScreen(payload);
    fireEvent.click(screen.getByRole("button", { name: "Approve all" }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0].path).toBe("/api/tool-approve");
    expect((posted[0].body.ids as string[]).sort()).toEqual(payload.tool_runs.map((item) => item.id).sort());
  });
});

describe("readiness per host", () => {
  it("renders from hosts when the payload has them", () => {
    const payload = activePayload([]);
    tool(payload, "nmap").runtime.hosts = [
      { id: "console", name: "Console host", kind: "console", ready: false, state: "needs", reason: "Needs nmap on the console host; saved output can still be imported here.", hostname: "redteam-console" },
      { id: "kali-lab-01", name: "kali-lab-01", kind: "node", ready: true, state: "ready", reason: "Verified on kali-lab-01: 7.94", hostname: "" },
    ];
    renderScreen(payload);
    const row = rowOf("nmap");
    const cells = row.querySelectorAll<HTMLElement>("[data-readiness]");
    expect(Array.from(cells).map((cell) => [cell.dataset.readiness, cell.textContent])).toEqual([
      ["needs", "Needs nmap"],
      ["ready", "Ready"],
    ]);
    expect(cells[1].title).toBe("Verified on kali-lab-01: 7.94");
  });

  it("labels each host's state from its readiness entry", () => {
    const payload = activePayload(["nmap"]);
    const hosts = hostsOf(payload);
    const [consoleHost, kali] = hosts;
    expect(readinessOn(tool(payload, "tcp-connect"), consoleHost).label).toBe("Ready");
    expect(readinessOn(tool(payload, "tcp-connect"), kali).label).toBe("console only");
    expect(readinessOn(tool(payload, "naabu"), consoleHost).label).toBe("Needs naabu");
    expect(readinessOn(tool(payload, "naabu"), kali).label).toBe("Needs naabu");
    expect(readinessOn(tool(payload, "nmap"), kali).label).toBe("Ready");
    expect(readinessOn(tool(payload, "burp-suite"), consoleHost).label).toBe("Import");
    expect(readinessOn(tool(payload, "burp-suite"), kali).label).toBe("console only");

    renderScreen(payload);
    const cells = rowOf("tcp-connect").querySelectorAll<HTMLElement>("[data-readiness]");
    expect(Array.from(cells).map((cell) => cell.textContent)).toEqual(["Ready", "console only"]);
  });
});
