// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setFallback } from "@/api/client";
import type { ExecutionNode, HealthEntry, NodeSetup } from "@/api/types";
import { payloadWith, renderScreen, stubFetch } from "../settings/testkit";
import { parseHostKey } from "./form";
import { NodesScreen } from "./NodesScreen";


afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setFallback(null);
});

// A well-formed ssh-ed25519 public key blob: length-prefixed type name, then key bytes.
const BLOB = btoa(`\0\0\0\u000bssh-ed25519\0\0\0 ${"k".repeat(32)}`);
const KEY = `ssh-ed25519 ${BLOB}`;

function checks(pattern: string): HealthEntry[] {
  return [...pattern].map((mark, index) => ({
    at: new Date(Date.UTC(2026, 10, 6, index)).toISOString(),
    ok: mark === "o",
    status: mark === "o" ? "ready" : "unreachable",
    available_tools: mark === "o" ? ["nmap", "nuclei"] : [],
    missing_tools: mark === "o" ? ["prowler"] : [],
    warnings: [],
  }));
}

function node(extra: Partial<ExecutionNode> = {}): ExecutionNode {
  const base: Omit<ExecutionNode, "health_history"> = {
    id: "EXN-0001",
    name: "kali-lab-01",
    runner_type: "ssh",
    address: "203.0.113.20",
    username: "redteam",
    os_label: "Kali Linux",
    working_directory: "/opt/redteam",
    allowed_tools: [],
    available_tools: { nmap: "7.95", nuclei: "3.4" },
    missing_tools: ["prowler"],
    last_health_check: {},
    health_check: "whoami",
    max_runtime_seconds: 300,
    status: "ready",
    notes: "",
    port: 22,
    identity_file: "/home/user/.ssh/node",
    known_hosts_file: "/engagements/demo/execution-nodes/EXN-0001/known_hosts",
    data_root: "/opt/redteam/data",
    binaries: {},
    images: [],
    run_user: "1001:1001",
  };
  return { ...base, health_history: checks("oooxoooooo"), ...extra };
}

function withNodes(...nodes: ExecutionNode[]) {
  return payloadWith((payload) => {
    payload.engagement.execution_nodes = nodes;
  });
}

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("Nodes", () => {
  it("shows one card per node with status, 30 bars, tools matched and run user", () => {
    renderScreen(<NodesScreen />, withNodes(node(), node({ id: "EXN-0002", name: "cloud-audit-01", status: "mismatch", health_history: [] })));
    const card = screen.getByRole("article", { name: "kali-lab-01" });
    expect(within(card).getByText("READY")).toBeTruthy();
    expect(card.querySelectorAll("[data-check]")).toHaveLength(30);
    expect(card.querySelectorAll('[data-check="ok"]')).toHaveLength(9);
    expect(card.querySelectorAll('[data-check="failed"]')).toHaveLength(1);
    expect(card.querySelectorAll('[data-check="none"]')).toHaveLength(20);
    expect(within(card).getByLabelText("Last 10 checks: 9 passed, 1 did not")).toBeTruthy();
    expect(within(card).getByText("2")).toBeTruthy();
    expect(within(card).getByText("1001:1001")).toBeTruthy();
    expect(within(screen.getByRole("article", { name: "cloud-audit-01" })).getByText("MISMATCH")).toBeTruthy();
  });

  it("Check now posts the node id and reports the result", async () => {
    const calls = stubFetch(() => ({ body: { node: node(), result: { ok: true, available_tools: { nmap: "7.95" }, missing_tools: [], warnings: [] } } }));
    const view = renderScreen(<NodesScreen />, withNodes(node()));
    fireEvent.click(screen.getByRole("button", { name: "Check kali-lab-01 now" }));
    await waitFor(() => expect(view.notices).toHaveLength(1));
    expect(calls).toEqual([{ method: "POST", path: "/api/node-check", body: { id: "EXN-0001" } }]);
    expect(view.notices[0].title).toBe("kali-lab-01 checked");
    expect(view.refresh).toHaveBeenCalled();
  });

  it("refuses a hostname address on the client and posts nothing", async () => {
    const calls = stubFetch();
    renderScreen(<NodesScreen />, withNodes());
    fireEvent.click(screen.getByRole("button", { name: "Add node" }));
    fireEvent.click(screen.getByRole("button", { name: "Enter a prepared node by hand" }));
    fill("Name", "kali-lab-02");
    fill("Address", "kali.lab.example");
    fill("SSH user", "redteam");
    fill("Identity file", "/home/user/.ssh/node");
    fill("Host key", `203.0.113.30 ${KEY}`);
    fireEvent.click(within(screen.getByRole("form", { name: "Add node" })).getByRole("button", { name: "Add node" }));
    expect(await screen.findByText("An execution node address must be an IP literal; hostnames are never resolved.")).toBeTruthy();
    expect(calls).toHaveLength(0);
  });

  it("posts the node body with the pinned key taken from a pasted ssh-keyscan line", async () => {
    const calls = stubFetch(() => ({ body: { node: node({ id: "EXN-0002", name: "kali-lab-02" }) } }));
    const view = renderScreen(<NodesScreen />, withNodes());
    fireEvent.click(screen.getByRole("button", { name: "Add node" }));
    fireEvent.click(screen.getByRole("button", { name: "Enter a prepared node by hand" }));
    fill("Name", "kali-lab-02");
    fill("Address", "203.0.113.30");
    fill("SSH port", "2222");
    fill("SSH user", "redteam");
    fill("Identity file", "/home/user/.ssh/node");
    fill("Working directory", "/opt/redteam");
    fill("Host key", `# 203.0.113.30:2222 SSH-2.0-OpenSSH_9.6\n[203.0.113.30]:2222 ${KEY}\n`);
    fireEvent.click(within(screen.getByRole("form", { name: "Add node" })).getByRole("button", { name: "Add node" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toEqual({
      method: "POST",
      path: "/api/nodes",
      body: {
        name: "kali-lab-02",
        address: "203.0.113.30",
        username: "redteam",
        port: 2222,
        identity_file: "/home/user/.ssh/node",
        os_label: "Ubuntu 24.04",
        notes: "",
        working_directory: "/opt/redteam",
        host_key: KEY,
      },
    });
    await waitFor(() => expect(view.notices[0]?.title).toBe("kali-lab-02 added"));
  });

  it("edits a node by id, leaving the pinned key alone when the connection is unchanged", async () => {
    const calls = stubFetch(() => ({ body: { node: node({ name: "kali-renamed" }) } }));
    renderScreen(<NodesScreen />, withNodes(node()));
    fireEvent.click(screen.getByRole("button", { name: "Edit kali-lab-01" }));
    fill("Name", "kali-renamed");
    fireEvent.click(screen.getByRole("button", { name: "Save node" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({
      id: "EXN-0001",
      name: "kali-renamed",
      address: "203.0.113.20",
      username: "redteam",
      port: 22,
      identity_file: "/home/user/.ssh/node",
      os_label: "Kali Linux",
      notes: "",
      working_directory: "/opt/redteam",
      data_root: "/opt/redteam/data",
    });
  });

  it("asks for a host key when an edit moves the address", async () => {
    const calls = stubFetch();
    renderScreen(<NodesScreen />, withNodes(node()));
    fireEvent.click(screen.getByRole("button", { name: "Edit kali-lab-01" }));
    fill("Address", "203.0.113.21");
    fireEvent.click(screen.getByRole("button", { name: "Save node" }));
    expect(await screen.findByText("Give the node's host key (or a known_hosts file) for its address and port.")).toBeTruthy();
    expect(calls).toHaveLength(0);
  });

  it("shows the server's refusal and keeps the form", async () => {
    stubFetch(() => ({ status: 400, body: { error: "The SSH key file /x does not exist on the console host." } }));
    renderScreen(<NodesScreen />, withNodes());
    fireEvent.click(screen.getByRole("button", { name: "Add node" }));
    fireEvent.click(screen.getByRole("button", { name: "Enter a prepared node by hand" }));
    fill("Name", "n");
    fill("Address", "203.0.113.31");
    fill("SSH user", "redteam");
    fill("Identity file", "/x");
    fill("Host key", KEY);
    fireEvent.click(within(screen.getByRole("form", { name: "Add node" })).getByRole("button", { name: "Add node" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The SSH key file /x does not exist on the console host.");
  });
});

function setup(extra: Partial<NodeSetup> = {}): NodeSetup {
  return {
    kind: "add",
    name: "node-01",
    started_at: "2026-11-06T10:00:00+00:00",
    state: "running",
    step: 2,
    steps: ["Sign in and check the machine", "Copy the setup files", "Install the tools", "Check the node"],
    detail: "Installing nmap 7.94 (3 of 21)",
    error: "",
    failed: [],
    node_id: "",
    ready: false,
    warnings: [],
    next_step: "Tools stay off until you turn on Allow tool execution.",
    ...extra,
  };
}

const MACHINE = { key: KEY, fingerprint: "SHA256:abc", compare: "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", changes: ["installs Docker"], name: "node-01" };

/** Opens Add node and gets as far as the fingerprint and password. */
async function reachPassword() {
  fireEvent.click(screen.getByRole("button", { name: "Add node" }));
  fill("Address", "203.0.113.30");
  fill("User", "tester");
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  await screen.findByText("SHA256:abc");
}

describe("Node setup", () => {
  it("shows the fingerprint and the changes before it sends a password, then follows the setup", async () => {
    const calls = stubFetch((call) => ({ body: call.path === "/api/node-host-key" ? MACHINE : { job: setup() } }));
    renderScreen(<NodesScreen />, withNodes());
    await reachPassword();
    expect(calls).toEqual([{ method: "POST", path: "/api/node-host-key", body: { address: "203.0.113.30", port: 22, username: "tester" } }]);
    expect(screen.getByText("installs Docker")).toBeTruthy();
    fill("Password of tester", "typed once");
    fireEvent.click(screen.getByRole("button", { name: "It matches: set up" }));
    await screen.findByText(/Installing nmap 7\.94/);
    expect(calls[1]).toEqual({
      method: "POST",
      path: "/api/node-setup",
      body: { name: "node-01", address: "203.0.113.30", port: 22, username: "tester", host_key: KEY, password: "typed once" },
    });
    expect((screen.getByLabelText("Password of tester") as HTMLInputElement).value).toBe("");
  });

  it("keeps the form for another try when the machine refused the password", async () => {
    const error = "The machine did not accept that password for tester. Check the user and type it again.";
    stubFetch((call) => ({ body: call.path === "/api/node-host-key" ? MACHINE : { job: setup({ state: "failed", step: 0, error }) } }));
    renderScreen(<NodesScreen />, withNodes());
    await reachPassword();
    fireEvent.click(screen.getByRole("button", { name: "It matches: set up" }));
    expect((await screen.findByRole("alert")).textContent).toBe(error);
    expect(screen.getByText("SHA256:abc")).toBeTruthy();
  });

  it("shows a setup from the payload with what did not install, and closes it", () => {
    const job = setup({ state: "done", step: 3, node_id: "EXN-0001", failed: ["nuclei: download failed"], warnings: ["nuclei: node manifest entry differs."] });
    renderScreen(<NodesScreen />, payloadWith((payload) => {
      payload.engagement.execution_nodes = [node()];
      payload.node_setup = job;
    }));
    expect(screen.getByText("node-01 is not ready")).toBeTruthy();
    expect(screen.getByText("Not installed: nuclei: download failed")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByText("node-01 is not ready")).toBeNull();
  });

  it("updates a node with its id and password only", async () => {
    const calls = stubFetch(() => ({ body: { job: setup({ kind: "update", name: "kali-lab-01", node_id: "EXN-0001" }) } }));
    renderScreen(<NodesScreen />, withNodes(node({ status: "mismatch" })));
    fireEvent.click(screen.getByRole("button", { name: "Update kali-lab-01" }));
    fill("Password of redteam", "typed once");
    fireEvent.click(screen.getByRole("button", { name: "Update" }));
    expect(await screen.findByText("Updating kali-lab-01")).toBeTruthy();
    expect(calls).toEqual([{ method: "POST", path: "/api/node-setup", body: { id: "EXN-0001", password: "typed once" } }]);
  });

  it("removes a node only after a confirmation and lists what stays on the machine", async () => {
    const calls = stubFetch(() => ({ body: { node: node(), left: [{ what: "The tools", clear: "sudo rm -rf /opt/redteam" }] } }));
    renderScreen(<NodesScreen />, withNodes(node()));
    fireEvent.click(screen.getByRole("button", { name: "Remove kali-lab-01" }));
    expect(calls).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Remove node" }));
    expect(await screen.findByText("sudo rm -rf /opt/redteam")).toBeTruthy();
    expect(calls).toEqual([{ method: "POST", path: "/api/node-remove", body: { id: "EXN-0001" } }]);
  });
});

describe("host key parsing", () => {
  it("takes the key for the node address from several ssh-keyscan lines", () => {
    const rsa = btoa(`\0\0\0\u0007ssh-rsa\0\0\0 ${"r".repeat(32)}`);
    const text = `203.0.113.20 ssh-rsa ${rsa}\n203.0.113.20 ${KEY}\n203.0.113.99 ssh-ed25519 ${BLOB}`;
    expect(parseHostKey(text, "203.0.113.20")).toBe(KEY);
  });

  it("refuses a key scanned from another address, a malformed key and an empty paste", () => {
    expect(() => parseHostKey(`203.0.113.99 ${KEY}`, "203.0.113.20")).toThrow(/not the node address/);
    expect(() => parseHostKey("203.0.113.20 ssh-ed25519 AAAA", "203.0.113.20")).toThrow(/Paste a public host key/);
    expect(() => parseHostKey("# only a comment", "203.0.113.20")).toThrow(/Paste a public host key/);
  });
});
