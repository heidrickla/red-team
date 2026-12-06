// @vitest-environment jsdom
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { EngagementPayload } from "@/api/types";
import { setFallback } from "@/api/client";
import { type Call, payloadWith, renderScreen, stubFetch } from "./testkit";
import { SettingsScreen } from "./SettingsScreen";


afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setFallback(null);
});

function open(panel: string, change: (payload: EngagementPayload) => void = () => {}) {
  const payload = payloadWith(change);
  const calls = stubFetch((call) => (call.path === "/api/chat" ? undefined : { body: { engagement: payload.engagement } }));
  const view = renderScreen(<SettingsScreen />, payload);
  fireEvent.click(screen.getByRole("tab", { name: panel }));
  return { ...view, calls, payload };
}

const posted = (calls: Call[]) => calls.filter((call) => call.method === "POST");

describe("Settings", () => {
  it("has the eight panels", () => {
    open("Agent autonomy");
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual([
      "Agent autonomy",
      "Admin authority",
      "AI provider",
      "Environment profile",
      "Log server",
      "Notifications",
      "Intercept rules",
      "MCP access",
    ]);
  });

  it("saves Agent autonomy to /api/agent-controls with the existing body", async () => {
    const { calls, payload, refresh } = open("Agent autonomy");
    const saveButton = screen.getByRole("button", { name: "Save autonomy controls" }) as HTMLButtonElement;
    expect(saveButton.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Autonomy mode"), { target: { value: "plan" } });
    fireEvent.click(screen.getByLabelText("Allow tool execution"));
    fireEvent.change(screen.getByLabelText("Actions per run"), { target: { value: "4" } });
    fireEvent.change(screen.getByLabelText("Agent allowlist"), { target: { value: "nmap\nnuclei" } });
    fireEvent.click(saveButton);
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    const controls = payload.engagement.agent_controls;
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/agent-controls",
      body: {
        autonomy_mode: "plan",
        require_approval_for_commands: controls.require_approval_for_commands,
        allow_tool_execution: true,
        allow_network_actions: controls.allow_network_actions,
        max_actions_per_run: 4,
        allowlist: "nmap\nnuclei",
        blocklist: controls.blocklist.join("\n"),
        notes: "",
      },
    });
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Autonomy controls saved."));
    expect(refresh).toHaveBeenCalled();
  });

  it("saves Admin authority to /api/admin-authority", async () => {
    const { calls } = open("Admin authority");
    fireEvent.change(screen.getByLabelText("Admin name"), { target: { value: "mira" } });
    fireEvent.click(screen.getByLabelText("Freeze, resume and stop need the admin"));
    fireEvent.click(screen.getByRole("button", { name: "Save admin authority" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/admin-authority",
      body: {
        admin_name: "mira",
        require_admin_for_approvals: true,
        require_admin_for_freeze_resume_stop: false,
        require_admin_for_execution: true,
        notes: "",
      },
    });
  });

  it("saves the AI provider with provider_type and the default instance only", async () => {
    const { calls } = open("AI provider", (payload) => {
      payload.engagement.ai_settings = {
        provider_type: "offline",
        default_ollama_instance_id: "",
        ollama_instances: [{ id: "OLL-0001", name: "Workstation-01", base_url: "http://127.0.0.1:11434", default_model: "llama3.1" }],
      };
    });
    fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "ollama" } });
    fireEvent.change(screen.getByLabelText("Default Ollama instance"), { target: { value: "OLL-0001" } });
    fireEvent.click(screen.getByRole("button", { name: "Save AI provider" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/ai-settings",
      body: { provider_type: "ollama", default_ollama_instance_id: "OLL-0001" },
    });
  });

  it("Fetch models only lists the catalog: no save, no chat, no activation", async () => {
    const payload = payloadWith();
    const calls = stubFetch(() => ({
      body: { base_url: "http://203.0.113.30:11434", models: [{ name: "llama3.1:8b", parameter_size: "8.0B", quantization_level: "Q4_K_M" }] },
    }));
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "AI provider" }));
    fireEvent.change(screen.getByLabelText("Server URL"), { target: { value: "http://203.0.113.30:11434" } });
    fireEvent.click(screen.getByRole("button", { name: "Fetch models" }));
    await screen.findByRole("option", { name: "llama3.1:8b · 8.0B · Q4_K_M" });
    expect(calls).toEqual([{ method: "POST", path: "/api/ollama-models", body: { base_url: "http://203.0.113.30:11434" } }]);
    expect((screen.getByRole("button", { name: "Save AI provider" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("adds a fetched server through the chat command only after a model is chosen", async () => {
    const payload = payloadWith();
    const calls = stubFetch((call) =>
      call.path === "/api/ollama-models"
        ? { body: { base_url: "http://203.0.113.30:11434", models: [{ name: "llama3.1:8b" }] } }
        : { body: { response: { mode: "ai-settings", summary: "Registered Ollama instance OLL-0001.", warnings: [] }, engagement: payload.engagement } },
    );
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "AI provider" }));
    fireEvent.change(screen.getByLabelText("Server URL"), { target: { value: "http://203.0.113.30:11434" } });
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "lab" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Ollama server" }));
    expect(calls).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Fetch models" }));
    await screen.findByRole("option", { name: "llama3.1:8b" });
    fireEvent.change(screen.getByLabelText("Default model"), { target: { value: "llama3.1:8b" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Ollama server" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1]).toEqual({ method: "POST", path: "/api/chat", body: { message: "/add-ollama http://203.0.113.30:11434 llama3.1:8b lab" } });
  });

  it("saves the environment profile as environment_profile", async () => {
    const { calls } = open("Environment profile");
    fireEvent.change(screen.getByLabelText("Profile"), { target: { value: "internal" } });
    fireEvent.click(screen.getByRole("button", { name: "Save environment profile" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({ method: "POST", path: "/api/environment-profile", body: { environment_profile: "internal" } });
  });

  it("saves the log server with its five fields", async () => {
    const { calls } = open("Log server");
    fireEvent.click(screen.getByLabelText("Send events to the log server"));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://logs.lab.example:8443/ingest" } });
    fireEvent.change(screen.getByLabelText("API key reference"), { target: { value: "vault:redteam/log-server-api-key" } });
    fireEvent.click(screen.getByRole("button", { name: "Save log server" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/log-server",
      body: {
        enabled: true,
        url: "https://logs.lab.example:8443/ingest",
        api_key_reference: "vault:redteam/log-server-api-key",
        verify_tls: true,
        event_types: "audit, finding, evidence",
      },
    });
  });

  it("shows the server's message when it refuses a save", async () => {
    const payload = payloadWith();
    stubFetch(() => ({ status: 400, body: { error: "Log server URL must be an http or https URL." } }));
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "Log server" }));
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "ftp://logs" } });
    fireEvent.click(screen.getByRole("button", { name: "Save log server" }));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("Log server URL must be an http or https URL.")).toBeTruthy();
    expect((screen.getByLabelText("URL") as HTMLInputElement).value).toBe("ftp://logs");
  });
});

describe("Notifications panel", () => {
  const channel = {
    name: "ops",
    kind: "webhook" as const,
    enabled: true,
    min_severity: "High",
    include_keywords: [],
    exclude_keywords: [],
    on_status_change: true,
    allow_local: false,
    url: "https://hooks.example/x",
    token_env: "",
    smtp_host: "",
    smtp_port: 587,
    smtp_user: "",
    password_env: "",
    mail_from: "",
    mail_to: [],
    use_tls: true,
  };

  it("lists the saved channels", () => {
    open("Notifications", (payload) => {
      payload.engagement.notification_channels = [channel];
    });
    const list = screen.getByRole("list", { name: "Notification channels" });
    expect(within(list).getByText("ops")).toBeTruthy();
    expect(within(list).getByText(/webhook, High and above/)).toBeTruthy();
  });

  it("adds a webhook channel with only the webhook fields", async () => {
    const { calls } = open("Notifications");
    const add = screen.getByRole("button", { name: "Add channel" }) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "ops" } });
    fireEvent.change(screen.getByLabelText("Webhook URL"), { target: { value: "https://hooks.example/x" } });
    fireEvent.change(screen.getByLabelText("Minimum severity"), { target: { value: "Critical" } });
    fireEvent.click(add);
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/notification-channel",
      body: {
        action: "save",
        channel: { name: "ops", kind: "webhook", min_severity: "Critical", url: "https://hooks.example/x", token_env: "", allow_local: false },
      },
    });
  });

  it("adds an email channel with a split address list", async () => {
    const { calls } = open("Notifications");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "mail" } });
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "email" } });
    fireEvent.change(screen.getByLabelText("SMTP host"), { target: { value: "smtp.example" } });
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "a@example.com, b@example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Add channel" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    const body = posted(calls)[0].body as { channel: Record<string, unknown> };
    expect(body.channel.mail_to).toEqual(["a@example.com", "b@example.com"]);
    expect(body.channel.smtp_host).toBe("smtp.example");
    expect(body.channel).not.toHaveProperty("url");
  });

  it("removes a channel", async () => {
    const { calls } = open("Notifications", (payload) => {
      payload.engagement.notification_channels = [channel];
    });
    fireEvent.click(screen.getByRole("button", { name: "Remove ops" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0].body).toEqual({ action: "remove", name: "ops" });
  });

  it("reports the result of a test send per channel", async () => {
    const payload = payloadWith((value) => {
      value.engagement.notification_channels = [channel];
    });
    stubFetch(() => ({ body: { results: [{ channel: "ops", ok: false, error: "refused" }], engagement: payload.engagement } }));
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "Notifications" }));
    fireEvent.click(screen.getByRole("button", { name: "Send a test" }));
    const results = await screen.findByRole("list", { name: "Test results" });
    expect(results.textContent).toContain("ops: failed, refused");
  });
});

describe("Intercept rules panel", () => {
  it("adds a deny rule and sends exactly the rule it shows", async () => {
    const { calls } = open("Intercept rules");
    const add = screen.getByRole("button", { name: "Add rule" }) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Rule name"), { target: { value: "no-rm" } });
    fireEvent.change(screen.getByLabelText("Pattern"), { target: { value: "rm -rf" } });
    fireEvent.click(add);
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0]).toEqual({
      method: "POST",
      path: "/api/intercept-rule",
      body: {
        action: "save",
        rule: { name: "no-rm", action: "deny", match_target: "tool_input", match_type: "string", pattern: "rm -rf", message: "", enabled: true },
      },
    });
  });

  it("lists and removes a rule", async () => {
    const { calls } = open("Intercept rules", (payload) => {
      payload.engagement.intercept_rules = [
        { name: "no-rm", action: "deny", match_target: "tool_input", match_type: "string", pattern: "rm -rf", message: "", enabled: true },
      ];
    });
    const list = screen.getByRole("list", { name: "Intercept rules" });
    expect(within(list).getByText(/deny, tool_input, string/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove no-rm" }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0].body).toEqual({ action: "remove", name: "no-rm" });
  });

  it("reports the rule a run hits", async () => {
    const payload = payloadWith(() => undefined);
    stubFetch(() => ({ body: { decision: { action: "deny", source: "rule", rule: "no-rm", message: "" } } }));
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "Intercept rules" }));
    fireEvent.change(screen.getByLabelText("Tool"), { target: { value: "shell" } });
    fireEvent.click(screen.getByRole("button", { name: "Check run" }));
    expect((await screen.findByRole("status", { name: "Rule check" })).textContent).toBe("deny by no-rm");
  });

  it("turns the judge on without changing its other settings", async () => {
    const { calls } = open("Intercept rules");
    fireEvent.click(screen.getByRole("checkbox", { name: /Ask the judge/ }));
    await waitFor(() => expect(posted(calls)).toHaveLength(1));
    expect(posted(calls)[0].body).toEqual({
      action: "judge",
      judge: { enabled: true, fail_action: "ask", timeout_seconds: 15, retries: 2, prompt: "" },
    });
  });
});

describe("Autonomous operation", () => {
  const status = { mode: "autonomous", active: true, stopped: false, frozen: false, budget: 3, used: 1, pending: 2, require_approval_for_commands: true, judge_enabled: false };

  it("is hidden until the stored mode is autonomous", () => {
    open("Agent autonomy");
    expect(screen.queryByRole("region", { name: "Autonomous operation" })).toBeNull();
  });

  it("shows the budget and runs a pass", async () => {
    const payload = payloadWith((value) => {
      value.engagement.agent_controls.autonomy_mode = "autonomous";
    });
    const calls = stubFetch((call) =>
      call.method === "GET"
        ? { body: { status } }
        : { body: { result: { state: "working", approved: ["a"], held: [], denied: [], refused: [], used: 2, budget: 3 }, status: { ...status, used: 2 } } },
    );
    renderScreen(<SettingsScreen />, payload);
    fireEvent.click(screen.getByRole("tab", { name: "Agent autonomy" }));
    expect((await screen.findByRole("status", { name: "Autonomy budget" })).textContent).toBe("1 of 3 actions used, 2 runs waiting");
    fireEvent.click(screen.getByRole("button", { name: "Run one pass" }));
    await waitFor(() => expect(screen.getByLabelText("Last pass").textContent).toContain("approved 1"));
    expect(calls.filter((call) => call.method === "POST")[0].body).toEqual({ action: "tick", plan: false });
    expect(screen.getByRole("status", { name: "Autonomy budget" }).textContent).toContain("2 of 3");
    fireEvent.click(screen.getByRole("checkbox", { name: /Let the configured models/ }));
    fireEvent.click(screen.getByRole("button", { name: "Run one pass" }));
    await waitFor(() => expect(calls.filter((call) => call.method === "POST")).toHaveLength(2));
    expect(calls.filter((call) => call.method === "POST")[1].body).toEqual({ action: "tick", plan: true });
  });
});

describe("MCP access", () => {
  const empty = { mcp: { enabled: false, allowed_sources: [], tokens: [] }, audit: [] };

  it("turns the server on", async () => {
    const calls = stubFetch((call) => (call.method === "GET" ? { body: empty } : { body: { mcp: { ...empty.mcp, enabled: true } } }));
    renderScreen(<SettingsScreen />, payloadWith(() => undefined));
    fireEvent.click(screen.getByRole("tab", { name: "MCP access" }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Serve \/mcp/ }));
    await waitFor(() => expect(calls.filter((call) => call.method === "POST")).toHaveLength(1));
    expect(calls.filter((call) => call.method === "POST")[0].body).toEqual({ action: "enable" });
  });

  it("creates a token and shows it once", async () => {
    const token = { id: "t1", name: "agent", scope: "control", created_at: "", expires_at: "2027-01-01T00:00:00Z", revoked: false, last_used: "" };
    const calls = stubFetch((call) =>
      call.method === "GET" ? { body: empty } : { body: { mcp: { ...empty.mcp, tokens: [token] }, token: "rtmcp_secret", token_id: "t1" } },
    );
    renderScreen(<SettingsScreen />, payloadWith(() => undefined));
    fireEvent.click(screen.getByRole("tab", { name: "MCP access" }));
    fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "agent" } });
    fireEvent.change(screen.getByLabelText("Scope"), { target: { value: "control" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect((await screen.findByRole("status", { name: "New token" })).textContent).toContain("rtmcp_secret");
    expect(calls.filter((call) => call.method === "POST")[0].body).toEqual({ action: "create-token", name: "agent", scope: "control", days: 30 });
    const list = screen.getByRole("list", { name: "MCP tokens" });
    expect(within(list).getByText(/control, expires/)).toBeTruthy();
  });

  it("revokes a token", async () => {
    const token = { id: "t1", name: "agent", scope: "read", created_at: "", expires_at: "", revoked: false, last_used: "" };
    const calls = stubFetch((call) =>
      call.method === "GET" ? { body: { mcp: { ...empty.mcp, tokens: [token] }, audit: [] } } : { body: { mcp: { ...empty.mcp, tokens: [{ ...token, revoked: true }] } } },
    );
    renderScreen(<SettingsScreen />, payloadWith(() => undefined));
    fireEvent.click(screen.getByRole("tab", { name: "MCP access" }));
    fireEvent.click(await screen.findByRole("button", { name: "Revoke agent" }));
    await waitFor(() => expect(calls.filter((call) => call.method === "POST")).toHaveLength(1));
    expect(calls.filter((call) => call.method === "POST")[0].body).toEqual({ action: "revoke-token", id: "t1" });
  });
});
