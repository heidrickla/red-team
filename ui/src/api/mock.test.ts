import { describe, expect, it } from "vitest";

import { createMockServer } from "./mock";
import type { EngagementPayload, ToolRun } from "./types";

async function engagement(handle: ReturnType<typeof createMockServer>): Promise<EngagementPayload> {
  return (await handle("GET", "/api/engagement", undefined)) as EngagementPayload;
}

describe("the fixture server", () => {
  it("gives the active scenario's running run its steps, argv and live sizes, beside a published run", async () => {
    const payload = await engagement(createMockServer("active"));
    const running = payload.tool_runs.find((run) => run.status === "running")!;
    expect(running.steps.length).toBeGreaterThan(0);
    expect(running.argv[0][0]).toBe("nuclei");
    expect(Object.keys(running.live?.sizes ?? {})).toContain("nuclei.jsonl");
    expect(payload.tool_runs.find((run) => run.status === "completed")?.files).toContain("result.json");
  });

  it("stops one run and leaves the engagement active", async () => {
    const handle = createMockServer("active");
    const running = (await engagement(handle)).tool_runs.find((run) => run.status === "running")!;
    const { job } = (await handle("POST", "/api/tool-stop", { id: running.id })) as { job: ToolRun };
    expect(job.status).toBe("cancelled");
    expect((await engagement(handle)).engagement.agent_controls.stopped).toBe(false);
  });

  it("prepares, queues behind the running run, and discards", async () => {
    const handle = createMockServer("active");
    const prepare = async () =>
      ((await handle("POST", "/api/tool-prepare", { tool: "tcp-connect", action: "run", node_id: "", options: { target: "203.0.113.5" } })) as {
        job: ToolRun;
      }).job;
    const [first, second, third] = [await prepare(), await prepare(), await prepare()];
    expect(first.status).toBe("pending");
    const { jobs } = (await handle("POST", "/api/tool-approve", { ids: [first.id, second.id] })) as { jobs: ToolRun[] };
    expect(jobs.map((job) => [job.status, job.queue])).toEqual([
      ["approved", 1],
      ["approved", 2],
    ]);
    const { job } = (await handle("POST", "/api/tool-discard", { id: third.id })) as { job: ToolRun };
    expect(job.status).toBe("discarded");
    await expect(handle("POST", "/api/tool-discard", { id: first.id })).rejects.toThrow(/only a prepared run/);
  });

  it("answers typed scope commands, refusing with ok false", async () => {
    const handle = createMockServer("active");
    const added = (await handle("POST", "/api/workflow-command", { command: "/add-target 203.0.113.9" })) as { ok: boolean };
    expect(added.ok).toBe(true);
    const payload = await engagement(handle);
    expect(payload.engagement.rules_of_engagement.allowed_assets).toContain("203.0.113.9");
    expect(payload.working_target).toBe("203.0.113.9");
    await handle("POST", "/api/workflow-command", { command: "/block domain:lab.example.com" });
    const refused = (await handle("POST", "/api/workflow-command", { command: "/allow domain:lab.example.com" })) as {
      ok: boolean;
      message: string;
    };
    expect(refused).toEqual({ ok: false, message: "domain:lab.example.com is blocklisted; remove the block before authorizing it." });
    const removed = (await handle("POST", "/api/workflow-command", { command: "/remove-target 203.0.113.9" })) as { ok: boolean };
    expect(removed.ok).toBe(true);
    expect((await engagement(handle)).engagement.rules_of_engagement.allowed_assets).not.toContain("203.0.113.9");
    expect(((await handle("POST", "/api/workflow-command", { command: "/allow lab.example.com" })) as { ok: boolean }).ok).toBe(false);
  });
});
