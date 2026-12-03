// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ChatResponse, Engagement } from "@/api/types";

import { ChatPanel } from "./ChatPanel";
import { STATUS, UNDO_LABEL } from "./controller";
import { ChatSessionContext } from "./hooks";
import { ChatSession, type SendChat } from "./session";

afterEach(cleanup);

function reply(change: Partial<ChatResponse>, controls = { frozen: false, stopped: false }) {
  const response: ChatResponse = {
    mode: "recommendation",
    summary: "Noted.",
    next_steps: [],
    warnings: [],
    candidate_commands: [],
    workflow: null,
    field_drafts: null,
    ...change,
  };
  return { response, engagement: { agent_controls: controls } as unknown as Engagement };
}

const drafts = (field: string, value: string) => ({ updates: [{ field, value, source: "target is " + value }], notices: [] });

function mount(send: SendChat, controls = { frozen: false, stopped: false }) {
  const session = new ChatSession();
  const onReply = vi.fn();
  render(
    <ChatSessionContext.Provider value={session}>
      <ChatPanel send={send} controls={controls} onReply={onReply} />
    </ChatSessionContext.Provider>,
  );
  return { session, onReply };
}

async function type(message: string) {
  const box = screen.getByLabelText("Message Goblin");
  fireEvent.change(box, { target: { value: message } });
  await act(async () => {
    fireEvent.keyDown(box, { key: "Enter" });
  });
}

describe("ChatPanel", () => {
  it("sends slash commands unchanged and shows a retired command's one-line answer", async () => {
    const send = vi.fn<SendChat>(async () =>
      reply({ mode: "retired", summary: "/run-command was retired in 0.7.0: prepare a managed run with /prepare-tool." }),
    );
    const { onReply } = mount(send);
    await type("/run-command id");
    expect(send).toHaveBeenCalledWith("/run-command id");
    expect(screen.getByText("/run-command was retired in 0.7.0: prepare a managed run with /prepare-tool.")).toBeTruthy();
    expect(onReply).toHaveBeenCalledTimes(1);
  });

  it("fills a draft, shows its review card and undoes it", async () => {
    const { session } = mount(async () => reply({ field_drafts: drafts("scope.target", "127.0.0.1") }));
    await type("target is 127.0.0.1");
    expect(session.host.read("scope.target")).toBe("127.0.0.1");
    expect(session.drafts.isDraft("scope.target")).toBe(true);
    expect(screen.getByText(`Target IP: 127.0.0.1 — ${STATUS.filled}.`)).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByText(UNDO_LABEL));
    });
    expect(session.host.read("scope.target")).toBe("");
    expect((screen.getByText(UNDO_LABEL) as HTMLButtonElement).disabled).toBe(true);
  });

  it("Freeze blocks a draft and its explicit fill", async () => {
    const frozen = { frozen: true, stopped: false };
    const { session } = mount(async () => reply({ field_drafts: drafts("scope.target", "127.0.0.1") }, frozen), frozen);
    await type("target is 127.0.0.1");
    expect(session.host.read("scope.target")).toBe("");
    expect(screen.getByText(`Target IP: 127.0.0.1 — ${STATUS.paused}.`)).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByText("Use chat value for Target IP"));
    });
    expect(session.host.read("scope.target")).toBe("");
    expect(screen.getByRole("status").textContent).toContain(STATUS.paused);
  });

  it("protects a field edited while the reply is pending", async () => {
    let finish: (value: ReturnType<typeof reply>) => void = () => {};
    const { session } = mount(() => new Promise((resolve) => (finish = resolve)));
    await type("ports 80,443");
    session.host.write("ports", "9000");
    session.drafts.noteManualEdit("ports");
    await act(async () => finish(reply({ field_drafts: drafts("ports", "80,443") })));
    expect(session.host.read("ports")).toBe("9000");
    expect(screen.getByText(`TCP ports: 80,443 — ${STATUS.kept}.`)).toBeTruthy();
  });

  it("gives a failed message back and shows the server's error", async () => {
    mount(async () => {
      throw new Error("The agent could not complete this request.");
    });
    await type("hello there");
    expect(screen.getByRole("alert").textContent).toBe("The agent could not complete this request.");
    expect((screen.getByLabelText("Message Goblin") as HTMLTextAreaElement).value).toBe("hello there");
  });

  it("the autofill option leaves drafts for review", async () => {
    const { session } = mount(async () => reply({ field_drafts: drafts("scope.objective", "Review headers") }));
    fireEvent.click(screen.getByLabelText("Fill draft fields from chat"));
    await type("Objective: Review headers");
    expect(session.host.read("scope.objective")).toBe("");
    expect(screen.getByText(`Objective: Review headers — ${STATUS.autoOff}.`)).toBeTruthy();
  });
});

describe("useDraftController", () => {
  it("follows the latest isPaused prop", async () => {
    const { renderHook } = await import("@testing-library/react");
    const { MemoryFieldHost } = await import("./controller");
    const { useDraftController } = await import("./hooks");
    const host = new MemoryFieldHost();
    const { result, rerender } = renderHook(({ paused }) => useDraftController({ host, isPaused: () => paused }), {
      initialProps: { paused: true },
    });
    const update = { updates: [{ field: "scope.objective", value: "x" }], notices: [] };
    act(() => void result.current.apply(update, result.current.snapshot()));
    expect(host.read("scope.objective")).toBe("");
    rerender({ paused: false });
    act(() => void result.current.apply(update, result.current.snapshot()));
    expect(host.read("scope.objective")).toBe("x");
  });
});
