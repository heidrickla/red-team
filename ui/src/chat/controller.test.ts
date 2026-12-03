// The cases of tests/chat_fields_ui.cjs, against the TypeScript draft controller, plus Freeze and Stop.
import { describe, expect, it } from "vitest";

import { DraftController, MemoryFieldHost, PAUSED_NOTICE, type Snapshot, STATUS } from "./controller";
import { type DraftUpdate, parseFieldDrafts } from "./fields";

class RecordingHost extends MemoryFieldHost {
  writes: string[] = [];
  override write(id: string, value: string): void {
    this.writes.push(id);
    super.write(id, value);
  }
}

const update = (field: string, value: string): DraftUpdate => ({ field, value, source: "Operator supplied this" });

function fixture() {
  const host = new RecordingHost();
  host.setChoices("tool", ["tcp-connect", "tls-inspect", "http-inspect"]);
  host.write("tool", "tcp-connect");
  host.write("ports", "22,80,443");
  const controls = { frozen: false, stopped: false };
  const notices: string[] = [];
  const mapped: Array<[string, string]> = [];
  const drafts = new DraftController({
    host,
    isPaused: () => controls.frozen || controls.stopped,
    onNotice: (text) => notices.push(text),
    onMapped: (id, value) => mapped.push([id, value]),
  });
  const map = (updates: DraftUpdate[], snapshot: Snapshot = drafts.snapshot()) => {
    const mapping = drafts.apply({ updates, notices: [] }, snapshot);
    if (!mapping) throw new Error("no mapping");
    return mapping;
  };
  const manual = (id: string, value: string) => {
    host.write(id, value);
    drafts.noteManualEdit(id);
  };
  const status = (mappingId: number, field: string) => drafts.mapping(mappingId)?.rows.find((row) => row.field === field)?.status;
  return { host, controls, notices, mapped, drafts, map, manual, status };
}

describe("draft controller (tests/chat_fields_ui.cjs)", () => {
  it("fills untouched fields and marks them as chat drafts", () => {
    const { host, drafts, map } = fixture();
    map([update("scope.target", "127.0.0.1"), update("ports", "80,443")]);
    expect(host.read("scope.target")).toBe("127.0.0.1");
    expect(host.read("ports")).toBe("80,443");
    expect(drafts.isDraft("scope.target")).toBe(true);
  });

  it("later chat refines untouched chat-owned drafts", () => {
    const { host, map } = fixture();
    map([update("scope.target", "127.0.0.1")]);
    map([update("scope.target", "127.0.0.2")]);
    expect(host.read("scope.target")).toBe("127.0.0.2");
  });

  it("manual input is protected", () => {
    const { host, map, manual, status, drafts } = fixture();
    map([update("scope.target", "127.0.0.2")]);
    manual("scope.target", "127.0.0.3");
    const later = map([update("scope.target", "127.0.0.4")]);
    expect(host.read("scope.target")).toBe("127.0.0.3");
    expect(status(later.id, "scope.target")).toBe(STATUS.kept);
    expect(drafts.isDraft("scope.target")).toBe(false);
  });

  it("explicit overwrite is available, and undo restores the previous manual value", () => {
    const { host, map, manual, drafts } = fixture();
    manual("scope.target", "127.0.0.3");
    const later = map([update("scope.target", "127.0.0.4")]);
    expect(drafts.useChatValue(later.id, "scope.target")).toBe(STATUS.filled);
    expect(host.read("scope.target")).toBe("127.0.0.4");
    expect(drafts.mapping(later.id)?.rows[0]).toMatchObject({ status: STATUS.filled, used: true });
    expect(drafts.undo(later.id)).toBe(1);
    expect(host.read("scope.target")).toBe("127.0.0.3");
    expect(drafts.fieldState("scope.target").owner).toBe("manual");
    expect(drafts.isDraft("scope.target")).toBe(false);
  });

  it("out-of-order reply cannot overwrite a newer mapping", () => {
    const { host, drafts, map, status } = fixture();
    const late = drafts.snapshot();
    map([update("ports", "8080")]);
    const stale = map([update("ports", "8443")], late);
    expect(host.read("ports")).toBe("8080");
    expect(status(stale.id, "ports")).toBe(STATUS.kept);
  });

  it("typing during inference is preserved", () => {
    const { host, drafts, map, manual } = fixture();
    const typing = drafts.snapshot();
    manual("ports", "9000");
    map([update("ports", "9001")], typing);
    expect(host.read("ports")).toBe("9000");
  });

  it("undo does not destroy later edits", () => {
    const { host, drafts, map, manual, notices } = fixture();
    const mapping = map([update("target", "127.0.0.5")]);
    manual("target", "127.0.0.6");
    expect(drafts.undo(mapping.id)).toBe(0);
    expect(host.read("target")).toBe("127.0.0.6");
    expect(notices.at(-1)).toBe("Undid 0 draft fills. Later edits and saved values were kept.");
  });

  it("Freeze blocks an automatic fill, and an explicit fill still respects Freeze", () => {
    const { host, controls, drafts, map, status, notices } = fixture();
    controls.frozen = true;
    const mapping = map([update("scope.objective", "Should not fill")]);
    expect(host.read("scope.objective")).toBe("");
    expect(status(mapping.id, "scope.objective")).toBe(STATUS.paused);
    expect(drafts.useChatValue(mapping.id, "scope.objective")).toBe(STATUS.paused);
    expect(host.read("scope.objective")).toBe("");
    expect(notices.at(-1)).toBe(STATUS.paused);
    expect(host.writes).not.toContain("scope.objective");
  });

  it("automatic filling turned off leaves the field for review", () => {
    const { host, drafts, map, status } = fixture();
    drafts.setAutoFill(false);
    const mapping = map([update("scope.objective", "Opted out")]);
    expect(host.read("scope.objective")).toBe("");
    expect(status(mapping.id, "scope.objective")).toBe(STATUS.autoOff);
  });

  it("URL mapping invalidates the catalog without requesting it, and marks settings dirty", () => {
    const { mapped, drafts, map } = fixture();
    map([update("ollama.url", "http://127.0.0.1:11434")]);
    expect(mapped).toEqual([["ollama.url", "http://127.0.0.1:11434"]]);
    expect(drafts.isDirty("ollama.url")).toBe(true);
  });

  it("unknown fields never reach the form", () => {
    const { host, map } = fixture();
    const before = host.writes.length;
    const mapping = map([update("allow-tool-execution", "true"), update("__proto__", "injected"), update("scope.objective", "x")]);
    expect(host.writes.slice(before)).toEqual(["scope.objective"]);
    expect(host.has("allow-tool-execution")).toBe(false);
    expect(mapping.rows.map((row) => row.field)).toEqual(["scope.objective"]);
    const parsed = parseFieldDrafts({
      updates: [update("allow-tool-execution", "true"), update("__proto__", "injected"), { field: "target", value: 5 }, update("port", "x".repeat(2001))],
      notices: [],
    });
    expect(parsed).toBeNull();
  });

  it("a rejected tool selection does not silently change dependent inputs", () => {
    const { host, map, manual, status } = fixture();
    manual("tool", "tls-inspect");
    const mapping = map([update("tool", "http-inspect"), update("target", "http://127.0.0.1:8080")]);
    expect(host.read("tool")).toBe("tls-inspect");
    expect(host.read("target")).toBe("");
    expect(status(mapping.id, "tool")).toBe(STATUS.kept);
    expect(status(mapping.id, "target")).toBe(STATUS.tool);
  });

  it("poll rendering preserves drafts", () => {
    const { host, drafts, map } = fixture();
    map([update("ollama.url", "http://127.0.0.1:11434")]);
    const saved = drafts.snapshotMappedDrafts();
    host.write("ollama.url", "");
    drafts.restoreMappedDrafts(saved);
    expect(host.read("ollama.url")).toBe("http://127.0.0.1:11434");
  });

  it("save completion must preserve later typing", () => {
    const { host, drafts, map, manual } = fixture();
    map([update("evidence", "Note | manual | An observation")]);
    const token = drafts.submitToken("evidence");
    manual("evidence", "A newer note");
    expect(drafts.clearSubmittedDraft(token.id, "Note | manual | An observation", token.revision)).toBe(false);
    expect(host.read("evidence")).toBe("A newer note");
  });

  it("successful save clears the value and the draft marker", () => {
    const { host, drafts, map } = fixture();
    map([update("evidence", "Note | manual | An observation")]);
    expect(drafts.isDraft("evidence")).toBe(true);
    const token = drafts.submitToken("evidence");
    expect(drafts.clearSubmittedDraft(token.id, token.value, token.revision)).toBe(true);
    expect(host.read("evidence")).toBe("");
    expect(drafts.isDraft("evidence")).toBe(false);
  });
});

describe("draft controller: Freeze, Stop and the remaining rules", () => {
  it("Stop blocks drafts like Freeze", () => {
    const { host, controls, map, status } = fixture();
    controls.stopped = true;
    const mapping = map([update("scope.target", "127.0.0.9")]);
    expect(host.read("scope.target")).toBe("");
    expect(status(mapping.id, "scope.target")).toBe(STATUS.paused);
  });

  it("Freeze blocks undo until Resume", () => {
    const { host, controls, drafts, map, notices } = fixture();
    const mapping = map([update("scope.target", "127.0.0.9")]);
    controls.frozen = true;
    expect(drafts.undo(mapping.id)).toBeNull();
    expect(host.read("scope.target")).toBe("127.0.0.9");
    expect(notices.at(-1)).toBe(PAUSED_NOTICE);
    controls.frozen = false;
    expect(drafts.undo(mapping.id)).toBe(1);
    expect(host.read("scope.target")).toBe("");
  });

  it("turning automatic filling off while a reply is pending stops that reply filling", () => {
    const { host, drafts, map } = fixture();
    const pending = drafts.snapshot();
    drafts.setAutoFill(false);
    drafts.setAutoFill(true);
    map([update("scope.objective", "Late")], pending);
    expect(host.read("scope.objective")).toBe("");
  });

  it("a select value outside the current options is not filled", () => {
    const { host, map, status } = fixture();
    const mapping = map([update("tool", "nmap")]);
    expect(host.read("tool")).toBe("tcp-connect");
    expect(status(mapping.id, "tool")).toBe(STATUS.unavailable);
  });

  it("a value already in the field counts as matching", () => {
    const { map, status } = fixture();
    const mapping = map([update("ports", "22,80,443")]);
    expect(status(mapping.id, "ports")).toBe(STATUS.matches);
  });
});
