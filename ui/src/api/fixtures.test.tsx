import { describe, expect, it } from "vitest";

import { fixtures } from "./fixtures";
import { FIELD_KINDS } from "./types";

// fixtures.ts checks the shapes at compile time with literals widened; these check the literals.
describe("captured fixtures", () => {
  const { engagement: payload } = fixtures;

  it("holds the whole catalog, each field of a kind the types know", () => {
    expect(payload.tools).toHaveLength(34);
    const kinds = new Set<string>(FIELD_KINDS);
    for (const tool of payload.tools) {
      for (const action of tool.runtime.actions) {
        expect(["run", "import"]).toContain(action);
        for (const field of tool.runtime.fields[action] ?? []) {
          expect(kinds, `${tool.name} ${field.name}`).toContain(field.kind);
        }
      }
    }
  });

  it("has workflow stages in the states the stepper reads", () => {
    expect(payload.workflow.stages.map((stage) => stage.id)).toEqual(["scope", "tools", "evidence", "findings", "report"]);
    for (const stage of payload.workflow.stages) {
      expect(["done", "current", "upcoming"]).toContain(stage.status);
    }
  });

  it("carries no session token", () => {
    expect(JSON.stringify(fixtures)).not.toMatch(/redteam_session_|[?&]token=/);
  });
});
