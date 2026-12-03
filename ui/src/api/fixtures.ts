// Responses captured from `serve-ui engagements/demo` (session token removed), typed.
// The assignments below fail to compile when the payload types drift from what the server sends.
import engagementJson from "./fixtures/engagement.json";
import error400Json from "./fixtures/error-400.json";
import error401Json from "./fixtures/error-401.json";
import toolRunsJson from "./fixtures/tool-runs.json";
import type { EngagementPayload, ErrorBody, ToolRunsPayload } from "./types";

// JSON imports infer `string` where the types hold literal unions, so the check compares
// shapes with literals widened; fixtures.test.ts checks the literal values at run time.
type Widen<T> = T extends string
  ? string
  : T extends number
    ? number
    : T extends boolean
      ? boolean
      : T extends readonly (infer U)[]
        ? Widen<U>[]
        : T extends object
          ? { [K in keyof T]: Widen<T[K]> }
          : T;

const engagementChecked: Widen<EngagementPayload> = engagementJson;
const toolRunsChecked: Widen<ToolRunsPayload> = toolRunsJson;
const error400Checked: { status: number; body: ErrorBody } = error400Json;
const error401Checked: { status: number; body: ErrorBody } = error401Json;

export const fixtures = {
  engagement: engagementChecked as EngagementPayload,
  toolRuns: toolRunsChecked as ToolRunsPayload,
  error400: error400Checked,
  error401: error401Checked,
};
