// Form state for an adapter's field list: initial values, the submitted options dict, and the per-field lines.

import { checkField, coveringEntry, fieldTarget, joinOrigin, NETWORK_KINDS, submittedValue, TARGET_KINDS } from "./checks";
import type { FieldContext, FieldSpec } from "./types";

export type FormState = Record<string, string>;

export const EMPTY_CONTEXT: FieldContext = {
  workingTarget: "",
  allowedAssets: [],
  assets: [],
  runs: [],
  nodeDataRoot: "",
  hostLabel: "",
};

// Defaults first; network fields with no default take the working target.
export function initialValues(fields: FieldSpec[], context: FieldContext): FormState {
  const state: FormState = {};
  for (const field of fields) {
    let value = field.default;
    if (value === "" && NETWORK_KINDS.has(field.kind) && context.workingTarget) {
      value = field.kind === "origin"
        ? joinOrigin({ scheme: "https", host: context.workingTarget, port: "" })
        : context.workingTarget;
    }
    state[field.name] = value;
  }
  return state;
}

// Exactly the options dict LiveTools.prepare takes: every non-empty value, keyed by field name.
// An empty field is left out, so the server applies the field's default or reports it as required.
export function formValues(fields: FieldSpec[], state: FormState, context: FieldContext): Record<string, string> {
  const options: Record<string, string> = {};
  for (const field of fields) {
    const value = submittedValue(field, state[field.name] ?? "", context);
    if (value !== "") options[field.name] = value;
  }
  return options;
}

export function formErrors(fields: FieldSpec[], state: FormState, context: FieldContext): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const field of fields) {
    const error = checkField(field, state[field.name] ?? "", context);
    if (error) errors[field.name] = error;
  }
  return errors;
}

// The kind note beside the label, as the mockup writes it ("ports, up to 32", "choice, optional").
export function kindNote(field: FieldSpec): string {
  const parts: string[] = [field.kind];
  if (field.kind === "origin") parts[0] = "origin: http(s)://IP[:port]";
  if (field.kind === "ports" || field.kind === "regions") parts.push(`up to ${field.maximum || (field.kind === "ports" ? 32 : 4)}`);
  if (field.kind === "cidr") parts.push(`up to ${field.maximum || 1} addresses`);
  if (field.kind === "int") parts.push(`${field.minimum} to ${field.maximum}`);
  if (field.kind === "aws-account") parts.push("12 digits");
  if (!field.required) parts.push("optional");
  return parts.join(", ");
}

export interface Line {
  tone: "ok" | "warn" | "error" | "plain";
  text: string;
}

export function scopeLine(field: FieldSpec, value: string, context: FieldContext): Line | null {
  if (!TARGET_KINDS.has(field.kind)) return null;
  const target = fieldTarget(field, value, context);
  if (target === null) return null;
  const entry = coveringEntry(target, context.allowedAssets);
  return entry
    ? { tone: "ok", text: `In scope: authorized ${entry}` }
    : { tone: "warn", text: `${target.value} is outside the authorized scope` };
}

export function noteLine(field: FieldSpec, context: FieldContext): Line | null {
  const host = context.hostLabel || "the executing host";
  switch (field.kind) {
    case "aws-profile":
      return { tone: "plain", text: `A profile name on ${host}, never a key` };
    case "account":
      return { tone: "plain", text: "A plain account name; credentials stay on the node" };
    case "local-file":
      return { tone: "plain", text: "A file of at most 8 MiB on the console host, copied into the run at prepare" };
    case "node-path":
      return {
        tone: "plain",
        text: context.nodeDataRoot
          ? `Under ${context.nodeDataRoot} on ${host}${field.required ? "" : "; empty uses the default"}`
          : `An absolute path on ${host}${field.required ? "" : "; empty uses the default"}`,
      };
    default:
      return field.default && field.kind !== "choice" ? { tone: "plain", text: `Default ${field.default}` } : null;
  }
}
