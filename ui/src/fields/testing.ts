// Test helpers: the captured catalog fixture, typed. Not imported by the components.

import catalog from "./fixtures/catalog-fields.json";
import type { FieldKind, FieldSpec } from "./types";

export interface CatalogTool {
  name: string;
  actions: string[];
  fields: Record<string, FieldSpec[]>;
}

export const CATALOG = (catalog as { tools: CatalogTool[] }).tools;

export function catalogFields(tool: string, action: string): FieldSpec[] {
  const entry = CATALOG.find((item) => item.name === tool);
  const fields = entry?.fields[action];
  if (!fields) throw new Error(`No ${action} fields for ${tool} in the catalog fixture.`);
  return fields;
}

export function makeField(kind: FieldKind, extra: Partial<FieldSpec> = {}): FieldSpec {
  return {
    name: "value",
    kind,
    label: "Value",
    required: true,
    default: "",
    choices: [],
    minimum: 0,
    maximum: 0,
    ...extra,
  };
}
