// The adapter field contract, as tool_capability()["fields"] serialises it
// (src/redteam_ai_toolkit/adapters/base.py, FieldKind and Field.to_json).

export const FIELD_KINDS = [
  "ip",
  "cidr",
  "origin",
  "ports",
  "port",
  "int",
  "choice",
  "domain",
  "server-name",
  "ad-domain",
  "k8s-node",
  "local-file",
  "node-path",
  "image",
  "run-ref",
  "aws-profile",
  "account",
  "aws-account",
  "regions",
  "asset",
] as const;

export type FieldKind = (typeof FIELD_KINDS)[number];

export interface FieldSpec {
  name: string;
  kind: FieldKind;
  label: string;
  required: boolean;
  default: string;
  choices: string[];
  minimum: number;
  maximum: number;
  // Not serialised by Field.to_json today; read when a later server sends them.
  ref_tool?: string;
  ref_output?: string;
}

export interface AssetOption {
  id: string;
  name?: string;
  address?: string;
}

export interface RunOption {
  id: string;
  tool: string;
  status: string;
  outputs?: Record<string, unknown>;
  created_at?: string;
}

// What the form knows about the engagement and the chosen host; all passed in as props.
export interface FieldContext {
  workingTarget: string;
  allowedAssets: string[];
  assets: AssetOption[];
  runs: RunOption[];
  // The executing node's data root; empty for the console host.
  nodeDataRoot: string;
  hostLabel: string;
}

export interface WidgetProps {
  field: FieldSpec;
  value: string;
  onChange: (value: string) => void;
  context: FieldContext;
  invalid: boolean;
  describedBy: string;
  inputId: string;
}
