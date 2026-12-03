// Scope entry kinds as the badge shows them; the parsing is the fields module's mirror of scope.py.
import { makeTarget, parseEntry, type TargetKind } from "@/fields/checks";

export const KIND_LABELS: Record<TargetKind | "text", string> = {
  ip: "IP",
  cidr: "CIDR",
  domain: "domain",
  path: "path",
  image: "image",
  aws: "aws",
  ad: "ad",
  "k8s-node": "k8s-node",
  text: "text",
};

/** The kinds a target can be added as, in the order the add form lists them. */
export const ADD_KINDS: TargetKind[] = ["ip", "cidr", "domain", "path", "image", "aws", "ad", "k8s-node"];

export interface Classified {
  kind: TargetKind | "text";
  /** The normalized value, or the entry as written for free text. */
  value: string;
  entry: string;
}

/** What a scope, allow or block entry is: a typed target, or free text such as a technique name. */
export function classify(entry: string): Classified {
  const text = entry.trim();
  const parsed = parseEntry(text);
  if (!parsed) {
    return { kind: "text", value: text, entry: text };
  }
  // scope.parse_entry reads a bare address as a one-address network; the badge says IP for it.
  if (parsed.kind === "cidr" && !text.includes("/")) {
    return { kind: "ip", value: parsed.value.replace(/\/(32|128)$/, ""), entry: text };
  }
  return { kind: parsed.kind, value: parsed.value, entry: text };
}

/**
 * The entry string a typed target is stored as: a bare address or network for IP and CIDR, and
 * "<kind>:<value>" for the rest. Throws the message the server would refuse with.
 */
export function entryFor(kind: TargetKind, raw: string): string {
  const target = makeTarget(kind, raw.trim());
  return kind === "ip" || kind === "cidr" ? target.value : `${kind}:${target.value}`;
}
