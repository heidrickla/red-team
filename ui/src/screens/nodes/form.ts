// Client-side checks for the node form. The server stays the authority: it refuses the same things.
import { parseIp } from "@/fields/checks";
import type { ExecutionNode, NodeBody } from "@/api/types";

export const HOST_KEY_TYPES = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"];

export interface NodeValues {
  name: string;
  address: string;
  username: string;
  port: string;
  identity_file: string;
  known_hosts_file: string;
  host_key: string;
  working_directory: string;
  data_root: string;
  os_label: string;
  notes: string;
}

export type NodeErrors = Partial<Record<keyof NodeValues, string>>;

export function valuesOf(node?: ExecutionNode): NodeValues {
  return {
    name: node?.name ?? "",
    address: node?.address ?? "",
    username: node?.username ?? "",
    port: String(node?.port ?? 22),
    identity_file: node?.identity_file ?? "",
    known_hosts_file: node?.known_hosts_file ?? "",
    host_key: "",
    working_directory: node?.working_directory ?? "",
    data_root: node?.data_root ?? "",
    os_label: node?.os_label ?? "Ubuntu 24.04",
    notes: node?.notes ?? "",
  };
}

export const USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const ROOT_RE = /^\/[A-Za-z0-9._/-]{1,200}$/;

/** An address is an IP literal: a hostname is never resolved, so none is accepted. */
export function addressError(value: string): string | null {
  try {
    parseIp(value.trim());
    return null;
  } catch {
    return "An execution node address must be an IP literal; hostnames are never resolved.";
  }
}

function sameAddress(a: string, b: string): boolean {
  try {
    const left = parseIp(a);
    const right = parseIp(b);
    return left.version === right.version && left.value === right.value;
  } catch {
    return false;
  }
}

function hostOf(token: string): string {
  const bracket = /^\[(.+)\](?::\d+)?$/.exec(token);
  return bracket ? bracket[1] : token;
}

function keyIsValid(type: string, blob: string): boolean {
  if (!HOST_KEY_TYPES.includes(type) || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob) || blob.length % 4 !== 0) {
    return false;
  }
  let bytes: string;
  try {
    bytes = atob(blob);
  } catch {
    return false;
  }
  if (bytes.length < 4) {
    return false;
  }
  const length = (bytes.charCodeAt(0) << 24) | (bytes.charCodeAt(1) << 16) | (bytes.charCodeAt(2) << 8) | bytes.charCodeAt(3);
  return length >= 0 && bytes.length > 4 + length && bytes.slice(4, 4 + length) === type;
}

/**
 * The "<type> <base64>" key to pin, from pasted `ssh-keyscan` output (a line may carry the
 * host in front, and comment lines are ignored). With several keys the one for `address`
 * wins, ed25519 first. Throws the reason a paste cannot be pinned.
 */
export function parseHostKey(text: string, address: string): string {
  const found: Array<{ host: string | null; key: string; type: string }> = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const parts = line.split(/\s+/);
    const at = parts.findIndex((part) => HOST_KEY_TYPES.includes(part));
    if (at < 0 || at > 1 || !parts[at + 1] || !keyIsValid(parts[at], parts[at + 1])) {
      continue;
    }
    const token = at === 1 ? parts[0].split(",")[0] : null;
    found.push({ host: token && !token.startsWith("|") ? hostOf(token) : null, key: `${parts[at]} ${parts[at + 1]}`, type: parts[at] });
  }
  if (!found.length) {
    throw new Error("Paste a public host key line from ssh-keyscan, such as '203.0.113.20 ssh-ed25519 AAAA...'.");
  }
  const matching = found.filter((item) => item.host === null || sameAddress(item.host, address));
  if (!matching.length) {
    throw new Error(`The pasted key is for ${found[0].host}, not the node address ${address.trim()}.`);
  }
  matching.sort((a, b) => Number(b.type === "ssh-ed25519") - Number(a.type === "ssh-ed25519"));
  return matching[0].key;
}

export interface Checked {
  errors: NodeErrors;
  body: NodeBody | null;
}

/** Refuses what the server would refuse and builds the body POST /api/nodes takes. */
export function checkNodeForm(values: NodeValues, node?: ExecutionNode): Checked {
  const errors: NodeErrors = {};
  const name = values.name.trim();
  if (!name || name.length > 120) {
    errors.name = "The node needs a name of at most 120 characters.";
  }
  const address = values.address.trim();
  const addressProblem = addressError(address);
  if (addressProblem) {
    errors.address = addressProblem;
  }
  if (!USER_RE.test(values.username.trim())) {
    errors.username = "The node user must be a POSIX account name.";
  }
  const port = Number(values.port);
  if (!/^\d+$/.test(values.port.trim()) || port < 1 || port > 65535) {
    errors.port = "The node SSH port must be between 1 and 65535.";
  }
  const identity = values.identity_file.trim();
  if (!identity || /["%]/.test(identity) || [...identity].some((character) => character.charCodeAt(0) < 32)) {
    errors.identity_file = "The SSH key file must be a path on the console host without %, double quotes or control characters.";
  }
  for (const key of ["working_directory", "data_root"] as const) {
    const value = values[key].trim();
    if (value && (!ROOT_RE.test(value.replace(/\/+$/, "")) || value.split("/").includes(".."))) {
      errors[key] = "Use an absolute path of letters, digits, ., _, - and /.";
    }
  }

  const known = values.known_hosts_file.trim();
  const knownChanged = known !== (node?.known_hosts_file ?? "");
  const pasted = values.host_key.trim();
  let hostKey = "";
  if (pasted) {
    if (knownChanged && known) {
      errors.host_key = "Give the node's host key or a known_hosts file, not both.";
    } else if (!errors.address) {
      try {
        hostKey = parseHostKey(pasted, address);
      } catch (failure) {
        errors.host_key = failure instanceof Error ? failure.message : String(failure);
      }
    }
  }
  const connectionMoved = !node || !sameAddress(address, node.address) || port !== node.port;
  if (!errors.host_key && !hostKey && connectionMoved && !(knownChanged && known)) {
    errors.host_key = "Give the node's host key (or a known_hosts file) for its address and port.";
  }

  if (Object.keys(errors).length) {
    return { errors, body: null };
  }
  const body: NodeBody = {
    ...(node ? { id: node.id } : {}),
    name,
    address,
    username: values.username.trim(),
    port,
    identity_file: identity,
    os_label: values.os_label.trim(),
    notes: values.notes,
  };
  if (values.working_directory.trim()) body.working_directory = values.working_directory.trim();
  if (values.data_root.trim()) body.data_root = values.data_root.trim();
  if (hostKey) body.host_key = hostKey;
  else if (knownChanged && known) body.known_hosts_file = known;
  return { errors, body };
}
