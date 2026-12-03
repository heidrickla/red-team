// Client-side checks that mirror normalize_field (adapters/base.py) and scope.py.
// The server stays the authority: these only refuse early what it would refuse.

import type { FieldContext, FieldSpec } from "./types";

export type TargetKind = "ip" | "cidr" | "domain" | "path" | "image" | "aws" | "ad" | "k8s-node";

export interface Target {
  kind: TargetKind;
  value: string;
}

interface Address {
  version: 4 | 6;
  value: bigint;
}

const IPV4_PART = /^(0|[1-9][0-9]{0,2})$/;
const HEX_GROUP = /^[0-9a-fA-F]{1,4}$/;

function parseIPv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!IPV4_PART.test(part) || Number(part) > 255) return null;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

function parseIPv6(text: string): bigint | null {
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (half: string): bigint[] | null => {
    if (half === "") return [];
    const out: bigint[] = [];
    const items = half.split(":");
    for (let index = 0; index < items.length; index += 1) {
      const item = items[index];
      if (index === items.length - 1 && item.includes(".")) {
        const v4 = parseIPv4(item);
        if (v4 === null) return null;
        out.push(v4 >> 16n, v4 & 0xffffn);
      } else if (HEX_GROUP.test(item)) {
        out.push(BigInt(`0x${item}`));
      } else {
        return null;
      }
    }
    return out;
  };
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  if (head === null || tail === null) return null;
  if (halves.length === 1 && head.length !== 8) return null;
  if (halves.length === 2 && head.length + tail.length > 7) return null;
  const all = [...head, ...Array(8 - head.length - tail.length).fill(0n), ...tail];
  return all.reduce((value, group) => (value << 16n) | group, 0n);
}

const MAPPED_PREFIX = 0xffffn << 32n;

function parseAddress(text: string): Address | null {
  const v4 = parseIPv4(text);
  if (v4 !== null) return { version: 4, value: v4 };
  if (!text.includes(":")) return null;
  const v6 = parseIPv6(text);
  return v6 === null ? null : { version: 6, value: v6 };
}

function isMulticast(address: Address): boolean {
  return address.version === 4 ? address.value >> 28n === 14n : address.value >> 120n === 0xffn;
}

// scope.parse_ip: one literal address, mapped IPv6 folded to IPv4.
export function parseIp(text: string): Address {
  const message = "Use one literal IPv4 or IPv6 address, not a hostname or range.";
  if (text.includes("%")) throw new Error("Unspecified, multicast and zone-qualified addresses are not supported.");
  const address = parseAddress(text);
  if (address === null) throw new Error(message);
  if (address.value === 0n || isMulticast(address)) {
    throw new Error("Unspecified, multicast and zone-qualified addresses are not supported.");
  }
  if (address.version === 6 && address.value >> 32n === MAPPED_PREFIX >> 32n) {
    return { version: 4, value: address.value & 0xffffffffn };
  }
  return address;
}

interface Network {
  version: 4 | 6;
  base: bigint;
  prefix: number;
}

function bits(version: 4 | 6): number {
  return version === 4 ? 32 : 128;
}

function maskOf(version: 4 | 6, prefix: number): bigint {
  const width = BigInt(bits(version));
  return ((1n << width) - 1n) ^ ((1n << (width - BigInt(prefix))) - 1n);
}

function netmaskPrefix(text: string): number | null {
  const mask = parseIPv4(text);
  if (mask === null) return null;
  for (let prefix = 0; prefix <= 32; prefix += 1) {
    if (maskOf(4, prefix) === mask) return prefix;
  }
  return null;
}

// scope.parse_network with strict=False.
export function parseNetwork(text: string): Network {
  const message = "Use a literal IP network in CIDR form.";
  const [addressText, prefixText, ...rest] = text.split("/");
  if (rest.length) throw new Error(message);
  const address = parseAddress(addressText);
  if (address === null) throw new Error(message);
  let prefix = bits(address.version);
  if (prefixText !== undefined) {
    if (/^[0-9]+$/.test(prefixText)) prefix = Number(prefixText);
    else if (address.version === 4 && netmaskPrefix(prefixText) !== null) prefix = netmaskPrefix(prefixText) as number;
    else throw new Error(message);
    if (prefix > bits(address.version)) throw new Error(message);
  }
  let network: Network = { version: address.version, base: address.value & maskOf(address.version, prefix), prefix };
  if (network.version === 6 && network.base >> 32n === MAPPED_PREFIX >> 32n && prefix >= 96) {
    network = { version: 4, base: network.base & 0xffffffffn, prefix: prefix - 96 };
  }
  return network;
}

function networkSize(network: Network): bigint {
  return 1n << BigInt(bits(network.version) - network.prefix);
}

function formatAddress(version: 4 | 6, value: bigint): string {
  if (version === 4) return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join(".");
  const groups = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) groups.push(((value >> shift) & 0xffffn).toString(16));
  return groups.join(":");
}

const LABEL = "(?!-)[a-z0-9-]{1,63}(?<!-)";
const DOMAIN_RE = new RegExp(`^(?:${LABEL}\\.)+[a-z][a-z0-9-]{0,62}(?<!-)$`);
const NODE_NAME_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const IMAGE_RE = /^[a-z0-9][a-z0-9._/:-]{0,254}(?:@sha256:[0-9a-f]{64})?$/;
const AWS_RE = /^[0-9]{12}$/;
const WINDOWS_PATH_RE = /^[A-Za-z]:[\\/]/;
const PROFILE_RE = /^[A-Za-z0-9_+=,.@-]{1,64}$/;
const ACCOUNT_RE = /^(?=.{1,64}$)[A-Za-z0-9._-]+\$?$/;
const REGION_RE = /^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]$/;
const RUN_ID_RE = /^[0-9a-f]{32}$/;
const INTEGER_RE = /^[+-]?[0-9]+$/;

export function normalizeDomain(value: string): string {
  const name = value.trim().replace(/\.$/, "").toLowerCase();
  if (name.length > 253 || !DOMAIN_RE.test(name)) throw new Error("Use a DNS domain name such as lab.example.com.");
  return name;
}

function isWindowsPath(...values: string[]): boolean {
  return values.some((value) => WINDOWS_PATH_RE.test(value));
}

function pathParts(value: string, windows: boolean): string[] {
  return value.split(windows ? /[\\/]+/ : /\/+/).filter((part) => part !== "" && part !== ".");
}

// scope.normalize_path: absolute, no '..' components.
export function normalizePath(value: string): string {
  const windows = isWindowsPath(value);
  const absolute = windows || value.startsWith("/");
  const parts = pathParts(value, windows);
  if (!absolute || parts.includes("..") || hasControl(value)) {
    throw new Error("Use an absolute path without '..' components.");
  }
  if (windows) return `${parts[0]}\\${parts.slice(1).join("\\")}`;
  return `/${parts.join("/")}`;
}

function pathWithin(target: string, root: string): boolean {
  const windows = isWindowsPath(target, root);
  const fold = (text: string) => (windows ? text.toLowerCase() : text);
  const child = pathParts(fold(target), windows);
  const parent = pathParts(fold(root), windows);
  return parent.length <= child.length && parent.every((part, index) => child[index] === part);
}

function imageRepository(reference: string): string {
  const bare = reference.split("@", 1)[0];
  const last = bare.slice(bare.lastIndexOf("/") + 1);
  return last.includes(":") ? bare.slice(0, bare.lastIndexOf(":")) : bare;
}

export function makeTarget(kind: TargetKind, value: string): Target {
  switch (kind) {
    case "ip": {
      const address = parseIp(value);
      return { kind, value: formatAddress(address.version, address.value) };
    }
    case "cidr": {
      const network = parseNetwork(value);
      if (network.base === 0n || isMulticast({ version: network.version, value: network.base })) {
        throw new Error("Unspecified and multicast networks are not supported.");
      }
      return { kind, value: `${formatAddress(network.version, network.base)}/${network.prefix}` };
    }
    case "domain":
    case "ad":
      return { kind, value: normalizeDomain(value) };
    case "path":
      return { kind, value: normalizePath(value) };
    case "image":
      if (IMAGE_RE.test(value)) return { kind, value };
      break;
    case "aws":
      if (AWS_RE.test(value)) return { kind, value };
      break;
    case "k8s-node":
      if (NODE_NAME_RE.test(value.toLowerCase())) return { kind, value: value.toLowerCase() };
      break;
  }
  throw new Error(`Invalid ${kind} target.`);
}

const PREFIXED: TargetKind[] = ["domain", "path", "image", "aws", "ad", "k8s-node"];

export function parseEntry(entry: string): Target | null {
  const text = entry.trim();
  const colon = text.indexOf(":");
  if (colon > 0) {
    const prefix = text.slice(0, colon).toLowerCase() as TargetKind;
    if (PREFIXED.includes(prefix)) {
      try {
        return makeTarget(prefix, text.slice(colon + 1).trim());
      } catch {
        return null;
      }
    }
  }
  try {
    const network = parseNetwork(text);
    return { kind: "cidr", value: `${formatAddress(network.version, network.base)}/${network.prefix}` };
  } catch {
    return null;
  }
}

function covers(entry: Target, target: Target): boolean {
  if (entry.kind === "cidr" && (target.kind === "ip" || target.kind === "cidr")) {
    const outer = parseNetwork(entry.value);
    const inner = parseNetwork(target.value);
    if (outer.version !== inner.version || inner.prefix < outer.prefix) return false;
    return (inner.base & maskOf(outer.version, outer.prefix)) === outer.base;
  }
  if (entry.kind !== target.kind) return false;
  if (target.kind === "domain") return target.value === entry.value || target.value.endsWith(`.${entry.value}`);
  if (target.kind === "path") return pathWithin(target.value, entry.value);
  if (target.kind === "image") return target.value === entry.value || imageRepository(target.value) === entry.value;
  return target.value === entry.value;
}

// The first authorized entry that covers the target, as scope.in_scope decides it.
export function coveringEntry(target: Target, allowed: string[]): string | null {
  for (const entry of allowed) {
    const parsed = parseEntry(entry);
    if (parsed !== null && covers(parsed, target)) return entry.trim();
  }
  return null;
}

function hasControl(text: string): boolean {
  return [...text].some((character) => character.charCodeAt(0) < 32);
}

function toInt(text: string, label: string): number {
  if (!INTEGER_RE.test(text)) throw new Error(`${label} must be an integer.`);
  return Number(text);
}

export function originHost(text: string): string {
  const match = /^(https?):\/\/(\[[^\]]*\]|[^/:?#@[\]]*)(?::([0-9]*))?\/?$/.exec(text);
  if (match === null || match[2] === "") {
    throw new Error("Use an IP-based http(s) origin with an optional port, and no path, query or credentials.");
  }
  if (match[3] !== undefined) {
    if (match[3] === "" || Number(match[3]) > 65535) throw new Error("Invalid HTTP origin port.");
  }
  return match[2].replace(/^\[|\]$/g, "");
}

export interface OriginParts {
  scheme: "http" | "https";
  host: string;
  port: string;
}

export function splitOrigin(value: string): OriginParts {
  const match = /^(https?):\/\/(\[[^\]]*\]|[^:]*)(?::(.*))?$/.exec(value);
  if (match === null) return { scheme: "https", host: value, port: "" };
  return { scheme: match[1] as "http" | "https", host: match[2].replace(/^\[|\]$/g, ""), port: match[3] ?? "" };
}

export function joinOrigin({ scheme, host, port }: OriginParts): string {
  const shown = host.includes(":") ? `[${host}]` : host;
  return `${scheme}://${shown}${port !== "" ? `:${port}` : ""}`;
}

// The node-path value the server receives: the node's data root joined to what was typed.
export function nodePathValue(text: string, root: string): string {
  const typed = text.trim();
  if (typed === "" || !root) return typed;
  const base = root.replace(/\/+$/, "");
  if (typed === base || typed.startsWith(`${base}/`)) return typed;
  return `${base}/${typed.replace(/^\/+/, "")}`;
}

export function accountDigits(text: string): string {
  return text.replace(/\s+/g, "");
}

// The value the server stores for a field, normalised the way the form submits it.
export function submittedValue(field: FieldSpec, raw: string, context: FieldContext): string {
  if (field.kind === "node-path") return nodePathValue(raw, context.nodeDataRoot);
  if (field.kind === "aws-account") return accountDigits(raw);
  if (field.kind === "origin" && splitOrigin(raw).host.trim() === "") return "";
  if (field.kind === "ports" || field.kind === "regions") {
    return raw.split(",").map((item) => item.trim()).filter(Boolean).join(",");
  }
  return raw.trim();
}

// One field's value against normalize_field; returns the server's message or null.
export function checkField(field: FieldSpec, raw: string, context: FieldContext): string | null {
  const text = submittedValue(field, raw, context);
  if (text === "") {
    return field.required && field.default === "" ? `${field.label} is required.` : null;
  }
  if (hasControl(raw)) return `${field.label} must be text without control characters.`;
  try {
    checkValue(field, text, context);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

function checkValue(field: FieldSpec, text: string, context: FieldContext): void {
  switch (field.kind) {
    case "ip":
      makeTarget("ip", text);
      return;
    case "cidr": {
      makeTarget("cidr", text);
      const limit = field.maximum || 1;
      if (networkSize(parseNetwork(text)) > BigInt(limit)) {
        throw new Error(`${field.label} may cover at most ${limit} addresses.`);
      }
      return;
    }
    case "origin":
      parseIp(originHost(text));
      return;
    case "ports": {
      const items = text.split(",");
      if (!items.every((item) => INTEGER_RE.test(item.trim()))) {
        throw new Error("Ports must be a comma-separated list of integers.");
      }
      const ports = items.map(Number);
      const limit = field.maximum || 32;
      if (ports.length < 1 || ports.length > limit || ports.some((port) => port < 1 || port > 65535)) {
        throw new Error(`Choose 1 to ${limit} individual ports between 1 and 65535.`);
      }
      return;
    }
    case "port": {
      const port = toInt(text, field.label);
      if (port < 1 || port > 65535) throw new Error("Port must be between 1 and 65535.");
      return;
    }
    case "int": {
      const number = toInt(text, field.label);
      if (number < field.minimum || number > field.maximum) {
        throw new Error(`${field.label} must be between ${field.minimum} and ${field.maximum}.`);
      }
      return;
    }
    case "choice":
      if (!field.choices.includes(text)) throw new Error(`${field.label} must be one of: ${field.choices.join(", ")}.`);
      return;
    case "domain":
      makeTarget("domain", text);
      return;
    case "server-name":
      normalizeDomain(text);
      return;
    case "ad-domain":
      makeTarget("ad", text);
      return;
    case "k8s-node":
      makeTarget("k8s-node", text);
      return;
    case "image":
      makeTarget("image", text);
      return;
    case "aws-account":
      makeTarget("aws", text);
      return;
    case "node-path": {
      const path = makeTarget("path", text).value;
      const root = context.nodeDataRoot;
      if (root && !pathWithin(path, root)) {
        throw new Error(`${field.label} must be under the node's data directory ${root}.`);
      }
      return;
    }
    case "local-file":
      // The server resolves the path on the console host and checks it is a file of at most 8 MiB.
      return;
    case "run-ref": {
      if (!RUN_ID_RE.test(text)) throw new Error(`${field.label} must be a tool run ID.`);
      const run = context.runs.find((item) => item.id === text);
      if (run && field.ref_tool && (run.tool !== field.ref_tool || run.status !== "completed")) {
        throw new Error(`${field.label} must be a completed ${field.ref_tool} run.`);
      }
      if (run && field.ref_output && !(field.ref_output in (run.outputs ?? {}))) {
        throw new Error(`Run ${text} has no ${field.ref_output} output.`);
      }
      return;
    }
    case "aws-profile":
      if (!PROFILE_RE.test(text) || text.startsWith("-")) throw new Error("Use a profile name, not a credential.");
      return;
    case "account":
      if (!ACCOUNT_RE.test(text) || text.startsWith("-")) {
        throw new Error(
          `${field.label} must be a plain account name of 1 to 64 letters, digits, '.', '_' or '-', ` +
            "optionally ending in '$'; credentials stay on the node.",
        );
      }
      return;
    case "regions": {
      const regions = [...new Set(text.split(",").map((item) => item.trim()))];
      const limit = field.maximum || 4;
      if (regions.length < 1 || regions.length > limit || !regions.every((item) => REGION_RE.test(item))) {
        throw new Error(`Choose 1 to ${limit} region names such as us-east-1.`);
      }
      return;
    }
    case "asset":
      if (!context.assets.some((asset) => asset.id === text)) throw new Error("Select an existing inventory asset.");
      return;
  }
}

// The scope target a field's value authorizes against, or null when the kind has none or the value is invalid.
export function fieldTarget(field: FieldSpec, raw: string, context: FieldContext): Target | null {
  const text = submittedValue(field, raw, context);
  if (text === "") return null;
  try {
    switch (field.kind) {
      case "ip":
        return makeTarget("ip", text);
      case "cidr":
        return makeTarget("cidr", text);
      case "origin":
        return makeTarget("ip", originHost(text));
      case "domain":
        return makeTarget("domain", text);
      case "ad-domain":
        return makeTarget("ad", text);
      case "k8s-node":
        return makeTarget("k8s-node", text);
      case "node-path":
        return makeTarget("path", text);
      case "image":
        return makeTarget("image", text);
      case "aws-account":
        return makeTarget("aws", text);
      default:
        return null;
    }
  } catch {
    return null;
  }
}

export const TARGET_KINDS = new Set(["ip", "cidr", "origin", "domain", "ad-domain", "k8s-node", "node-path", "image", "aws-account"]);
export const NETWORK_KINDS = new Set(["ip", "cidr", "origin"]);
