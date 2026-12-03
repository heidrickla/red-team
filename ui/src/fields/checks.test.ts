import { describe, expect, it } from "vitest";
import { checkField, coveringEntry, fieldTarget } from "./checks";
import { EMPTY_CONTEXT } from "./form";
import { makeField } from "./testing";
import type { FieldContext, FieldKind, FieldSpec } from "./types";

const RUN_ID = "0123456789abcdef0123456789abcdef";
const context: FieldContext = {
  ...EMPTY_CONTEXT,
  assets: [{ id: "asset-1" }],
  runs: [
    { id: RUN_ID, tool: "scanner", status: "completed", outputs: { "out.json": {} } },
    { id: "f".repeat(32), tool: "scanner", status: "failed", outputs: {} },
  ],
};
const onNode: FieldContext = { ...context, nodeDataRoot: "/opt/redteam/data" };

interface Case {
  kind: FieldKind;
  extra?: Partial<FieldSpec>;
  ctx?: FieldContext;
  bad: string[];
  good: string[];
}

// Each refusal mirrors normalize_field in adapters/base.py.
const CASES: Case[] = [
  { kind: "ip", bad: ["host.example", "224.0.0.1", "0.0.0.0", "198.51.100.0/24", "010.0.0.1", "fe80::1%eth0"], good: ["203.0.113.5", "fe80::1", "::ffff:198.51.100.1"] },
  { kind: "cidr", extra: { maximum: 64 }, bad: ["198.51.100.0/25", "0.0.0.0/0", "198.51.100.0/33", "lab.example"], good: ["198.51.100.0/26", "198.51.100.5", "198.51.100.0/255.255.255.192"] },
  { kind: "cidr", bad: ["198.51.100.0/31"], good: ["198.51.100.7/32"] },
  {
    kind: "origin",
    bad: ["https://lab.example", "https://198.51.100.5/admin", "ftp://198.51.100.5", "https://user@198.51.100.5", "https://198.51.100.5?a=1", "https://198.51.100.5:70000", "https://198.51.100.5#x"],
    good: ["https://198.51.100.5:8443", "http://198.51.100.5", "http://[fe80::1]:8080", "https://198.51.100.5/"],
  },
  { kind: "ports", extra: { maximum: 32 }, bad: ["0", "65536", "22,abc", Array.from({ length: 33 }, (_, i) => String(i + 1)).join(",")], good: ["22,80,443,8443", "22"] },
  { kind: "port", bad: ["0", "70000", "https"], good: ["443", "1"] },
  { kind: "int", extra: { minimum: 1, maximum: 10 }, bad: ["0", "11", "2.5"], good: ["2", "10"] },
  { kind: "choice", extra: { choices: ["info", "low", "high"] }, bad: ["urgent", "LOW"], good: ["low"] },
  { kind: "domain", bad: ["localhost", "-a.example", "a_b.example", "198.51.100.5"], good: ["lab.example.com", "Lab.Example.com."] },
  { kind: "server-name", bad: ["localhost", "198.51.100.5", "a_b.example", "lab.example --file x"], good: ["device.lab.example", "Device.Lab.Example."] },
  { kind: "ad-domain", bad: ["CORP", "corp..lab"], good: ["corp.lab.example"] },
  { kind: "k8s-node", bad: ["-node", "node_1"], good: ["worker-1", "Worker-1"] },
  { kind: "image", bad: ["Registry/App", "-x"], good: ["registry.lab/app:1.2", "alpine"] },
  { kind: "aws-account", bad: ["12345", "1111 2222 333a", "1111222233334"], good: ["1111 2222 3333", "111122223333"] },
  { kind: "aws-profile", bad: ["-x", "AKIA:secret", "a b"], good: ["lab-audit"] },
  { kind: "account", bad: ["user@realm", "user:secret", "-x", "a$b"], good: ["svc-audit", "HOST01$"] },
  { kind: "regions", extra: { maximum: 4 }, bad: ["useast1", "us-east-1,us-west-2,eu-west-1,eu-west-2,eu-central-1"], good: ["us-east-1,us-west-2", "us-gov-west-1"] },
  { kind: "asset", bad: ["asset-9"], good: ["asset-1"] },
  { kind: "run-ref", extra: { ref_tool: "scanner", ref_output: "out.json" }, bad: ["abc", "f".repeat(32)], good: [RUN_ID] },
  { kind: "node-path", ctx: onNode, bad: ["../etc/passwd", "a/../../x"], good: ["nuclei-templates/http/misconfiguration", "/opt/redteam/data/seclists/x.txt"] },
  { kind: "node-path", bad: ["relative/path", "/srv/../etc"], good: ["/srv/repo"] },
  { kind: "local-file", bad: [], good: ["/tmp/nmap.xml"] },
];

describe("client checks", () => {
  it.each(CASES.flatMap((item) => item.bad.map((value) => [item.kind, value, item] as const)))(
    "%s refuses %j",
    (_kind, value, item) => {
      expect(checkField(makeField(item.kind, item.extra), value, item.ctx ?? context)).not.toBeNull();
    },
  );

  it.each(CASES.flatMap((item) => item.good.map((value) => [item.kind, value, item] as const)))(
    "%s accepts %j",
    (_kind, value, item) => {
      expect(checkField(makeField(item.kind, item.extra), value, item.ctx ?? context)).toBeNull();
    },
  );

  it("refuses an empty required field with no default, as prepare does", () => {
    expect(checkField(makeField("local-file", { label: "Saved output file" }), "", context)).toBe("Saved output file is required.");
    expect(checkField(makeField("ports", { default: "22,80,443" }), "", context)).toBeNull();
    expect(checkField(makeField("image", { required: false }), "", context)).toBeNull();
  });

  it("refuses control characters", () => {
    expect(checkField(makeField("ip"), "198.51.100.5\u0001", context)).toBe("Value must be text without control characters.");
  });

  it("names the node's data root when a path leaves it", () => {
    expect(checkField(makeField("node-path", { label: "Templates" }), "x/../../etc", onNode)).toBe(
      "Use an absolute path without '..' components.",
    );
  });
});

describe("scope lines", () => {
  const allowed = ["203.0.113.0/24", "aws:111122223333", "domain:lab.example", "path:/opt/redteam/data", "image:registry.lab/app"];
  const cover = (kind: FieldKind, value: string, ctx: FieldContext = context) => {
    const target = fieldTarget(makeField(kind), value, ctx);
    return target && coveringEntry(target, allowed);
  };

  it("finds the authorized entry that covers each target kind", () => {
    expect(cover("ip", "203.0.113.5")).toBe("203.0.113.0/24");
    expect(cover("origin", "https://203.0.113.5:8443")).toBe("203.0.113.0/24");
    expect(cover("cidr", "203.0.113.0/26")).toBe("203.0.113.0/24");
    expect(cover("aws-account", "1111 2222 3333")).toBe("aws:111122223333");
    expect(cover("domain", "www.lab.example")).toBe("domain:lab.example");
    // A server name only rides on the connection to the run's IP, so it authorizes against no scope line.
    expect(fieldTarget(makeField("server-name"), "www.lab.example", context)).toBeNull();
    expect(cover("node-path", "wordlists/a.txt", onNode)).toBe("path:/opt/redteam/data");
    expect(cover("image", "registry.lab/app:1.2")).toBe("image:registry.lab/app");
  });

  it("finds none outside the scope", () => {
    expect(cover("ip", "198.51.100.5")).toBeNull();
    expect(cover("cidr", "203.0.112.0/23")).toBeNull();
    expect(cover("domain", "notlab.example")).toBeNull();
    expect(cover("aws-account", "999988887777")).toBeNull();
  });
});
