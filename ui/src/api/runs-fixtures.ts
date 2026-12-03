// Invented nuclei runs for the fixture server's `?scenario=active` (development and VITE_API_FIXTURES=1
// builds only) and for the Runs screens' tests: one running, one published, one failed.
import type { RunStatus, ToolRun } from "./types";

/** The id of the running run in `?scenario=active`. */
export const MOCK_ACTIVE_RUN = "7c41e0a9b2d84f0c9e3a51c6d2f08b17";

const MIB = 1024 * 1024;

export const NUCLEI_ARGV = [
  "nuclei", "-jsonl", "-o", "nuclei.jsonl", "-silent", "-no-color", "-rate-limit", "20", "-c", "5", "-timeout", "10",
  "-retries", "1", "-disable-update-check", "-no-interactsh", "-severity", "low,medium,high,critical", "-u", "https://203.0.113.5:443",
];

const NUCLEI_OUTPUTS = [
  { name: "stdout.txt", cap: 8 * MIB, required: false },
  { name: "stderr.txt", cap: 8 * MIB, required: false },
  { name: "nuclei.jsonl", cap: 8 * MIB, required: true },
];

function base(id: string, status: RunStatus, startedAgoSeconds: number, lasted: number): ToolRun {
  const started = new Date(Date.now() - startedAgoSeconds * 1000).toISOString();
  const finished = lasted > 0 ? new Date(Date.now() - (startedAgoSeconds - lasted) * 1000).toISOString() : "";
  return {
    id,
    tool: "nuclei",
    action: "run",
    options: { origin: "https://203.0.113.5:8443", severity: "low" },
    node_id: "kali-lab-01",
    host: "kali-lab-01",
    targets: [{ kind: "ip", value: "203.0.113.5" }],
    inputs: {},
    steps: [{ argv: NUCLEI_ARGV, outputs: NUCLEI_OUTPUTS, timeout: 900, ok_exit_codes: [0], env: {}, container: "" }],
    argv: [NUCLEI_ARGV],
    outputs: {},
    files: [],
    status,
    created_at: new Date(Date.now() - (startedAgoSeconds + 140) * 1000).toISOString(),
    started_at: started,
    finished_at: finished,
    requested_by: "avery",
    approved_by: "avery",
    result: {},
    error: "",
    artifact_id: "",
    evidence_id: "",
  };
}

/** A completed run: result.json and its three outputs published. */
export function completedRun(): ToolRun {
  return {
    ...base("a1".repeat(16), "completed", 86_400, 214),
    outputs: {
      "result.json": { sha256: "4".repeat(64), bytes: 1_204 },
      "stdout.txt": { sha256: "0".repeat(64), bytes: 412_000 },
      "stderr.txt": { sha256: "1".repeat(64), bytes: 2_150 },
      "nuclei.jsonl": { sha256: "2".repeat(64), bytes: 61_440 },
    },
    files: ["result.json", "stdout.txt", "stderr.txt", "nuclei.jsonl"],
    result: { outcome: { level: "amber", headline: "3 medium", counts: { medium: 3 } } },
  };
}

/** A run that exited with a code outside ok_exit_codes; a failed run publishes no files. */
export function failedRun(): ToolRun {
  return {
    ...base("b2".repeat(16), "failed", 172_800, 6),
    error: "nuclei exited with code 2; see stderr.txt in the run directory.",
  };
}

/** A running run whose output grows with the clock, for a slow fake tool. */
export function growingRun(elapsed: number): ToolRun {
  const run = base(MOCK_ACTIVE_RUN, "running", elapsed, 0);
  return {
    ...run,
    options: { origin: "https://203.0.113.5:443", severity: "low" },
    live: {
      step: 0,
      elapsed,
      limit: 900,
      sizes: { "stdout.txt": 1_844 * elapsed, "stderr.txt": 21 * elapsed, "nuclei.jsonl": 612 * elapsed },
      caps: Object.fromEntries(NUCLEI_OUTPUTS.map((output) => [output.name, output.cap])),
    },
  };
}
