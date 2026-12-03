// A reviewed-engagement scenario for the Approvals, Evidence, Findings and Report screens (F8):
// two prepared runs, one queued run, one running, a completed nmap run that published evidence,
// five evidence records, four findings with mappings, legacy node commands and a generated
// report. The records are invented; the shapes follow the captured fixtures. Development and
// tests only (the captured demo engagement is empty).
import type { EngagementPayload, Evidence, Finding, ToolRun } from "./types";

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

const HOST = "kali-lab-01";
const TARGET = "203.0.113.5";

function run(id: string, tool: string, status: ToolRun["status"], argv: string[], extra: Partial<ToolRun> = {}): ToolRun {
  const when = new Date(Date.UTC(2026, 10, 7, 14, 30)).toISOString();
  return {
    id: id.padEnd(32, "0"),
    tool,
    action: "run",
    options: { target: TARGET },
    node_id: HOST,
    host: HOST,
    targets: [{ kind: "ip", value: TARGET }],
    inputs: {},
    steps: [{ argv, outputs: [], timeout: 300, ok_exit_codes: [0], env: {}, container: "" }],
    argv: [argv],
    outputs: {},
    files: [],
    status,
    created_at: when,
    started_at: "",
    finished_at: "",
    requested_by: "avery",
    approved_by: "",
    result: {},
    error: "",
    artifact_id: "",
    evidence_id: "",
    ...extra,
  };
}

const EVIDENCE: Evidence[] = [
  {
    id: "EVD-0001",
    title: "Scope walkthrough notes",
    source: "manual",
    content: "Rules of engagement read with the client. Lab network 203.0.113.0/24 only; no denial-of-service checks.",
    created_at: "2026-11-07T13:02:00Z",
    tags: ["notes"],
  },
  {
    id: "EVD-0002",
    title: "nmap service scan of 203.0.113.5",
    source: "nmap",
    content: "22/tcp  open  ssh      OpenSSH 8.9p1\n80/tcp  open  http     nginx 1.18.0\n443/tcp open  https    nginx 1.18.0\n23/tcp  open  telnet   BusyBox telnetd",
    created_at: "2026-11-07T13:40:00Z",
    tags: ["nmap", "discovery"],
  },
  {
    id: "EVD-0003",
    title: "TLS handshake against 203.0.113.5:443",
    source: "tls-inspect",
    content: "Protocol TLSv1.0 accepted\nCertificate: self-signed, expires 2026-12-01\nCipher: ECDHE-RSA-AES128-SHA",
    created_at: "2026-11-07T13:55:00Z",
    tags: ["tls"],
  },
  {
    id: "EVD-0004",
    title: "HTTP response headers",
    source: "http-inspect",
    content: "HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Powered-By: PHP/7.4.3\nNo Strict-Transport-Security header",
    created_at: "2026-11-07T14:10:00Z",
    tags: ["http"],
  },
  {
    id: "EVD-0005",
    title: "nuclei low-severity matches",
    source: "nuclei",
    content: '{"template-id":"http-missing-security-headers","info":{"severity":"low"},"host":"https://203.0.113.5"}',
    created_at: "2026-11-07T14:25:00Z",
    tags: ["nuclei", "web"],
  },
];

const FINDINGS: Finding[] = [
  {
    id: "FND-0001",
    title: "Telnet service exposed",
    severity: "High",
    summary: "BusyBox telnetd answers on 23/tcp of 203.0.113.5.",
    impact: "Credentials and sessions cross the network in clear text.",
    remediation: "Disable telnetd and use SSH with key authentication.",
    evidence_ids: ["EVD-0002"],
    status: "Observed",
    reproduction_steps: ["Run nmap -sV -p 23 203.0.113.5", "Confirm the telnetd banner"],
    retest_notes: "",
    attack_technique_ids: ["T1021"],
    owasp_category_ids: ["A05"],
    cis_control_ids: ["CIS-4"],
  },
  {
    id: "FND-0002",
    title: "TLS 1.0 accepted on 443",
    severity: "Medium",
    summary: "The HTTPS service negotiates TLSv1.0.",
    impact: "Sessions can be downgraded to a deprecated protocol.",
    remediation: "Allow TLS 1.2 and later only.",
    evidence_ids: ["EVD-0003"],
    status: "Drafted",
    reproduction_steps: [],
    retest_notes: "",
    attack_technique_ids: [],
    owasp_category_ids: ["A02"],
    cis_control_ids: [],
  },
  {
    id: "FND-0003",
    title: "Missing security headers",
    severity: "Low",
    summary: "No Strict-Transport-Security header; X-Powered-By discloses PHP 7.4.3.",
    impact: "Weakens transport protection and discloses the stack.",
    remediation: "Send HSTS and drop X-Powered-By.",
    evidence_ids: ["EVD-0004", "EVD-0005"],
    status: "Drafted",
    reproduction_steps: [],
    retest_notes: "",
    attack_technique_ids: [],
    owasp_category_ids: ["A05"],
    cis_control_ids: [],
  },
  {
    id: "FND-0004",
    title: "Certificate expires within 30 days",
    severity: "Info",
    summary: "The self-signed certificate on 443 expires on 2026-12-01.",
    impact: "Clients will refuse the service after expiry.",
    remediation: "Replace it with a certificate from the lab CA.",
    evidence_ids: ["EVD-0003", "EVD-0009"],
    status: "Hypothesis",
    reproduction_steps: [],
    retest_notes: "",
    attack_technique_ids: [],
    owasp_category_ids: [],
    cis_control_ids: [],
  },
];

const REPORT = `# Demo Engagement Security Report

Operator: avery
Environment: lab

## Executive Summary

The engagement currently tracks 1 asset, 0 discovery notes, 4 findings, and 5 evidence records.

## Tasks Run

| Group | Task | Host | State | Color | Headline |
|---|---|---|---|---|---|
| Discovery | nmap run | console | completed | red (serious) | telnet open on 203.0.113.5 |

## Findings

### FND-0001 Telnet service exposed

- Severity: High
- Evidence: EVD-0002
- Remediation: Disable telnetd and use SSH with key authentication.

### FND-0002 TLS 1.0 accepted on 443

- Severity: Medium
- Evidence: EVD-0003

## Evidence

- EVD-0002 nmap service scan of 203.0.113.5

> 23/tcp open telnet
- EVD-0003 TLS handshake against 203.0.113.5:443

## Limitations

This report records authorized lab testing only. It is not a guarantee that the target is free of vulnerabilities.
`;

/** The demo engagement turned into one with review work waiting. */
export function reviewScenario(base: EngagementPayload): EngagementPayload {
  const state = clone(base);
  const controls = state.engagement.agent_controls;
  controls.stopped = false;
  controls.frozen = false;
  state.engagement.rules_of_engagement.allowed_assets = [TARGET];
  state.engagement.attack_surface.assets = [{ id: "AST-0001", name: "lab web host", asset_type: "host", address: TARGET, services: [] }];
  state.engagement.evidence = clone(EVIDENCE);
  state.engagement.findings = clone(FINDINGS);
  state.engagement.evidence_artifacts = [
    {
      id: "ART-0001",
      title: "nmap.xml",
      artifact_type: "nmap-xml",
      path: "artifacts/nmap.xml",
      sha256: "3f786850e387550fdab836ed7e6dc881de23001b",
      source: "nmap",
      linked_evidence_ids: ["EVD-0002"],
      linked_finding_ids: ["FND-0001"],
      created_at: "2026-11-07T13:40:00Z",
      notes: "",
    },
  ];
  state.engagement.approval_requests = [
    {
      id: "APR-0001",
      node_id: HOST,
      command: "nmap -sV -p 22,80,443 203.0.113.5",
      requested_by: "avery",
      policy_decision: "allowed",
      risk_summary: "Bounded service scan",
      output_intent: "",
      output_path: "",
      target_asset_id: "AST-0001",
      status: "superseded in 0.7.0",
      requested_at: "2026-11-06T16:20:00Z",
      decided_at: "",
      decided_by: "",
      notes: "",
    },
    {
      id: "APR-0002",
      node_id: HOST,
      command: "curl -sI https://203.0.113.5",
      requested_by: "avery",
      policy_decision: "allowed",
      risk_summary: "Header fetch",
      output_intent: "",
      output_path: "",
      target_asset_id: "AST-0001",
      status: "superseded in 0.7.0",
      requested_at: "2026-11-06T16:31:00Z",
      decided_at: "",
      decided_by: "",
      notes: "",
    },
  ];
  state.engagement.guided_workflow.report_evidence_ids = ["EVD-0002", "EVD-0003"];
  state.engagement.guided_workflow.evidence_targets = { "EVD-0002": TARGET, "EVD-0003": TARGET };
  state.coverage = {
    attack: { tactics: [{ id: "TA0008", name: "Lateral Movement", techniques: [{ id: "T1021", name: "Remote Services" }] }], covered: 1, total: 25 },
    owasp: {
      categories: [
        { id: "A02", name: "Cryptographic Failures" },
        { id: "A05", name: "Security Misconfiguration" },
      ],
      covered: 2,
      total: 10,
    },
    cis: { controls: [{ id: "CIS-4", name: "Secure Configuration of Enterprise Assets and Software" }], covered: 1, total: 18 },
  };
  const done = run("5e1d", "nmap", "completed", ["nmap", "-sV", "-p", "22,23,80,443", "-oX", "nmap.xml", TARGET], {
    evidence_id: "EVD-0002",
    files: ["nmap.xml"],
    outputs: { "nmap.xml": { sha256: "3f786850e387550fdab836ed7e6dc881de23001b9a3c0f6b26d2cf6ab3d8ce11", bytes: 4_812 } },
    started_at: "2026-11-07T13:36:00Z",
    finished_at: "2026-11-07T13:40:00Z",
    approved_by: "avery",
  });
  const running = run("7c41", "nuclei", "running", ["nuclei", "-u", "https://203.0.113.5", "-severity", "low", "-jsonl", "-o", "nuclei.jsonl"], {
    started_at: "2026-11-07T14:20:00Z",
    approved_by: "avery",
    live: { step: 0, elapsed: 102, sizes: { "nuclei.jsonl": 62_464 } },
  });
  const queued = run("9a02", "testssl", "approved", ["testssl", "--jsonfile", "testssl.json", "203.0.113.5:443"], { approved_by: "avery", queue: 1 });
  const queued2 = run("9a03", "tcp-connect", "approved", ["tcp-connect", "203.0.113.5", "22,23,80,443"], { approved_by: "avery", queue: 2 });
  const pendingA = run("c3b1", "nmap", "pending", ["nmap", "-sV", "-p", "1-1024", "-oX", "nmap.xml", "203.0.113.5"]);
  const pendingB = run("d4e2", "naabu", "pending", ["naabu", "-host", "203.0.113.5", "-p", "-", "-json", "-o", "naabu.json"], { host: "cloud-audit-01", node_id: "cloud-audit-01" });
  state.tool_runs = [done, running, queued, queued2, pendingA, pendingB];
  state.report_preview = REPORT;
  state.workflow = {
    ...state.workflow,
    phase: "report",
    phase_number: 5,
    label: "Report",
    paused: false,
    complete: false,
    current_target: TARGET,
    target_choices: [TARGET],
    question: "The current report has been generated. Read it, check its limitations, and confirm the report review.",
    actions: [
      { label: "Open report", tab: "tab-reports" },
      { label: "Report reviewed", command: "/review-report" },
    ],
  };
  return state;
}
