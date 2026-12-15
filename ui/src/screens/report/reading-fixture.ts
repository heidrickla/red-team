// A finished, made-up engagement for reading the report and the findings' remediation status: eight
// findings across every severity and most statuses, retests, evidence and a generated report shaped as
// report_generator.py writes it. Hosts are documentation names and addresses (example.test, 192.0.2.0/24).
// Tests and the screenshot script only; the console never loads it. Type-only imports, so Node can run it.
import type { EngagementPayload, Evidence, Finding, FindingRetest } from "@/api/types";

export const READING_HOSTS = {
  shop: "shop.example.test",
  api: "api.example.test",
  mail: "192.0.2.31",
} as const;

const EVIDENCE: Evidence[] = [
  {
    id: "EVD-0001",
    title: "Order search returns a database error for a single quote",
    source: "manual",
    content: "GET https://shop.example.test/orders?q=%27 returned 500 with a SQL syntax error naming the orders table.",
    created_at: "2026-12-01T09:12:00Z",
    tags: ["web", "injection"],
  },
  {
    id: "EVD-0002",
    title: "Service scan of 192.0.2.31",
    source: "nmap",
    content: "22/tcp open ssh OpenSSH 9.6\n23/tcp open telnet BusyBox telnetd\n25/tcp open smtp Postfix",
    created_at: "2026-12-01T09:40:00Z",
    tags: ["nmap", "discovery"],
  },
  {
    id: "EVD-0003",
    title: "TLS handshake against api.example.test:443",
    source: "tls-inspect",
    content: "Negotiated TLSv1.0 with ECDHE-RSA-AES128-SHA when offered only TLSv1.0.",
    created_at: "2026-12-01T10:05:00Z",
    tags: ["tls"],
  },
  {
    id: "EVD-0004",
    title: "Admin sign-in accepted a password alone",
    source: "manual",
    content: "https://shop.example.test/admin accepted the test account's password with no second factor prompt.",
    created_at: "2026-12-01T10:30:00Z",
    tags: ["auth"],
  },
  {
    id: "EVD-0005",
    title: "Response headers from shop.example.test",
    source: "http-inspect",
    content: "Server: nginx\nX-Powered-By: PHP/8.1.2\nNo Strict-Transport-Security, no Content-Security-Policy.",
    created_at: "2026-12-01T10:44:00Z",
    tags: ["web", "headers"],
  },
  {
    id: "EVD-0006",
    title: "Stack trace on api.example.test/v2/cart",
    source: "manual",
    content: "A malformed JSON body returned a full stack trace with file paths and the framework version.",
    created_at: "2026-12-01T11:02:00Z",
    tags: ["web"],
  },
];

function finding(id: string, title: string, severity: Finding["severity"], status: string, text: Partial<Finding>): Finding {
  return {
    id,
    title,
    severity,
    status,
    summary: "",
    impact: "",
    remediation: "",
    evidence_ids: [],
    reproduction_steps: [],
    retest_notes: "",
    attack_technique_ids: [],
    owasp_category_ids: [],
    cis_control_ids: [],
    ...text,
  };
}

const FINDINGS: Finding[] = [
  finding("FND-0001", "SQL injection in the order search on shop.example.test", "Critical", "Reproduced", {
    summary: "The q parameter of /orders is placed into a SQL query without binding.",
    impact: "Any signed-in customer can read every order, including names and delivery addresses.",
    remediation: "Bind the search term as a query parameter and give the web account read access to its own tables only.",
    evidence_ids: ["EVD-0001"],
    reproduction_steps: ["Sign in as the test customer", "Search orders for a single quote", "Read the SQL error in the response"],
    owasp_category_ids: ["A03"],
    attack_technique_ids: ["T1190"],
  }),
  finding("FND-0002", "Admin panel accepts a password without a second factor", "High", "Impact Validated", {
    summary: "The /admin sign-in on shop.example.test asks for a password only.",
    impact: "A phished or reused administrator password gives full control of the catalogue and orders.",
    remediation: "Require a second factor for every administrator account and limit /admin to the office network.",
    evidence_ids: ["EVD-0004"],
    owasp_category_ids: ["A07"],
    cis_control_ids: ["CIS-6"],
  }),
  finding("FND-0003", "Telnet service exposed on 192.0.2.31", "High", "Fixed", {
    summary: "BusyBox telnetd answers on 23/tcp of the mail relay.",
    impact: "Credentials and sessions cross the network in clear text.",
    remediation: "Disable telnetd and use SSH with key authentication.",
    evidence_ids: ["EVD-0002"],
    retest_notes: "The client reports telnetd removed on 2026-12-09; awaiting a retest.",
    attack_technique_ids: ["T1021"],
    cis_control_ids: ["CIS-4"],
  }),
  finding("FND-0004", "TLS 1.0 accepted on api.example.test", "Medium", "Retested", {
    summary: "The API negotiates TLSv1.0 when a client offers nothing newer.",
    impact: "Sessions can be downgraded to a deprecated protocol.",
    remediation: "Allow TLS 1.2 and later only.",
    evidence_ids: ["EVD-0003"],
    owasp_category_ids: ["A02"],
  }),
  finding("FND-0005", "Stack traces returned by the cart API", "Medium", "Drafted", {
    summary: "A malformed body on /v2/cart returns the full exception with file paths.",
    impact: "Discloses the framework version and internal layout, which helps target other weaknesses.",
    remediation: "Return a generic error body and log the detail on the server only.",
    evidence_ids: ["EVD-0006"],
    owasp_category_ids: ["A05"],
  }),
  finding("FND-0006", "Missing security headers on shop.example.test", "Low", "Closed", {
    summary: "No Strict-Transport-Security header; X-Powered-By discloses PHP 8.1.2.",
    impact: "Weakens transport protection and discloses the stack.",
    remediation: "Send HSTS and drop X-Powered-By.",
    evidence_ids: ["EVD-0005"],
    owasp_category_ids: ["A05"],
  }),
  finding("FND-0007", "Session cookie lacks the SameSite attribute", "Low", "Observed", {
    summary: "The shop session cookie is sent on cross-site requests.",
    impact: "Raises the chance of cross-site request forgery on state-changing forms.",
    remediation: "Set SameSite=Lax on the session cookie.",
    evidence_ids: ["EVD-0005"],
  }),
  finding("FND-0008", "Certificate on api.example.test expires within 30 days", "Info", "Hypothesis", {
    summary: "The certificate's notAfter is 2027-01-05.",
    impact: "Clients will refuse the API after expiry.",
    remediation: "Renew the certificate and add an expiry alert.",
    evidence_ids: ["EVD-0003", "EVD-0009"],
  }),
];

const RETESTS: FindingRetest[] = [
  {
    id: "RT-0001",
    finding_id: "FND-0004",
    verdict: "fixed",
    summary: "TLSv1.0 refused; TLSv1.2 still negotiates.",
    evidence: "Handshake offering TLSv1.0 only: alert protocol_version.\nControl handshake with TLSv1.2: accepted.",
    notes: "",
    method: "manual",
    snapshot: {},
    created_at: "2026-12-10T14:00:00Z",
    requested_by: "avery",
  },
  {
    id: "RT-0002",
    finding_id: "FND-0001",
    verdict: "reproduced",
    summary: "The single quote still returns the SQL error.",
    evidence: "GET /orders?q=%27 returned 500 with the same error on 2026-12-10.",
    notes: "",
    method: "manual",
    snapshot: {},
    created_at: "2026-12-10T14:20:00Z",
    requested_by: "avery",
  },
];

function reportFor(name: string, findings: readonly Finding[]): string {
  const sections = findings.flatMap((item) => [
    `### ${item.id} ${item.title}`,
    "",
    `- Severity: ${item.severity}`,
    `- Status: ${item.status}`,
    `- Summary: ${item.summary}`,
    `- Impact: ${item.impact}`,
    `- Remediation: ${item.remediation}`,
    `- Evidence: ${item.evidence_ids.join(", ") || "None linked"}`,
    "",
  ]);
  return [
    `# ${name} Security Report`,
    "",
    "Operator: avery",
    "Environment: lab",
    "",
    "## Executive Summary",
    "",
    `The engagement currently tracks 3 assets, 0 discovery notes, ${findings.length} findings, and ${EVIDENCE.length} evidence records.`,
    "",
    "## Results Needing Attention",
    "",
    "- red nmap run on console: telnet open on 192.0.2.31",
    "- amber tls-inspect run on console: TLSv1.0 accepted on api.example.test:443",
    `- Findings: ${findings.length} (see Findings)`,
    "",
    "## Tasks Run",
    "",
    "| Group | Task | Host | State | Color | Headline |",
    "|---|---|---|---|---|---|",
    "| Network discovery and port scanning | nmap run | console | completed | red (serious) | telnet open on 192.0.2.31 |",
    "| TLS | tls-inspect run | console | completed | amber (attention) | TLSv1.0 accepted on api.example.test:443 |",
    "| Web | http-inspect run | console | completed | amber (attention) | X-Powered-By discloses PHP 8.1.2 |",
    "| Supply chain and secrets | file-hash run | console | completed | gray (info) | 1 file hashed |",
    "",
    "## Tasks That Could Not Run",
    "",
    "- Web: nuclei run on console (failed): nuclei is not installed on the console host",
    "",
    "## Attack Surface",
    "",
    "- AST-0001 storefront (host) shop.example.test",
    "- AST-0002 cart API (host) api.example.test",
    "- AST-0003 mail relay (host) 192.0.2.31",
    "",
    "## Findings",
    "",
    ...sections,
    "## Limitations",
    "",
    "- A colour is a reading of the tool's output, not a confirmed vulnerability; each needs analyst validation.",
    "- A green result covers only the target, ports and options that run used; it does not clear the host.",
    "",
  ].join("\n");
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** The captured demo payload turned into a finished engagement whose report is current. */
export function readingScenario(base: EngagementPayload): EngagementPayload {
  const state = clone(base);
  state.engagement.name = "Example Storefront Review";
  state.engagement.agent_controls.stopped = false;
  state.engagement.agent_controls.frozen = false;
  state.engagement.rules_of_engagement.allowed_assets = [READING_HOSTS.mail, `domain:${READING_HOSTS.shop}`, `domain:${READING_HOSTS.api}`];
  state.engagement.attack_surface.assets = [
    { id: "AST-0001", name: "storefront", asset_type: "host", address: READING_HOSTS.shop, services: [] },
    { id: "AST-0002", name: "cart API", asset_type: "host", address: READING_HOSTS.api, services: [] },
    { id: "AST-0003", name: "mail relay", asset_type: "host", address: READING_HOSTS.mail, services: [] },
  ];
  state.engagement.evidence = clone(EVIDENCE);
  state.engagement.findings = clone(FINDINGS);
  state.engagement.finding_retests = clone(RETESTS);
  state.engagement.finding_cases = [];
  state.engagement.guided_workflow.report_evidence_ids = ["EVD-0001", "EVD-0002", "EVD-0003", "EVD-0004"];
  state.coverage = {
    attack: {
      tactics: [
        { id: "TA0001", name: "Initial Access", techniques: [{ id: "T1190", name: "Exploit Public-Facing Application" }] },
        { id: "TA0008", name: "Lateral Movement", techniques: [{ id: "T1021", name: "Remote Services" }] },
      ],
      covered: 2,
      total: 25,
    },
    owasp: {
      categories: [
        { id: "A02", name: "Cryptographic Failures" },
        { id: "A03", name: "Injection" },
        { id: "A05", name: "Security Misconfiguration" },
        { id: "A07", name: "Identification and Authentication Failures" },
      ],
      covered: 4,
      total: 10,
    },
    cis: {
      controls: [
        { id: "CIS-4", name: "Secure Configuration of Enterprise Assets and Software" },
        { id: "CIS-6", name: "Access Control Management" },
      ],
      covered: 2,
      total: 18,
    },
  };
  state.tool_runs = [];
  state.report_preview = reportFor(state.engagement.name, FINDINGS);
  state.workflow = {
    ...state.workflow,
    phase: "report",
    phase_number: 5,
    label: "Report",
    paused: false,
    complete: false,
    current_target: READING_HOSTS.mail,
    target_choices: [READING_HOSTS.mail],
    question: "The current report has been generated. Read it, check its limitations, and confirm the report review.",
    actions: [
      { label: "Open report", tab: "tab-reports" },
      { label: "Report reviewed", command: "/review-report" },
    ],
    stages: state.workflow.stages.map((stage) => ({ ...stage, status: stage.id === "report" ? "current" : "done" })),
  };
  return state;
}
