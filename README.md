# Red Team AI Toolkit

An authorization-first console for professional red team and penetration testing engagements: every tool runs as a managed run that is checked against typed scope, started by an admin, bounded, and turned into hashed evidence.

It is for authorized testing only. Use it on systems you own or have written permission to test, within the rules of engagement you were given. The toolkit has no malware, credential theft, stealth, persistence, destructive actions or unsupervised exploitation.

![Tasks dashboard showing the engagement objective, scope, run results, and tool readiness by host](docs/screenshots/tasks.png)

The sample inventory review has a completed checksum record, two evidence records, and one drafted finding.

## Install

```bash
pip install git+https://github.com/heidrickla/red-team
```

This installs the `redteam-ai` command and the console. The package uses only the Python standard library at runtime, and the built console ships inside it.

## Requirements

| | |
| --- | --- |
| Console | Python 3.11 or newer on Linux or Windows, and a browser |
| Execution node | optional: Ubuntu 24.04 amd64 reachable over SSH, provisioned with `packaging/node/provision.sh` |
| Development | Python 3.12 and Node 22 for the checks and the console build |

## Example

Create an engagement whose only authorized target is this machine, make yourself the admin, and start the console:

```bash
redteam-ai init-engagement engagements/example --name Example --operator analyst
redteam-ai add-asset engagements/example 127.0.0.1
redteam-ai set-admin engagements/example --admin-name analyst --current-actor analyst
redteam-ai serve-ui engagements/example
```

Expected output:

```text
Created engagement workspace: engagements/example
127.0.0.1 is now in the authorized scope.
Updated admin authority: analyst
Red Team AI Toolkit UI listening on 127.0.0.1:8765
Open: http://127.0.0.1:8765/?token=...
Press Ctrl+C to stop.
```

Open the printed URL. Under Settings, Agent autonomy, turn on Allow tool execution and Allow network actions. On Tasks, open `tcp-connect`, enter `127.0.0.1` and a few ports such as `22,80,443`, prepare the run and approve it. The run's result lists each port as open or closed, and Evidence holds the hashed record.

If preparing a run answers "Enable tool execution in Autonomy controls first.", the engagement does not allow tool execution yet: turn it on under Settings, Agent autonomy. A target outside the scope is refused the same way, by name.

## Features

- Typed scope: IP literals and CIDR ranges, `domain:`, `path:`, `image:`, `aws:`, `ad:` and `k8s-node:` entries, matched literally and never resolved, with a block list and agent allow and block lists.
- Managed runs: typed fields per tool action, the exact command shown before the admin starts it, scope rechecked at every checkpoint, per-step timeouts, output caps, file size limits, Freeze, Resume and Stop.
- 34 catalog tools in task groups: built-in TCP, HTTP and TLS inspection, nmap, naabu, subfinder, httpx, nuclei, ffuf, testssl, sslyze, owasp-zap, trivy, grype, syft, gitleaks, prowler, ScoutSuite, aws-cli, kube-bench and BloodHound, plus importers for Nmap, Nuclei, ffuf, OpenAPI, GraphQL, Nessus, OpenVAS, Zeek, Suricata, BloodHound, Sigma, Burp Suite and Prowler output.
- Execution node: an Ubuntu machine driven over SSH with a pinned host key; every tool is installed from a pinned SHA-256, image digest or hash lock, and `check-node` verifies the node against the console's manifest before it is used.
- Evidence and findings: hashed, timestamped evidence with outcome colors, findings linked to it with MITRE ATT&CK, OWASP Top 10 and CIS Controls mappings, a test board, policy packs, scenarios and a Markdown report.
- Recurring sweeps: a definition file of ranges, untouchable addresses and light scan options, run monthly, with a report of what changed since the last sweep and a known-state list for findings already explained.
- Traffic and callbacks: a searchable store of recorded HTTP exchanges, a Repeater that sends one request unchanged inside the authorized scope, an identity diff that flags candidate BOLA/IDOR, and loopback OAST callbacks for blind SSRF and XXE
- Notifications: webhook and email channels that fire when a finding is drafted or changes status, filtered by severity, with credentials read from environment variables and never stored
- Intercept rules: allow, ask or deny a tool run by name or input, strictest rule wins, with an optional LLM judge that fails closed
- Autonomous mode: budgeted unattended operation that approves only what the intercept rules or judge allow, inside scope, within an action budget, with Freeze and Stop honored
- Model failover pool: several models tried in order behind circuit breakers, used by the intercept judge and the autonomous planner
- MCP server: an optional, token-scoped `/mcp` endpoint where an outside agent reads the engagement and prepares work but cannot approve, resume or widen anything
- Finding cases: group findings that share a root cause under one unified report, with duplicate suggestions, a split that cannot be re-merged, and a distinct-defect count
- Ghidra static analysis of native binaries built in: decompile functions, extract strings, rank attack surface (`ghidra_*` tools and a skill)
- Operating modes (blue for defensive work, red for testing a blue team's defences) and automated Active Directory reconnaissance (`ad-dns-srv`, `ad-ldap-rootdse`, `ad-smb-posture`, `ad-recon`)
- Noise governor: `NOISE_PROFILE` (aggressive by default, or quiet, balanced, off) paces Red-Team's own requests per host and slows the scanners it launches
- Finding retests: replay a finding's proof request through the Repeater and record reproduced, fixed or inconclusive, with a control request so one miss never proves a fix
- The console: Tasks, Runs, Approvals, Evidence, Findings, Traffic, OAST, Report, Scope, Nodes, Audit log, Library and Settings, behind a per-launch token, dark by default with a light theme.
- AI assistance that explains and structures work and never executes: a local Ollama instance or an OpenAI-compatible hosted provider whose key is read from an environment variable and never stored. Chat commands steer the same runtime as the CLI.
- Windows and USB installer bundles built and verified from the tree.

## Documentation

- [docs/USAGE.md](docs/USAGE.md): the full guide, from the quick start with an execution node to the tool catalog, run limits, sweeps, the command line and chat commands.
- [docs/CONSOLE.md](docs/CONSOLE.md): console guide with screenshots from the sample engagement.
- [docs/development.md](docs/development.md): building, testing and contributing.
- [contrib/sweep/example.toml](contrib/sweep/example.toml): an example sweep definition.

## License

MIT, see [LICENSE](LICENSE). The vendored console components keep their own MIT licenses in `ui/LICENSES/`.
