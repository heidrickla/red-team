# Red Team AI Toolkit

A console for authorized security assessments with typed scope, managed run approvals, hashed evidence, findings, and reports.

Use it on systems you own or have written permission to assess, within the agreed rules of engagement.

![Tasks dashboard showing the engagement objective, scope, run results, and tool readiness by host](docs/screenshots/tasks.png)

The sample inventory review shows a completed checksum record, linked evidence, and a draft finding. The console guide follows the sample through the workflow and the three read-only Oversight pages. [Console guide](docs/CONSOLE.md) · [Goals](docs/CONSOLE.md#goals) · [Planner](docs/CONSOLE.md#planner) · [Worker](docs/CONSOLE.md#worker)

## Install

On Ubuntu 24.04 or Debian 12 and newer:

```bash
sudo apt-get install pipx
pipx install https://github.com/heidrickla/red-team/archive/refs/heads/main.zip
pipx ensurepath
```

Open a new terminal afterwards, so that it finds `redteam-ai`. On Windows, install [Python](https://www.python.org/downloads/windows/) 3.11 or newer and run in PowerShell:

```powershell
py -m pip install https://github.com/heidrickla/red-team/archive/refs/heads/main.zip
```

The package uses only the Python standard library at runtime, and the built console ships inside it. Installing again with `pipx install --force` or `py -m pip install --force-reinstall` updates it; engagements are kept in your own folders.

## Open the console

```bash
redteam-ai init-engagement engagements/example --name Example --operator analyst
redteam-ai serve-ui engagements/example
```

On Windows, write `py -m redteam_ai_toolkit.cli` in place of `redteam-ai`. Open the URL that `serve-ui` prints. The new workspace starts empty: write your authorization and targets on the Scope page first. If port 8765 is in use, append `--port 8766`. Ctrl+C stops the console.

## Add a node

The console runs a few built-in checks itself. The scanners run on an execution node: an Ubuntu 24.04 machine (amd64, 25 GB free) that you own, that runs an SSH server and has a user who may use sudo.

1. On the Nodes page, press Add node and give the machine's IP address, user and SSH port.
2. Compare the fingerprint it shows with the one the machine itself prints.
3. Type that user's password. It is used once and not kept.

The console makes its own SSH key, installs the pinned tools and checks the node, which takes about half an hour. `redteam-ai setup engagements/example` does the same in a terminal. Tools stay off until you turn on Allow tool execution under Settings, Agent autonomy.

Update on the node's card installs the versions a newer console expects. Remove forgets the node and lists what stays on the machine, with the command that clears each. The [usage guide](docs/USAGE.md#execution-node) covers machines without password sign-in and setting up a node by hand.

## Features

- Typed scope: IP literals and CIDR ranges, `domain:`, `path:`, `image:`, `aws:`, `ad:` and `k8s-node:` entries, matched literally and never resolved, with a block list and agent allow and block lists.
- Managed runs use typed inputs and show the command for review when one applies. They recheck scope at checkpoints and enforce time, output, and file size limits. Freeze, Resume, and Stop control active work.
- 37 catalog tools in task groups: built-in TCP, HTTP and TLS inspection, nmap, naabu, subfinder, httpx, nuclei, ffuf, testssl, sslyze, owasp-zap, trivy, grype, syft, gitleaks, prowler, ScoutSuite, aws-cli, kube-bench and BloodHound, plus importers for Nmap, Nuclei, ffuf, OpenAPI, GraphQL, Nessus, OpenVAS, Zeek, Suricata, BloodHound, Sigma, Burp Suite and Prowler output.
- Execution node: an Ubuntu machine driven over SSH with a pinned host key; every tool is installed from a pinned SHA-256, image digest or hash lock, and `check-node` verifies the node against the console's manifest before it is used.
- Evidence and findings: hashed, timestamped evidence with outcome colors, findings linked to it with MITRE ATT&CK, OWASP Top 10 and CIS Controls mappings, a test board, policy packs, scenarios and a Markdown report.
- Recurring sweeps: a definition file of ranges, untouchable addresses and light scan options, run monthly, with a report of what changed since the last sweep and a known-state list for findings already explained.
- Traffic and callbacks: a searchable store of recorded HTTP exchanges, a Repeater that sends one request unchanged inside the authorized scope, an identity diff that flags candidate BOLA/IDOR, and loopback OAST callbacks for blind SSRF and XXE
- Notifications: webhook and email channels that fire when a finding is drafted or changes status, filtered by severity, with credentials read from environment variables and never stored
- Intercept rules: allow, ask or deny a tool run by name or input, strictest rule wins, with an optional LLM judge that fails closed
- Approval policy and action budgets govern unattended approvals within engagement scope. Freeze and Stop still apply.
- Model failover pool: several models tried in order behind circuit breakers, used by the intercept judge and the autonomous planner
- MCP server: an optional, token-scoped `/mcp` endpoint where an outside agent reads the engagement and prepares work but cannot approve, resume or widen anything
- Finding cases: group findings that share a root cause under one unified report, with duplicate suggestions, a split that cannot be re-merged, and a distinct-defect count
- Ghidra static analysis of native binaries built in: decompile functions, extract strings, rank attack surface (`ghidra_*` tools and a skill)
- Operating modes (blue for defensive work, red for testing a blue team's defenses) and automated Active Directory reconnaissance (`ad-dns-srv`, `ad-ldap-rootdse`, `ad-smb-posture`, `ad-recon`)
- Noise governor: `NOISE_PROFILE` (aggressive by default, or quiet, balanced, off) paces Red-Team's own requests per host and slows the scanners it launches
- Finding retests: replay a finding's proof request through the Repeater and record reproduced, fixed or inconclusive, with a control request so one miss never proves a fix
- The console includes Tasks, Runs, Approvals, Evidence, Findings, Traffic, OAST, Report, Scope, Nodes, Audit log, Library, and Settings. Oversight adds read-only Goals, Planner, and Worker views for objective status, review decisions, and run history. The console uses a per-launch token and opens in the dark theme.
- AI assistance supports planning and review through local Ollama or an OpenAI-compatible provider. The hosted provider reads its key from an environment variable. Chat commands use the same runtime as the CLI.
- `scripts/build_release.py` builds a Windows installer bundle and an offline USB bundle from the tree.

## Documentation

- [docs/USAGE.md](docs/USAGE.md): the full guide, from the quick start with an execution node to the tool catalog, run limits, sweeps, the command line and chat commands.
- [docs/CONSOLE.md](docs/CONSOLE.md): console guide with screenshots from the sample engagement.
- [docs/development.md](docs/development.md): building, testing and contributing.
- [contrib/sweep/example.toml](contrib/sweep/example.toml): an example sweep definition.

## License

MIT, see [LICENSE](LICENSE). The vendored console components keep their own MIT licenses in `ui/LICENSES/`.
