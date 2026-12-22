# Red Team AI Toolkit

A console for authorized security assessments that holds every tool run to a written scope and your approval policy, and keeps the evidence, findings and report.

Use it on systems you own or have written permission to assess, within the agreed rules of engagement.

![Tasks dashboard showing the engagement objective, scope, run results, and tool readiness by host](docs/screenshots/tasks.png)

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

To see a run from start to finish, turn on Allow tool execution under Settings, Agent autonomy. On the Tasks page, press Run beside file-hash, enter the path of a small file on this computer, and approve the run. Evidence then shows the file's SHA-256 and size.

## Add a node

The console runs a few built-in checks itself. The scanners run on an execution node: an Ubuntu 24.04 machine (amd64, 25 GB free) that you own, that runs an SSH server and has a user who may use sudo.

1. On the Nodes page, press Add node and give the machine's IP address, user and SSH port.
2. Compare the fingerprint it shows with the one the machine itself prints.
3. Type that user's password. It is used once and not kept.

The console makes its own SSH key, installs the pinned tools and checks the node, which takes about half an hour. `redteam-ai setup engagements/example` does the same in a terminal. Scanners that send traffic also need Allow network actions, beside Allow tool execution.

Update on the node's card installs the versions a newer console expects. Remove forgets the node and lists what stays on the machine, with the command that clears each. The [usage guide](docs/USAGE.md#execution-node) covers machines without password sign-in and setting up a node by hand.

![Nodes page with one ready node, its health checks and the Update and Remove buttons](docs/screenshots/nodes.png)

## Features

| Area | What it does |
|---|---|
| Scope | Typed entries (IP addresses and ranges, `domain:`, `path:`, `image:`, `aws:`, `ad:`, `k8s-node:`) matched literally, with a block list and lists of what an agent may and may not touch |
| Runs | Typed inputs, the exact command shown for approval, scope checked again at every checkpoint, and limits on time, output and file size. Freeze, Resume and Stop control the engagement |
| Tools | 37 in the [catalog](docs/USAGE.md#tool-catalog): nmap, naabu, subfinder, httpx, nuclei, ffuf, testssl, sslyze, OWASP ZAP, trivy, grype, syft, gitleaks, prowler, ScoutSuite, aws-cli, kube-bench, BloodHound, built-in TCP, HTTP and TLS checks, and importers for Nessus, OpenVAS, Burp Suite, Zeek, Suricata, Sigma, OpenAPI and GraphQL |
| Execution nodes | Tools installed from pinned hashes, image digests and hash locks, and checked against the console's manifest before use |
| Evidence and findings | Hashed, timestamped evidence, findings mapped to MITRE ATT&CK, OWASP Top 10 and CIS Controls, a test board, policy packs, scenarios and a Markdown report |
| Finding cases and retests | Findings with one root cause grouped into a case, and a finding's proof request replayed to record reproduced, fixed or inconclusive |
| Traffic | Recorded HTTP exchanges with search, a Repeater for single requests inside the scope, a comparison of two identities for BOLA and IDOR, and loopback OAST callbacks |
| Binary analysis | Ghidra on the node: decompile functions, extract strings and rank the attack surface |
| Active Directory | Read-only reconnaissance over DNS, LDAP and SMB with `ad-recon` |
| Recurring sweeps | A definition of ranges, untouchable addresses and light scans, with a report of what changed and a list of known findings |
| Operating modes | Blue for defensive work, red for testing a blue team's defenses |
| Unattended work | An autonomous mode with an action budget, rules that allow, ask about or deny a run, and an optional model as judge that fails closed |
| Models | Planning, review and chat through Ollama or an OpenAI-compatible provider, with failover between models |
| MCP server | An optional `/mcp` endpoint with scoped tokens, where an outside agent reads the engagement and prepares work but cannot approve it |
| Notifications | Webhook and email when a finding is drafted or changes status |
| Request pacing | `NOISE_PROFILE` limits the requests per host and slows the scanners |
| Oversight | Read-only [Goals](docs/CONSOLE.md#goals), [Planner](docs/CONSOLE.md#planner) and [Worker](docs/CONSOLE.md#worker) views, and an audit log of every change |

`scripts/build_release.py` builds a Windows installer bundle and an offline USB bundle from the source.

## Documentation

- [docs/USAGE.md](docs/USAGE.md): the full guide, from the quick start with an execution node to the tool catalog, run limits, sweeps, the command line and chat commands.
- [docs/CONSOLE.md](docs/CONSOLE.md): each screen with a screenshot from the sample inventory review shown above.
- [docs/development.md](docs/development.md): building, testing and contributing.
- [contrib/sweep/example.toml](contrib/sweep/example.toml): an example sweep definition.

## License

MIT, see [LICENSE](LICENSE). The vendored console components keep their own MIT licenses in `ui/LICENSES/`.
