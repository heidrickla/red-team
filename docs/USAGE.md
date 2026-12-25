# Usage

The full guide to the Red Team AI Toolkit: setup, how a run works, the tool catalog, execution nodes, recurring sweeps, the console, the command line, chat commands and packaged releases. The [README](../README.md) is the short version.

## Quick start

Create and scope an engagement, then start the console. `add-asset` takes any typed scope entry and refuses a malformed or blocklisted one.

```powershell
python -m redteam_ai_toolkit.cli init-engagement .\engagements\example --name "Example" --operator "analyst"
python -m redteam_ai_toolkit.cli add-asset .\engagements\example 192.0.2.10
python -m redteam_ai_toolkit.cli add-asset .\engagements\example domain:app.example.test
python -m redteam_ai_toolkit.cli set-environment .\engagements\example lab
python -m redteam_ai_toolkit.cli set-admin .\engagements\example --admin-name analyst --current-actor analyst
python -m redteam_ai_toolkit.cli serve-ui .\engagements\example
```

In the console, turn on Allow tool execution, and Allow network actions for tools that send traffic, under Settings, Agent autonomy.

Set up an execution node, here or with Add node on the Nodes page. [Execution node](#execution-node) explains each step.

```powershell
python -m redteam_ai_toolkit.cli setup .\engagements\example
python -m redteam_ai_toolkit.cli list-nodes .\engagements\example
```

Make a run. `--fields` prints a tool action's typed fields, `prepare` checks the values against scope, and `start` is the admin start, which waits for the run to finish. Omit `--node` to run on the console host.

```powershell
python -m redteam_ai_toolkit.cli prepare .\engagements\example nmap --fields
python -m redteam_ai_toolkit.cli prepare .\engagements\example nmap --node EXN-0001 --option target=192.0.2.10 --option ports=22,80,443
python -m redteam_ai_toolkit.cli prepare .\engagements\example tcp-connect --option target=192.0.2.10 --option ports=22,80,443
python -m redteam_ai_toolkit.cli prepare .\engagements\example nmap import --option path=.\scans\scan.xml
python -m redteam_ai_toolkit.cli plan-execution .\engagements\example
python -m redteam_ai_toolkit.cli start .\engagements\example <run-id>
python -m redteam_ai_toolkit.cli list-runs .\engagements\example
python -m redteam_ai_toolkit.cli show-run .\engagements\example <run-id>
```

`approve <run-id>` is the same admin start as `start`, `deny <run-id>` cancels a prepared run, and `stop <run-id>` cancels a prepared run or stops a running one at its next checkpoint. `list-approvals` lists runs awaiting approval. Refusals print one JSON line with an `error` and exit 1.

Record evidence and findings, then report.

```powershell
python -m redteam_ai_toolkit.cli add-evidence .\engagements\example --title "Service enumeration" --source "nmap" --content "Port 443 presents a test certificate."
python -m redteam_ai_toolkit.cli draft-finding .\engagements\example --title "Test certificate exposed" --severity Low --evidence-id EVD-0001
python -m redteam_ai_toolkit.cli generate-report .\engagements\example --out .\report.md
```

## How a run works

A tool action declares typed fields. Preparing a run validates each value against its field kind, derives the typed targets from it, and checks every target against the engagement's scope and the agent allow and block lists. The engagement must also allow tool execution, and network actions for a tool that sends traffic (Settings, Agent autonomy). The prepared run shows its exact argument vector and targets and waits for the admin. Approving it, or starting it, is the admin start; scope and controls are checked again at start and at every checkpoint.

Its output is parsed into evidence with an outcome color (green, amber, red or gray), hashed, linked to the engagement, and new follow-up test ideas are added to the test board. Freeze holds a run at its next checkpoint until Resume, Stop on a run cancels it or kills it at its next checkpoint, Stop on the engagement is terminal, and a console restart marks unfinished runs interrupted and does not replay them.

Scope entries are matched literally and never resolved: a bare IP or CIDR, `domain:`, `path:`, `image:`, `aws:<12 digits>`, `ad:` or `k8s-node:`. A target of one kind matches only scope entries of its kind.

| Field kind | Value | Target |
| --- | --- | --- |
| `ip` | One literal address | ip |
| `cidr` | An address or range up to the field's maximum size | cidr |
| `origin` | `http(s)://<literal ip>[:port]` with no path, query or credentials | ip |
| `ports` | Comma-separated ports, up to the field's maximum count (32 by default) | none |
| `port` | One port | none |
| `int` | An integer within the field's range | none |
| `choice` | One of the field's listed choices | none |
| `domain` | A DNS name, never resolved | domain |
| `ad-domain` | An Active Directory domain | ad |
| `k8s-node` | A Kubernetes node name | k8s-node |
| `local-file` | A console-host file up to 8 MiB, snapshotted into the run | none |
| `node-path` | An absolute path on the executing host, optionally confined to a folder under the node's data root | path |
| `image` | A container image reference | image |
| `run-ref` | A completed run of a named tool, whose output is staged as the input | none |
| `aws-profile` | A profile name on the executing host, never a credential | none |
| `account` | A plain account name, `$`-suffixed for machine accounts | none |
| `aws-account` | A 12-digit AWS account | aws |
| `regions` | Comma-separated cloud regions | none |
| `asset` | An existing inventory asset ID | none |

## Run limits

| Limit | How it applies |
| --- | --- |
| Timeout | Each step has its own runtime limit; on a node GNU `timeout` enforces it as well. |
| Output caps | Every declared output file has a size cap, and stdout and stderr are capped at 8 MiB each; the readers stop writing at the cap and the run fails when a file passes it. |
| File size | On a node, `ulimit -f` holds every file the tool writes to the largest output cap, or to the step's `scratch_limit` for tools that write large temporary files. |
| Containers | `docker run --rm --pull never` with all capabilities dropped, `no-new-privileges`, 256 processes, 2 GB of memory, 2 CPUs and the same file size limit. |
| Scratch | On a node, `TMPDIR` is a folder inside the run directory, and the run directory is removed from the node once the outputs are fetched and published. |

## Tool catalog

Tools are grouped by task, and the console lists the groups in this order. Built-in tools run in the console process. The other run actions run on a ready execution node, or on the console host when the tool is installed there; owasp-zap runs in its pinned container. Imports read a saved output file on the console host.

| Group | Tool | Actions | Summary |
| --- | --- | --- | --- |
| Engagement | report-builder | run (built in) | Generate structured report sections from reviewed findings and evidence. |
| Engagement | mitre-attack | run (built in) | Map observations and findings to MITRE ATT&CK techniques. |
| Network discovery and port scanning | tcp-connect | run (built in) | Connect to up to 32 selected TCP ports on one authorized IP and record real observations. |
| Network discovery and port scanning | nmap | run, import | Connect-scans up to 32 chosen TCP ports on one in-scope IP and records the open ones. |
| Network discovery and port scanning | nmap-services | run | Connect-scans chosen TCP ports across an in-scope range of up to 256 addresses with light version probes (intensity 3 or less, T3 or slower). |
| Network discovery and port scanning | naabu | run | Connect-scans chosen or top TCP ports across an in-scope IP or range of up to 64 addresses at 100 probes a second. |
| Web | http-inspect | run (built in) | Inspect one HTTP HEAD response from an authorized IP origin without following redirects. |
| Web | httpx | run | Requests one path from an in-scope HTTP origin and records its status, title, length and detected technologies. |
| Web | nuclei | run, import | Runs the node's pinned nuclei templates against one in-scope HTTP origin and records each match by severity; the light profile runs only the technology, misconfiguration and exposure templates, with exploit, injection, brute-force and DoS tags left out. |
| Web | ffuf | run, import | Requests each word of a node-side SecLists wordlist as a path on one in-scope HTTP origin and records the paths that answer. |
| Web | owasp-zap | run, import | Runs ZAP's passive baseline scan, a short spider and passive rules, against one in-scope HTTP origin in the pinned container. |
| TLS | tls-inspect | run (built in) | Inspect the negotiated TLS session, certificate fingerprint and IP identity verification. |
| TLS | testssl | run | Tests the TLS protocols, ciphers, certificate and known TLS vulnerabilities of one in-scope IP and port with testssl.sh; the light checks leave out Heartbleed, CCS, Ticketbleed, ROBOT, renegotiation and the per-protocol cipher sweep. |
| TLS | sslyze | run | Checks the TLS versions, certificate chain and known TLS vulnerabilities of one in-scope IP and port with sslyze. |
| Supply chain and secrets | file-hash | run (built in) | Snapshot a local file up to 8 MiB and record its SHA-256 and size. |
| Supply chain and secrets | trivy | run | Scans an image already on the node, a node path or an SBOM file for known vulnerabilities, misconfigurations and secrets. |
| Supply chain and secrets | syft | run | Lists the packages in an image already on the node or under a node path as a software bill of materials. |
| Supply chain and secrets | grype | run | Matches an image already on the node, a node path or an SBOM file against the node's pre-pulled vulnerability database. |
| Supply chain and secrets | gitleaks | run | Scans a node path or a staged file for committed secrets and keeps only each one's rule and location. |
| Recon | subfinder | run | Asks passive sources for hostnames under one in-scope domain and adds them to the inventory without resolving any. |
| Cloud posture | aws-cli | run | Makes one read-only describe or list call from a fixed menu in a scoped AWS account, with a profile configured on the node. |
| Cloud posture | prowler | run, import | Runs Prowler's read-only AWS checks against one scoped account with a profile configured on the node. |
| Cloud posture | scoutsuite | run | Collects one scoped AWS account's configuration read-only with ScoutSuite and counts the risky settings it flags. |
| Kubernetes | kube-bench | run, import | Checks the Kubernetes node it runs on against the CIS benchmark, reading its configuration only. |
| Active Directory | bloodhound | run, import | Collects users, groups, computers and domains from one in-scope domain controller (DCOnly) with the node's Kerberos ticket. |
| Imports of saved output | burp-suite | import | Manual web application testing and evidence capture. |
| Imports of saved output | openapi-parser | import | Import OpenAPI/Swagger documents to map routes, methods, schemas, and auth hints. |
| Imports of saved output | graphql-analyzer | import | Review GraphQL schemas or approved introspection output for object, role, and resolver test ideas. |
| Imports of saved output | nessus-importer | import | Import Nessus scan exports into evidence, findings, and retest queues. |
| Imports of saved output | openvas-importer | import | Import Greenbone/OpenVAS reports into evidence, findings, and retest queues. |
| Imports of saved output | bloodhound-ce-importer | import | Import BloodHound CE data for relationship analysis without collecting from AD directly. |
| Imports of saved output | zeek-importer | import | Import Zeek logs to correlate red-team activity with network telemetry. |
| Imports of saved output | suricata-importer | import | Import Suricata alerts and EVE JSON to validate detection coverage for lab activity. |
| Imports of saved output | sigma-mapper | import | Map observed activity and findings to Sigma-style detection opportunities. |

| Import | Reads |
| --- | --- |
| nmap | Nmap XML |
| nuclei | Nuclei JSONL |
| ffuf | ffuf JSON, into an inventory asset |
| owasp-zap | ZAP JSON report |
| prowler | Prowler JSON |
| kube-bench | kube-bench JSON |
| bloodhound, bloodhound-ce-importer | BloodHound JSON |
| burp-suite | Burp Suite issue XML |
| openapi-parser | OpenAPI JSON, into an inventory asset |
| graphql-analyzer | GraphQL schema, into an inventory asset |
| nessus-importer | Nessus XML |
| openvas-importer | OpenVAS XML |
| zeek-importer | Zeek log |
| suricata-importer | Suricata EVE JSONL |
| sigma-mapper | Sigma YAML |

An import never expands the authorized scope and changes nothing when it fails. The importer tools never launch their products.

## Execution node

An execution node is an Ubuntu 24.04 amd64 machine that the console drives over SSH. The console registers it by IP literal (hostnames are never resolved), a port, a user and a key file on the console host, and pins its host key under the engagement at `execution-nodes/<node-id>/known_hosts`.

### Set up, update and remove

Add node on the Nodes page and `redteam-ai setup <workspace>` do the same work. Both need the admin and an engagement that is not frozen or stopped.

1. You give the IP address, a user who may use sudo (not root) and the SSH port.
2. The console reads the machine's host key and shows its fingerprint, the command that prints it on the machine itself, and what setup will change. Nothing changes before your yes.
3. You type the user's password. It signs in and answers sudo, then it is gone: it is never stored, logged, or put on a command line or in the environment. The page takes it only from a browser on the console's own host.
4. The console makes an SSH key for this node under `execution-nodes/keys/`, adds its public half to the user's `authorized_keys`, checks the machine (Ubuntu 24.04 amd64, 25 GB free, sudo), copies the provisioner to a temporary folder, runs it and checks the node.

When a check fails, setup takes its key back and registers nothing. When the installation itself stops, the node stays registered as not checked; Update carries on from there. The provisioner's output is in `execution-nodes/<node-id>/setup.log`.

For a machine that takes no passwords over SSH, setup prints one line with the console's public key. Add it to the user's `~/.ssh/authorized_keys` on the machine and start the setup again.

Without a terminal, give every answer as an option. The password comes from a file, or from none when sudo asks for none:

```bash
redteam-ai setup engagements/example --address 192.0.2.20 --user redteam --port 22 --fingerprint SHA256:... --password-file /run/secrets/node
```

`redteam-ai update-node <workspace> <node-id>`, or Update on the node's card, installs the tool versions this console expects and checks the node again. Tools that already match are kept, and nothing runs on the node until it is ready. Running `setup` again on the same address and port does the same.

`redteam-ai remove-node <workspace> <node-id>`, or Remove on the card, forgets the node and deletes the key the console made for it. It does not contact the machine: it lists what stays there, with the command that clears each. Runs and evidence are kept.

Setup never touches the authorization, the scope, the approvals or the Agent autonomy settings.

### Set up by hand

Run the provisioner on the node, then register and check it. `Enter a prepared node by hand` under Add node takes the same details as `add-node`.

```bash
scp -r packaging/node redteam@192.0.2.20:~/node
ssh -t redteam@192.0.2.20 'cd ~/node && bash provision.sh'
ssh-keyscan -t ed25519 -p 22 192.0.2.20 > node-hostkey.txt
redteam-ai add-node engagements/example --name node-01 --address 192.0.2.20 --user redteam --identity-file ~/.ssh/id_ed25519 --host-key-file node-hostkey.txt
redteam-ai check-node engagements/example EXN-0001
```

Compare the scanned host key with the machine's own before you register it.

### What the provisioner installs

`packaging/node/provision.sh` runs as an unprivileged sudo-capable user. It checks the OS and architecture, validates every pin file before changing the host, installs docker, Python and the base packages, creates `/opt/redteam`, and runs `packaging/node/node_tools.py` to install each tool from its pin file in `packaging/node/tools/*.toml`. It is safe to run again and writes `/opt/redteam/node_manifest.toml` on the node.

| Install kind | Tools | What it trusts |
| --- | --- | --- |
| `github-release` | ffuf, ghidra, gitleaks, grype, httpx, kube-bench, naabu, nuclei, subfinder, syft, testssl, trivy | The download's pinned SHA-256 |
| `script` | aws-cli | The pinned SHA-256 of the AWS CLI v2 bundle, then its own install script |
| `apt` | nmap, findutils, openjdk-25-jdk-headless | The Ubuntu archive's signatures |
| `pip` | bloodhound, prowler, scoutsuite, sslyze | Hash locks: each tool installs into a fresh virtual environment from `<tool>.lock.txt` with `--require-hashes`; prowler and scoutsuite first install their build tools from `<tool>.build.lock.txt`. The locks override dependency pins that have known vulnerabilities, and scoutsuite's `sqlitedict` is replaced by a stand-in, so this ScoutSuite writes JSON reports only |
| `docker` | owasp-zap | The pinned image digest |

Nothing is downloaded without a pinned SHA-256, and tool data downloads carry one too.

The console holds its own copy of the manifest at `packaging/node/node_manifest.toml`, shipped in the wheel with the provisioner and its pins under `redteam_ai_toolkit/node/`. When a pin changes, provision a clean node and copy the `/opt/redteam/node_manifest.toml` it wrote over that file. `check-node` reads the node in one SSH call and compares it with that copy: the manifest root, header and data entries, each tool's manifest entry, the SHA-256 of each installed program and its link, its version output against the pinned signature, each image at its pinned digest, and a writable run directory. A node is ready only when everything matches; a tool that does not match is listed as missing, and readiness is shown per tool and per host.

## Recurring sweeps

A sweep definition (TOML) names ranges, the addresses that must never be touched with the reason for each, and the scan options; `sweep` runs it as ordinary managed runs in one engagement. Each range is split into blocks around the excluded addresses, so no tool is ever given one, and the engagement's block list holds them as well, so a range that overlaps one is refused at prepare. Every block gets an `nmap-services` scan; each web service found then gets `nuclei` with the light profile, and each one behind TLS also gets `testssl` with the light checks. A definition that asks for more than a light scan (version intensity over 3, timing faster than T3, the full testssl checks or the default nuclei profile) is refused.

```bash
redteam-ai sweep engagements/sweep --definition contrib/sweep/example.toml --plan
redteam-ai sweep engagements/sweep --definition contrib/sweep/example.toml
```

`--plan` prints the blocks and exclusions and runs nothing. A sweep writes `sweeps/<id>/` in the engagement: `sweep.json` (its runs and counts), `snapshot.json` (open ports with service and version per host, web endpoints, certificate fingerprints and findings), `diff.json` and `report.md`. The report compares the snapshot with the last completed sweep: ports opened, ports closed (only where both sweeps scanned the address), services whose name, product or version changed, and certificates whose SHA-256 changed, then lists findings of medium severity or above and any run that did not complete. The first sweep is the baseline. A sweep exits 1 when any run did not complete. One sweep runs per engagement at a time; a second is refused. A sweep owns its engagement as a console process does, so a run or sweep that a stopped sweep left marked live is marked interrupted, and its scopes on the console host ended, before the next one starts. Each web endpoint takes about four minutes of nuclei, so a sweep of a large network runs for hours. `parallel` in `[engagement]` (1 to 8, 1 by default) lets testssl and nuclei check that many devices at once, and never two endpoints of one device. `[[devices]]` names one device that answers at several addresses, such as a gateway on each VLAN: nmap scans every address, and each web service is checked once, at the first address it was found on.

A definition can also name the hostname an address's certificate is issued for (`[[hostnames]]`, an address the sweep scans and a DNS name): testssl and nuclei still connect to the address and send the name as SNI, testssl as `--ip <address> <name>:<port>` and nuclei with `-sni` and the `Host` header, so a certificate issued for the name passes the name check. The name is never resolved and never becomes a run target. `[testssl] ca_bundle` names an extra CA file under the node's `data/ca` that testssl trusts with `--add-ca`; the sweep adds that path to the engagement's scope. `[nuclei] max_seconds` sets nuclei's time limit per endpoint (60 to 3600 seconds, 900 by default), and `[[nuclei.time_limits]]` sets another for chosen hosts and ports.

Use `--check-manifest <checks.toml>` to include existing local host and configuration reports in a sweep. The manifest lists one `[[check]]` per expected report with an `asset` identifier, a `tool` (`osquery`, `ubuntu-security`, `lynis` or `conftest`), a `report` filename beside the manifest and an optional `max_age_hours` from 1 to 744 (default 168). Each report is a JSON object with an RFC 3339 `captured_at` timestamp and `data` containing the tool's output. Collect osquery `name` and `version` rows, Ubuntu `pro security-status` JSON, the Lynis report text, or Conftest JSON results. Use `python -m redteam_ai_toolkit.host_checks checks.toml` to preview the section from the same files without running the sweep. Missing or invalid reports and reports older than their limit each have a status in the report.

`known.toml` beside the definition lists known states: each `[[known]]` entry has a `reason`, an optional `record`, an `expires` date and a `[known.match]` of `tool`, `checks` (finding ids or globs such as `cert_*`), `hosts` (addresses, CIDR blocks, first-last ranges, or `["any"]`) and optional `ports`. A finding matching an entry counts as known: the report prints "N known, M new", lists only the new findings, and keeps the known ones in a collapsed section under each entry's reason. After its expiry date an entry suppresses nothing, and the report says it expired. The list is not part of the definition's identity hash. `--render <sweep-id>` prints a finished sweep's report again with today's known list and runs nothing.

`contrib/sweep/example.toml` and the `known.toml` beside it are an example definition and known-state list with invented addresses and names; copy them and name your own ranges, exclusions and hostnames. `contrib/systemd/` holds a user service and timer that run a sweep on the first Sunday of each month at 05:00, reading the definition from `/opt/redteam/sweep/definition.toml` (edit `ExecStart` to use another path). On the execution node, as the run user:

```bash
python3 -m venv /opt/redteam/console/venv
/opt/redteam/console/venv/bin/pip install /opt/redteam/console
sudo loginctl enable-linger "$USER"
sudo install -d -m 0755 -o "$USER" /opt/redteam/sweep
cp /opt/redteam/console/contrib/sweep/example.toml /opt/redteam/sweep/definition.toml   # then edit it
cp /opt/redteam/console/contrib/sweep/known.toml /opt/redteam/sweep/known.toml           # optional
mkdir -p ~/.config/systemd/user /opt/redteam/engagements
cp /opt/redteam/console/contrib/systemd/redteam-sweep.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now redteam-sweep.timer
```

with the repository copied to `/opt/redteam/console`. The sweep runs on the node itself with the console-host executor, so it uses the node's pinned programs in `/opt/redteam/bin`.

## Console

`serve-ui` starts the console on `127.0.0.1:8765` by default and prints an `Open:` URL that carries a token made at each launch. Every API request needs the token (session cookie or `X-RedTeam-Token` header), and requests whose Host header is not the console's own address are refused. The interface is dark by default, with a light theme on the top bar's toggle.

| Screen | Path | Purpose |
| --- | --- | --- |
| Tasks | `/` | Tasks grouped by task type with readiness per host, approval cards, and the typed form that prepares a run |
| Runs | `/runs` | Every managed run, filterable by state |
| Run | `/runs/<id>` | One run with live output sizes against their caps, elapsed time against the timeout, files, and a hold-to-stop control |
| Approvals | `/approvals` | Prepared runs with the exact command each would execute, and the start queue |
| Evidence | `/evidence` | Hashed evidence records to review and include in the report |
| Findings | `/findings` | Draft and review findings with their ATT&CK, OWASP and CIS mappings |
| Report | `/report` | Generate, review and download the Markdown report |
| Traffic | `/traffic` | Recorded HTTP exchanges with search, the Repeater and the identity diff |
| OAST | `/oast` | Mint callback tokens and watch their callbacks |
| Scope | `/scope` | Typed scope entries, working target, block list, agent allowlist and rules of engagement |
| Nodes | `/nodes` | Add, update, check and remove execution nodes, and see each node's health history |
| Audit log | `/audit` | Every audited action, searchable and filterable |
| Library | `/library` | The tool catalog with each tool's summary, prerequisites, safety notes and evidence outputs |
| Settings | `/settings` | Agent autonomy, admin authority, AI provider, environment profile, log server and notification channels |

Freeze, Resume and Stop are in the header on every screen, and chat sits in a drawer beside the workspace. Every screen path is served as the page, so deep links and reloads work. The console serves its built interface with a Content-Security-Policy header; see `ui/README.md` for the interface's build.

[docs/CONSOLE.md](CONSOLE.md) walks through every screen with a screenshot. [docs/UI_DESIGN.md](UI_DESIGN.md) and [docs/UI_TASKS.md](UI_TASKS.md) are the design record and build plan of the console.

## Command line

The package installs the CLI as `redteam-ai`; `python -m redteam_ai_toolkit.cli` is the same program, and `--help` lists every command.

| Area | Commands |
| --- | --- |
| Engagement and rules | `init-engagement`, `show-engagement`, `add-asset`, `add-technique`, `forbid-action`, `set-notes`, `set-environment`, `set-admin`, `set-lab-safety`, `show-policy` |
| Agent lists | `allow-agent-item`, `block-agent-item`, `remove-allowed-agent-item`, `remove-blocked-agent-item` |
| AI providers | `add-ollama`, `list-ollama`, `use-ollama`, `check-ollama`, `set-hosted-provider`, `set-ai-provider` |
| Execution nodes | `setup`, `update-node`, `remove-node`, `add-node`, `list-nodes`, `check-node` |
| Managed runs | `prepare`, `start`, `approve`, `deny`, `stop`, `list-runs`, `show-run`, `plan-execution`, `list-approvals`, `sweep` |
| Evidence and findings | `add-evidence`, `add-artifact`, `draft-finding`, `set-finding-status`, `generate-report` |
| Assistance | `review-command`, `recommend-next-steps`, `plan-tool`, `profile-target`, `explore`, `add-observation` |
| Inventory and test board | `add-inventory-asset`, `add-service`, `add-endpoint`, `add-persona`, `add-discovery`, `generate-tests`, `list-test-cases`, `set-test-status` |
| Imports | `import-nmap`, `import-nuclei`, `import-ffuf`, `import-openapi`, `import-graphql`, `import-nessus`, `import-openvas`, `import-zeek`, `import-suricata`, `import-bloodhound`, `import-sigma`, `import-burp`, `import-prowler` |
| Frameworks | `list-attack-techniques`, `inspect-attack-technique`, `suggest-attack-mapping`, `map-finding-attack`, `list-owasp-categories`, `inspect-owasp-category`, `suggest-owasp-mapping`, `map-finding-owasp`, `list-cis-controls`, `inspect-cis-control`, `suggest-cis-mapping`, `map-finding-cis` |
| Cryptography | `list-crypto-checks`, `inspect-crypto-check`, `generate-crypto-review` |
| Reference | `list-tools`, `inspect-tool`, `list-policy-packs`, `inspect-policy-pack`, `apply-policy-pack`, `list-runbooks`, `inspect-runbook`, `list-scenarios`, `inspect-scenario`, `seed-example` |
| Traffic and callbacks | `repeater-send`, `traffic-search`, `traffic-get`, `diff-identity`, `oast-mint`, `oast-poll`, `oast-serve` |
| Notifications | `notify-add-channel`, `notify-list`, `notify-remove-channel`, `notify-test` |
| Intercept rules | `intercept-add-rule`, `intercept-list`, `intercept-remove-rule`, `intercept-test` |
| Autonomous mode | `autonomy-status`, `autonomy-arm`, `autonomy-run` |
| Model pool | `model-status`, `autonomy-run --plan` |
| MCP server | `mcp-enable`, `mcp-disable`, `mcp-sources`, `mcp-token-create`, `mcp-token-list`, `mcp-token-revoke`, `mcp-audit` |
| Finding cases | `case-candidates`, `case-merge`, `case-unmerge`, `case-list`, `case-report` |
| Case judge | `case-review` (add `--apply` to merge) |
| Finding retests | `finding-proof`, `retest-run`, `retest-record`, `retest-list` |
| Ghidra | `ghidra-status`, `ghidra-analyze`, `ghidra-job`, `ghidra-functions`, `ghidra-decompile`, `ghidra-strings`, `ghidra-surface` (need `analyzeHeadless` and a JDK; see `skills/ghidra/SKILL.md`) |
| Active Directory recon | `ad-recon <workspace> <dns-ip> <domain>` runs `ad-dns-srv`, then `ad-ldap-rootdse` and `ad-smb-posture` on each in-scope controller it finds (`--no-posture` skips nmap, `--node` picks the node); the three tools also run singly from Tasks |
| Operating mode | `set-mode <workspace> blue\|red`; red stands down the default blocklist and the command policy's block terms and keeps scope, switches, approvals and Stop |
| Noise governor | `noise-status` (`NOISE_PROFILE` is `aggressive` by default; set `quiet`, `balanced` or `off` before starting the console or a command) |
| Console | `serve-ui` |

The hosted AI provider reads its API key at runtime from an environment variable named by `--api-key-env`; the key is never stored in the engagement.

## Chat commands

Chat steers the same runtime as the CLI. Natural-language replies suggest actions and never execute them, and each start executes exactly one prepared run.

| Command | Action |
| --- | --- |
| `/freeze`, `/resume`, `/stop` | Pause, continue or stop the engagement |
| `/steer` | List the steering commands |
| `/mode <manual\|suggest\|plan\|supervised>`, `/env <lab\|internal\|external\|production>` | Set the autonomy mode and environment profile |
| `/target <entry>` | Add a typed scope entry; an IP also becomes the working target |
| `/allow <item>`, `/block <item>` | Add a tool, action, category or entry to the agent allowlist or blocklist |
| `/objective <text>` | Record the engagement objective |
| `/add-ollama <url> <model> [name]`, `/check-ollama <id>`, `/use-ollama <id>` | Register, check and select an Ollama server |
| `/check-node <node-id>` | Check a node against the manifest |
| `/prepare-tool <tool> {"node_id": "...", "<field>": "<value>"}` | Prepare a managed run; `"action": "import"` prepares an import |
| `/start-tool <run-id>`, `/approve <run-id>` | Admin start of a prepared run |
| `/deny <run-id>`, `/tool-status <run-id>` | Cancel a prepared run; show a run |
| `/add-evidence <title> \| <source> \| <content>`, `/add-artifact <title> \| <type> \| <path>` | Add evidence or an artifact |
| `/draft-finding <title> \| <severity> \| <evidence-ids>`, `/set-finding <finding-id> \| <status>` | Draft a finding or move its status |
| `/add-service`, `/add-endpoint`, `/add-persona`, `/add-discovery` | Add to the attack surface inventory |
| `/import-file <kind> \| <path> [\| <asset-id>]` | Import saved output as a managed run on the console host (nmap, nuclei, ffuf, openapi, graphql, burp, nessus, openvas, zeek, suricata, bloodhound, sigma, prowler); it needs tool execution enabled, the admin and a typed scope, and the run reports what it dropped or redacted outside the scope |
| `/generate-tests [objective]`, `/set-test <test-id> <status>` | Generate and update the test board |
| `/review <command>`, `/plan <tool> <objective>`, `/explore <objective>`, `/add-observation <thread-id> \| <text>` | Review a command, plan a tool's use, or keep an exploration thread, without executing anything |
| `/profile-target <ip>`, `/graph`, `/attack-path [objective]` | Target profile, knowledge graph and attack-path view |
| `/crypto-review [objective]`, `/lab-safety`, `/set-lab-safety ...`, `/seed-example <scenario>` | Cryptography review plan, lab safety, example data |
| `/generate-report` | Generate the Markdown report preview |
| `/workflow`, `/next`, `/back`, `/confirm-scope`, `/review-evidence`, `/review-findings`, `/no-findings`, `/review-report` | Move through Scope, Tools, Evidence, Findings and Report |

The Scope screen edits scope through typed scope commands, which take any typed entry and answer a refused entry with its reason.

| Scope command | Action |
| --- | --- |
| `/add-target <entry>` | Authorize the entry; an IP also becomes the working target |
| `/allow <entry>` | Authorize the entry without changing the working target |
| `/remove-target <entry>`, `/remove-allow <entry>` | Remove the entry from the authorized scope |
| `/block <entry>`, `/remove-block <entry>` | Add the entry to or remove it from the blocklist |

Chat also fills recognized fields from plain text (for example `Objective: Review service headers; target is 127.0.0.1; tool: tcp-connect; ports 80,443`) into an editable card that is saved only when the admin confirms it.

## Packaged releases

```powershell
python .\scripts\build_release.py
python .\scripts\verify_release.py
```

`build_release.py` builds the wheel (with the built interface, the node provisioner and the node manifest) and writes `release\redteam-ai-toolkit-0.8.0-windows-installer.zip` and `release\redteam-ai-toolkit-0.8.0-usb-installer.zip`. `verify_release.py` checks that the wheel in each bundle holds the current Python sources, the built interface and the node files byte for byte. Both bundles install the included wheel into a per-user virtual environment under `%LOCALAPPDATA%\RedTeamAIToolkit`; the Windows installer also upgrades pip, and the USB bundle installs without the network and carries a console launcher. Both need Python 3.11 or newer on the target Windows machine, and neither needs Node.

Pushing a tag `v<version>` to GitHub runs `.github/workflows/release.yml`: it checks that the tag matches the package's version, builds and verifies both bundles, and attaches them with the wheel and a `SHA256SUMS` file to a draft release for a person to publish.

## Design principles

1. Authorization is data. Every engagement starts with typed scope and constraints, and a target outside it is refused.
2. AI assistance explains, summarizes and structures work, and never executes.
3. Execution is a managed run: typed fields, checked scope, an admin start, bounded resources and an audit log.
4. Evidence is durable, timestamped, hashed and traceable to findings.
5. Dangerous behavior is blocked by default.
