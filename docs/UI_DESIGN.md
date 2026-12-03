# Red-team console: admin dashboard rework

Status: built and released in 0.7.0 (2026-11-07). This is the design record of the console rework, written before it was built; [CONSOLE.md](CONSOLE.md) shows the console as it is. Sources read: this repository (README.md, `web.py`, `live_tools.py`, `adapters/`, `execution_nodes.py`, `executors.py`, `guided_workflow.py`, tests) in its current working tree with the 0.7.0 backend in progress; the ui-gallery component collection (README.md, `src/index.css`, the component sources and `docs/screenshots/*-ours.png`); the diagnostic-tool project (README.md, DESIGN.md, `docs/PLAN.md` "Visual language"). The current UI was screenshotted from a separate instance (`serve-ui engagements/demo --port 8777`), now stopped; those images were not kept. `docs/prototype/` in diagnostic-tool holds no screenshots (UI_QA.md says they were inspected, not saved), so its visual language comes from PLAN.md alone.

## 1. What is wrong with the current dashboard

Measured in the running console at 1440x900 and in `web.py` (4,426 lines, 231 KB, HTML, CSS and JS held as Python strings).

### Tools cannot be configured or placed

1. Most tools cannot be configured. `renderToolOperation` (web.py 3270-3283) shows input fields by tool name: target only for tcp-connect, http-inspect, tls-inspect and nmap; ports for tcp-connect and nmap; port for tls-inspect; path for imports and file-hash. The prepare handler (3359-3363) sends only `target`, `ports`, `port`, `path` and `asset_id`. The 0.7.0 adapters already declare typed fields for every tool (`tool_capability()["fields"]`), and the UI ignores them. Selecting prowler shows only "Action" and a disabled Prepare (screenshot `current/current-tools-prowler.png`); the same holds for naabu, httpx, nuclei, ffuf, owasp-zap, testssl, sslyze, trivy, syft, grype, gitleaks, subfinder, aws-cli, scoutsuite, kube-bench and bloodhound. Their typed fields (origin, severity, templates, profile, account, regions, domain, image, node path and so on) never reach `/api/tool-prepare`.
2. There is no node choice. `LiveTools.prepare` takes `node_id`; the UI never sends it. `ToolDefinition.to_json` (tools.py 46-53) calls `tool_capability(self.name)` without nodes, so per-node readiness is always empty in the payload. A tool that is ready only on kali-lab-01 cannot be run from the console.
3. "Manual integration" is dead. The Availability filter offers it (1745) and the status line falls back to "Manual integration. Reference and planning only" (3274), but `adapters._load` now refuses any catalog entry without run or import, so the filter returns no tools (measured: one placeholder option). The README still describes manual integrations.
### Runs, imports and approvals

4. Downloads are hard-coded to `result.json` or `report.md` (3331), though runs now list `files` (nmap.xml, nuclei.jsonl, prowler.ocsf.json) and the server already serves any file in `job.files`.
5. Three import paths and two approval systems. Saved output can be imported from the Toolbelt import action, from Evidence's "Manual import pipeline" (its own import-kind list) and from Approvals' "Execute + Import" with an output intent. Tool runs are approved with "Approve and start" inside Toolbelt, while the Approvals page holds a separate queue of free-text node commands. The pending-approvals count sits in the Advanced navigation, hidden in Guided view.
### Navigation and hidden controls

6. The same thing is shown in several places. The phase appears in the next-step card's stepper, the chat guide ("Phase 1 of 5"), the Agent guide page and the Overview's "Continue where you left off". Rules of engagement sit as a fold nested under Toolbelt in the left rail, and again on Scope & targets.
7. Controls are hidden. The page holds 17 `<details>` folds and 84 buttons (measured). The Overview body is two collapsed folds. Toolbelt hides tool choice under "Choose another tool / advanced options", with tool details in a fold inside that fold. Approvals, Test board, Execution nodes, Reference library and Agent guide appear only after expanding "Advanced workspace".
8. The next-step card is pinned above every page, Settings included, taking about 155 px of a 900 px window; on a stopped engagement it shows a disabled "Paused" button.
### Freeze, Stop and running tools

9. Freeze, Resume and Stop are in the header (good), but on a stopped engagement all three are disabled beside a small "Stopped" label with no explanation. Stop has no confirmation. There is no way to stop one run without stopping the engagement for good.
10. A running tool is a JSON dump. The UI polls `/api/tool-runs` every second and prints inputs, argv and result into a `<pre>`. There is no elapsed time against the step's timeout and no output sizes: `_run_step` measures `handle.sizes()` every 0.1 s against the caps but does not persist them.
### Nodes, visuals and tests

11. Execution nodes cannot be set up for 0.7.0. The add form takes a name and address; the node model now has port, identity file, known_hosts file, data root, run user, binaries and images. Health is a line of text.
12. Visual: a green-tinted palette, letter-spaced capitals, numbered navigation ("01" to "05") beside glyphs standing in for words (◈ ✓ ☷ ⌘ ▤ ? ⚙), a focus box drawn around each page heading after navigation (visible in every screenshot), 54 inline style attributes and no Content-Security-Policy header.
13. Tests are coupled to strings. Six test files assert 58 substrings of `INDEX_HTML`, `APP_JS` and `APP_CSS`, and `tests/chat_fields_ui.cjs` runs `APP_JS` under Node with a fake DOM. Any rework breaks them by design; they test markup, not behaviour.

Smaller backend defects found on the way: httpx declares `import` in the catalog with no import adapter; bloodhound's `username` field reuses `FieldKind.AWS_PROFILE`, so a generic widget would label it as an AWS profile.

## 2. The model: tasks grouped by type (from diagnostic-tool)

Requirement (2026-11-07): structure the dashboard into types of tasks, the way the diagnostic-tool project's console does.

Diagnostic-tool's status window is a list of checks, each a row with a name, what it reads, a live state (pending, running with progress, done) and a result colour (green nothing found, amber worth a look, red serious). Checks run one at a time in the background with Pause and Stop; a row opens its own window with that check's output and actions; the report gathers everything at the end, leads with what is flagged, lists every check and says which could not run and why.

The console takes that shape, with one difference: diagnostic-tool runs a fixed survey after one Start, while here the operator chooses which tasks to run and the admin approves each run. How the model maps:

| Diagnostic-tool | Console |
|---|---|
| A fixed, ordered list of checks | A menu of tasks grouped by type. Every catalog tool is a row; the engagement's own checkpoints are rows too. Nothing runs because it is listed. |
| Pending | Not run. Neutral, never amber: a task the operator has not chosen is not a fault. |
| Start authorizes the survey | Prepare (one row or "Prepare selected" for several) builds exact commands; the admin approves each, alone or as a batch, as diagnostic-tool's repair batch is approved. |
| Running with progress | Awaiting approval, queued, running (elapsed against the step limit and live output sizes), paused by Freeze. |
| One at a time, background, below normal priority | One run at a time (LiveTools already refuses a second); approved runs queue in order and start when the slot frees. |
| Pause and Stop | Freeze and Resume, and Stop, global in the status island on every screen. Stop stays terminal. A per-run stop is added, so one bad run does not end the engagement. |
| Result colour from the check's parser | Result colour from the run's parsed evidence: green nothing found, amber worth a look, red serious, grey informational (an inventory such as an SBOM or caller identity). "Could not run" is amber with its reason and is never green. |
| A row opens its tool window | A row opens its detail: the typed-field form, the latest result with counts, earlier runs, evidence and the actions Draft finding and Include in report. |
| The report at the end | The report leads with red and amber results and the findings, lists every task run with its colour, lists tasks not run separately from tasks that could not run (with reasons), and ends with limitations and the audit record. |

Groups follow the adapter modules the catalog already has:

| Group | Rows |
|---|---|
| Engagement | Confirm scope, Review evidence, Review findings, mitre-attack (map findings to ATT&CK), report-builder, Review report |
| Network discovery and port scanning | tcp-connect, nmap, naabu |
| Web | http-inspect, httpx, nuclei, ffuf, owasp-zap |
| TLS | tls-inspect, testssl, sslyze |
| Supply chain and secrets | trivy, syft, grype, gitleaks, file-hash |
| Recon | subfinder |
| Cloud posture | aws-cli, prowler, scoutsuite |
| Kubernetes | kube-bench |
| Active Directory | bloodhound |
| Imports of saved output | burp-suite, nessus-importer, openvas-importer, openapi-parser, graphql-analyzer, bloodhound-ce-importer, zeek-importer, suricata-importer, sigma-mapper |

That is all 33 catalog entries (27 tools that run or import plus 6 native ones), every one of the 20 named in the brief among them, and 4 engagement checkpoints: 37 rows. Tools with both actions (nmap, nuclei, ffuf, owasp-zap, prowler, kube-bench, bloodhound) keep one row with Run and Import file in its form, so Import never needs its own page.

Result colour rules (each adapter gets an `outcome(result)` returning level, headline and counts; these are the starting rules, tuned with real output):

| Tasks | Green | Amber | Red |
|---|---|---|---|
| tcp-connect, nmap, naabu | no open ports | open ports, counted and listed | never from ports alone: a port number does not identify software |
| http-inspect, httpx, ffuf | nothing notable | disclosure headers, discovered paths by status | never alone |
| nuclei, owasp-zap, burp-suite, nessus, openvas, prowler, scoutsuite, kube-bench, trivy, grype | no matches | low or medium matches | any high or critical |
| tls-inspect, testssl, sslyze | trusted certificate, no weak protocol | untrusted certificate, weak ciphers | expired certificate, SSLv2/3 or a high-severity weakness |
| gitleaks | no secrets | | any secret |
| syft, aws-cli, subfinder, bloodhound, file-hash, other imports | grey: informational inventory with counts | | |
| Engagement checkpoints | confirmed and current | stale since a change, or waiting on the operator | a finding with an invalid evidence link |

## 3. Information architecture

Every screen shares one shell:

- Left navigation, plain words with icons: Tasks (home), Runs, Approvals (count), Evidence, Findings, Report; then Scope, Nodes, Audit log, Library, Settings. No Guided/Advanced split: the split hid the admin's own controls. The guided path lives in the Engagement group of the task list, the stepper and the chat.
- Top bar: breadcrumb; working target select; a compact five-phase stepper; the status island; the Goblin chat toggle.
- Status island (always visible): engagement state (Active, Frozen, Stopped) with a dot, the running task, its elapsed time and output size; Freeze or Resume; Stop as a hold-to-confirm button (about 1.5 s, the AI tool approval's destructive pattern). Stopped says why and what is still possible (read, export, report).
- Chat drawer (Goblin) on the right, closed by default, remembered per browser.
- Notification stack, bottom right: new audit events (run started, completed with colour, prepared, freeze, stop, node checked), stacked, each linking to its subject.

Screens:

1. Tasks (home). A summary strip (objective and scope; tasks done of 37; results by colour; evidence and findings; hosts ready), the approval cards for prepared runs with Approve and Discard, then the grouped task list: name, what it reads or does, readiness per host (console host and each node: Ready, Import, Needs <binary>, console only), state, result colour with headline, one action (Run, Import, Approve, Watch, Review, Open, How to install), chevron. Filters: All, Can run now, Has results, Needs install; search; Prepare selected. Group headers show the count done and the colours of their results.
2. Task detail, opened by a row: the form expands under the row. Action (Run, Import file); host (radio list with readiness and the reason a host is not ready); the adapter's typed fields, rendered by field kind (below), with the working target filled in and an in-scope check under each target field; Prepare; then the resolved command, the gates passed, Approve (admin) or Discard. Under the form: the latest result's counts, earlier runs with colours, evidence links, Draft finding, Include in report. Engagement rows open their own pages (Scope, Evidence review, Findings review, Report).
3. Runs. A table of runs (state, colour, tool, action, host, started, duration, output size, evidence). A run's page: progress (elapsed against the limit), live output sizes per file against its cap with downloads, the command as approved, inputs and scope check, a timeline (prepared, approved, staged, running, fetched, published), Freeze and Stop this run, earlier runs of the tool.
4. Approvals. Prepared tool runs and legacy node commands, each as an approval card with the exact command; Approve, Discard; "Approve all" for a batch the operator prepared together.
5. Evidence. Table with source run, tags, linked findings, included-in-report; detail with content and artifacts (hash, download); Draft finding; Include in report. New evidence slides in at the top (animated list). Imports are no longer here: they are rows in the task list.
6. Findings. Table by severity and status; detail with evidence links, impact, remediation, ATT&CK, OWASP and CIS suggestions to confirm.
7. Report. Preview, evidence selections, Generate, Report reviewed, Download. Structure as in section 2.
8. Scope. Objective, rules of engagement (authorized assets, allowed techniques, forbidden actions, notes), working target, policy packs; inventory (assets, endpoints, personas), test board and exploration threads as sub-tabs.
9. Nodes. One uptime card per host: status, address, runner, last check, the last 30 health checks as bars, tools available and missing with versions; Check now, Edit, Add node with the 0.7.0 fields (port, identity file, known_hosts file, data root, run user).
10. Audit log. Full table, filter by action and actor.
11. Library. Runbooks, scenarios, cryptography review, policy pack catalog, ATT&CK, OWASP and CIS references.
12. Settings. AI connection, Autonomy, Admin authority, Lab safety, Logging, each a form with a save bar; Admin authority says who the admin is and which decisions need them.

Field kind to widget (one renderer for every adapter field):

| Kind | Widget |
|---|---|
| ip | text, IP-validated, "working target" fill, in-scope line |
| cidr | text with the address-count limit |
| origin | scheme, IP and port parts; "no path, query or credentials" |
| ports | token input with count against the maximum |
| port, int | number with bounds |
| choice | segmented control for up to 5 choices, else a select |
| domain, ad-domain, k8s-node, image, aws-profile | text with the kind's pattern |
| aws-account | 12-digit text, grouped for reading, in-scope line |
| regions | token input with the maximum |
| local-file | console-host path |
| node-path | path with the node's root shown as a prefix |
| run-ref | select of completed runs of the referenced tool |
| asset | select of inventory assets |

The admin's jobs, in clicks from any screen:

| Job | Path |
|---|---|
| See the state of the engagement | Status island (every screen); Tasks summary strip, one click |
| Approve a prepared run | Approve on its card on Tasks or Approvals: one click |
| Start a run | Approve starts it, or queues it behind the running one |
| Watch a run and stop it | Island or the row's Watch: one click to the run page; Hold to stop this run |
| See every tool and its readiness per node | Tasks: every row has a column per host |
| Run a tool with typed fields | Row's Run: form opens in place; Prepare, then Approve: three clicks |
| Manage nodes | Nodes: Check now, Edit, Add node |
| Review evidence and findings | Engagement rows Review evidence and Review findings, or the Evidence and Findings pages |
| Freeze, resume, stop | Status island on every screen |

## 4. Visual language and gallery components

Tokens are diagnostic-tool's (docs/PLAN.md), which derive from ui-gallery: page `#09090B` zinc-950, cards `#18181B` zinc-900 with a 1 px `#27272A` zinc-800 border, raised `#27272A` with hover `#3F3F46`, text `#FAFAFA`, muted `#A1A1AA`, subtle `#71717A`, one white primary button per view with dark text, ghost secondary buttons, status accents only for meaning (ok `#34D399`, warn `#FBBF24`, serious `#F87171`). Radius 12 px cards, 8 px buttons, pill badges. Type 20 semibold title, 14 body, 12 caption; Segoe UI Variable, then the system stack. Spacing on a 4 px grid: 24 outer, 16 card padding, 12 gaps. Dark only by default; the gallery's light tokens can come later as a switch.

| Part | Component (library) |
|---|---|
| Engagement state, running task, Freeze/Resume/Stop | Status Island (Kokonut UI) |
| Hold-to-confirm Stop, approval cards with the exact command | AI Tool Approval (Kokonut UI) |
| The task list, runs, evidence, findings, audit tables (grouping, filters, row expansion, selection) | Data Table on TanStack Table (Origin UI) |
| Phase progress in the top bar | Stepper (Origin UI) |
| Node health history | Uptime Card (Kokonut UI) |
| Audit stream toasts | Notification Stack (Kokonut UI) |
| Tasks summary strip and the Nodes overview | Bento Grid (Magic UI), with Number Ticker for counts |
| New evidence feed, run completions | Animated List (Magic UI) |
| Goblin chat composer and drawer | V0 AI Chat input (Kokonut UI), Smooth Drawer (Kokonut UI) |

The mockup (`mockup.html`) shows the Tasks screen (`mockup-overview.png`), the same screen with every row and the nmap, nuclei and prowler forms open (`mockup-tools.png`, 1440 wide, full page) and a run (`mockup-run.png`). Placeholder data follows the README quick start (operator avery, target 203.0.113.5, kali-lab-01 at 203.0.113.20) plus an invented cloud-audit-01 at 203.0.113.21: the demo engagement itself is stopped, with no authorized assets, nodes or evidence (read from `engagements/demo/engagement.json`). Commands for nmap and nuclei follow the adapters' argv; the prowler line is shortened.

## 5. Build approach

Decision: option 1. A React 19, Vite and Tailwind CSS v4 app under `ui/`, reusing the gallery components with their MIT license files, built into `src/redteam_ai_toolkit/static/dist/` with the built files committed, so the Python runtime and both installer bundles stay free of any Node dependency. The old server-rendered page is removed in the same release, not kept beside it.

The consequences that decided it:

### Fidelity and maintenance

- Fidelity. The chosen designs are React components animated with `motion` (the island's morph, the notification stack, hold-to-confirm, the animated list). Using their sources keeps them as they were chosen; a vanilla rewrite would re-implement each by hand and drift. The data table's grouping, filtering, selection and row expansion come from TanStack Table instead of hand-built DOM code.
- Maintenance. The current UI is 2,000-odd lines of string-built DOM code inside a Python file, and the field defect in section 1 is the kind it invites. A typed client (TypeScript types for the API payloads, one field renderer keyed on `FieldKind`) makes a new adapter appear in the UI with no UI change. The cost is a second language toolchain in a Python repository; that is the browser's language (the host dictates it), and it is needed only to change the UI, not to install, run or test the Python package.
### Toolchain and bundle size

- A Node toolchain in a Python repo. `ui/package.json` with a lockfile, `npm ci && npm run build` writing `static/dist/` and `dist/build-info.json` (the hash of `ui/` sources it was built from). A Python test fails when the sources hash does not match, so an unbuilt change cannot ship; forge CI rebuilds and checks `git diff --exit-code` on `static/dist/`. Python-only contributors and the release script (`scripts/build_release.py`) never need Node.
- Release bundle size. Measured: React DOM's production client is 625,168 bytes unminified, 110,528 gzip; today's installer zips are 176 KB each. A minified build with React, motion, TanStack Table, Radix pieces and Tailwind's compiled CSS is estimated at 350 to 500 KB raw, adding roughly 120 to 180 KB to each zip after compression (estimate, not measured: the gallery was not built, to keep it untouched). Acceptable for USB media.
### CSP, offline operation and licences

- CSP. The server sends no Content-Security-Policy today. The built app is external, hashed JS and CSS files, so the server can send `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. React's style prop and motion write styles through the CSSOM, which `style-src 'self'` does not block; markup style attributes and `<style>` elements are avoided. The end-to-end test fails on any `securitypolicyviolation` event.
- Offline operation. Everything is bundled: no CDN, no web fonts (system fonts), icons from `lucide-react` compiled in. The gallery's Data Table demo fetches its data from GitHub; that demo data is not carried over.
- Free software. React, Vite, Tailwind CSS, motion, TanStack Table and Radix are MIT; lucide is ISC; the gallery components are MIT. Their notices go in `ui/LICENSES/` and a generated `static/dist/THIRD_PARTY_NOTICES.txt` that the wheel carries.

### The alternative

Option 2 (hand-written HTML, CSS and JS in the gallery's look) keeps one language and the smallest bundle, but loses the components themselves, repeats the hand-built DOM pattern that produced today's defects, and gives no typed contract with the adapters. Its savings (one toolchain, about 150 KB) do not outweigh redoing every component by eye.

The server side stays stdlib Python: it serves `static/dist/` (hashed assets with long cache, `index.html` with no-store and the CSP), keeps the token, Host and Origin checks, and grows the JSON routes in tasks.md. Live updates poll every second while something runs, as today; server-sent events are not needed for one local admin.

## 6. Backend the UI needs

From the 0.7.0 code as it stands (another session is still editing `live_tools.py` and `execution_nodes.py`; these go to that work, not around it):

- Readiness per node in the payload: `tool_capability(name, nodes)` with the reason per host.
- Live progress: `_run_step` writes elapsed time, step index and `handle.sizes()` to `run.json` at most once a second.
- Per-run stop (`/api/tool-stop`, through `Executor.stop`), separate from the terminal engagement Stop.
- Discard a prepared run (`/api/tool-discard`).
- A start queue: an approval while a run is running queues it; it starts when the slot frees, re-validated at start, held by Freeze, cancelled by Stop.
- Batch approval of runs prepared together.
- `outcome(result)` per adapter: level, headline, counts, stored on the run.
- An audit stream (`/api/events?after=<n>`).
- Direct routes for workflow checkpoints, approvals of node commands and nodes (add, edit, check, last 30 checks) instead of chat slash commands.
- The report structure in section 2.
- A field kind for account names (bloodhound's `username`), and httpx's import declaration resolved.
