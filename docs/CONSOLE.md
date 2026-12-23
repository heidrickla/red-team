# Console guide

The console is the browser interface that `serve-ui` starts. It shows one engagement and drives the same managed runs as the command line. The screenshots show a sample inventory review with a completed file checksum record, linked evidence and a drafted finding. They use the bundled console at 1440 by 900 in the dark theme.

The sidebar lists the screens. On engagement pages, the top bar shows the working target, workflow steps, engagement controls, and chat. Oversight pages show the page name and the theme switch in the top bar.

## Tasks

![Tasks](screenshots/tasks.png)

The home screen summarizes the objective, scope, tasks, outcomes, evidence, findings, and host readiness. The task table shows tool readiness, state, and the last result for each host. Opening a task shows its typed form. Prepared runs appear as approval cards with the command for review or, for built-in tools, the input values. The engagement's approval policy determines whether a prepared run needs an admin decision.

## Runs

![Runs](screenshots/runs.png)

Every managed run in the engagement, newest first, with filters for live, completed, failed and cancelled runs. Each row gives the tool, the host, the state, when it started, how long it took and its result.

## Run

![Run](screenshots/run.png)

One run. It shows the output files with their sizes and download links, the command exactly as it was approved with its typed values, and the timeline of prepare, approval, start and finish with who did each. While a run is live, the page also shows each output's size against its cap, elapsed time against the timeout, and a hold-to-stop control that stops this run without stopping the engagement. A built-in tool such as tcp-connect runs inside the console, so it records no command line.

## Evidence

![Evidence](screenshots/evidence.png)

The evidence records made by runs, imports and manual entry. Each record carries its tags, its asset, the run it came from, any finding that cites it, its content and its files with their hashes. Include in report chooses whether the report lists it, and Draft finding from this evidence starts a finding with the record linked.

## Findings

![Findings](screenshots/findings.png)

Drafted and reviewed findings with severity, status, evidence count and framework mappings. The detail pane holds the summary, impact, remediation, the linked evidence, and the MITRE ATT&CK, OWASP and CIS mappings.

A finding in a case also shows the case's unified report and its evidence review. The review cites the evidence linked to the member findings and records what it establishes: that it supports the conclusion, is inconclusive or contradicts it. The case severity reads Provisional until a current review supports it. A change to the case, a member finding or the linked evidence reopens the review and keeps the last decision on view; a new remediation status or a retest does not.

## Traffic

Every HTTP exchange the Repeater recorded, newest first, searchable by host, URL text and body text (body search needs three characters or more). Open a row to see the request and response. The Repeater sends one request exactly as typed: the path and query reach the server unchanged, the target must be in scope, network actions must be on, and a frozen or stopped engagement refuses it. The identity diff compares two recorded exchanges of the same request made as different identities; a different 200 body for one endpoint is a candidate BOLA/IDOR for a person to confirm. It sends nothing.

## OAST

Mint a callback token with a label and a lifetime, plant its URL in a payload, and watch for callbacks. The listener is a separate process, `redteam-ai oast-serve`, that binds loopback only; the page shows the command. A hit proves the target made an outbound request to that token.

## Report

![Report](screenshots/report.png)

Generate builds the Markdown report from the findings and the evidence ticked on the right, and the preview shows it, tables included. The report leads with red and amber results and the findings, then lists each task that ran, the tasks that could not run with their reasons, and the tasks that were not run. Any change to evidence or findings marks the report stale until it is generated again. Download saves the Markdown, and Mark reviewed records the review.

Redact HTTP credential headers is on by default. In the evidence the report quotes, it masks the values of lines that start with an Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-API-Key, X-CSRF-Token or X-XSRF-Token header, and leaves the stored evidence as it is. `generate-report` follows the same setting. Changing it marks the report stale. Credentials elsewhere, such as in a URL, a body, a command line or an attached file, are not masked, so check those before sharing. The option follows the [evidence hygiene](https://github.com/elementalsouls/Claude-BugHunter/blob/8b56fdbe5334fda245c56c46b57da7f3c22b44fb/skills/evidence-hygiene/SKILL.md) guidance in Claude-BugHunter.

## Scope

![Scope](screenshots/scope.png)

What the engagement may touch. It holds the objective, the authorized targets as typed entries (an IP, a range, `domain:` and the other kinds), the agent allow list, the block list and the rules of engagement. Add target also makes an IP the working target; Authorize only leaves the working target as it is. A refused entry is answered with its reason.

## Nodes

![Nodes](screenshots/nodes.png)

The execution nodes registered for this engagement. Each card shows the node's address, user and operating system, its state, and the last 30 health checks as a strip, with the checks passed and the tools that matched the manifest. Check now runs the health check, Edit changes the node's connection, Update installs the tool versions this console expects, and Remove forgets the node and lists what stays on the machine. Add node sets up another: it shows the machine's fingerprint and what will change, takes the password once, and then shows each step until the node is ready.

## Audit log

![Audit log](screenshots/audit.png)

Every change and decision the console recorded, newest first, searchable and filterable by actor and action.

## Library

![Library](screenshots/library.png)

The tool catalog for reference: each tool's group, risk level, actions, summary, prerequisites, safety notes and evidence outputs. Nothing on this screen runs a tool.

## Oversight

Goals, Planner, and Worker are read-only views of the engagement's recorded state and recent audit activity.

### Goals

![Goals showing the engagement objective status and approval counts](screenshots/goals.png)

Goals shows whether the engagement objective has been recorded. Its approval context includes pending and approved managed runs, recent approval events, and legacy approval records. The objective status applies to the whole engagement. Run states are shown on Worker.

### Planner

![Planner showing recorded reviews, checkpoints, and autonomy decisions](screenshots/planner.png)

Planner shows recorded planning and reviews, confirmed workflow checkpoints, and autonomy decisions. Its audit references give the event and timestamp for recent entries.

### Worker

![Worker showing managed run states, outcomes, and audit references](screenshots/worker.png)

Worker summarizes managed runs by state and recorded outcome. Its audit references track recent run events, and Runs opens the details for an individual run.

## Settings

![Settings](screenshots/settings.png)

Settings covers agent autonomy, admin authority, the AI provider, the environment profile, the log server, and notifications. Agent autonomy controls the mode, action budget, approval policy, execution and network permissions, and agent allow and block lists. Managed runs remain subject to engagement scope and those permissions. Each panel saves on its own.

## Screenshot setup

The captures use the bundled console assets and read-only responses based on the [UI fixtures](../ui/README.md#fixture-and-scenario-modes). The sample uses documentation addresses from `192.0.2.0/24` and `example.test`. The report preview comes from the fixture. The browser blocks writes and network traffic during capture.
