# Console guide

The console is the browser interface that `serve-ui` starts. It shows one engagement and drives the same managed runs as the command line. These screenshots come from a throwaway lab engagement made for this guide: scope `127.0.0.1`, `192.0.2.10` and `domain:app.example.test`, one registered node at `192.0.2.20` that is not reachable, one tcp-connect run against the console host, a second tcp-connect run waiting for approval, one nuclei import and one drafted finding. They were taken at 1440 by 900 with version 0.8.0, in the dark theme.

Every screen has the same frame. The sidebar lists the screens with a count beside each. The top bar shows the engagement, the working target, the five workflow steps (Scope, Tools, Evidence, Findings, Report), the engagement state with Freeze and Hold to stop, the button that switches between the dark and light themes, and the button that opens chat.

## Tasks

![Tasks](screenshots/tasks.png)

The home screen. The summary cards across the top give the objective and scope, tasks done, results by outcome color, evidence and findings, and how many hosts are ready. Below them every task is listed by group, with a column per host (the console host and each registered node) showing whether the tool is ready there, the task's state and its last result. Each row offers the next action: Run, Import, Review, Open, or How to install when no host has the tool. Opening a row shows the tool's typed form, and preparing it creates a run that waits for the admin. Prepared runs also appear as approval cards above the list, each with the command it will run; a built-in tool such as tcp-connect starts no external program, so its card lists the values it will use.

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

## Traffic

Every HTTP exchange the Repeater recorded, newest first, searchable by host, URL text and body text (body search needs three characters or more). Open a row to see the request and response. The Repeater sends one request exactly as typed: the path and query reach the server unchanged, the target must be in scope, network actions must be on, and a frozen or stopped engagement refuses it. The identity diff compares two recorded exchanges of the same request made as different identities; a different 200 body for one endpoint is a candidate BOLA/IDOR for a person to confirm. It sends nothing.

## OAST

Mint a callback token with a label and a lifetime, plant its URL in a payload, and watch for callbacks. The listener is a separate process, `redteam-ai oast-serve`, that binds loopback only; the page shows the command. A hit proves the target made an outbound request to that token.

## Report

![Report](screenshots/report.png)

Generate builds the Markdown report from the findings and the evidence ticked on the right, and the preview shows it, tables included. The report leads with red and amber results and the findings, then lists each task that ran, the tasks that could not run with their reasons, and the tasks that were not run. Any change to evidence or findings marks the report stale until it is generated again. Download saves the Markdown, and Mark reviewed records the review.

## Scope

![Scope](screenshots/scope.png)

What the engagement may touch. It holds the objective, the authorized targets as typed entries (an IP, a range, `domain:` and the other kinds), the agent allow list, the block list and the rules of engagement. Add target also makes an IP the working target; Authorize only leaves the working target as it is. A refused entry is answered with its reason.

## Nodes

![Nodes](screenshots/nodes.png)

The execution nodes registered for this engagement. Each card shows the node's address, user and operating system, its state, and the last 30 health checks as a strip, with the checks passed and the tools that matched the manifest. Check now runs the health check, Edit changes the node's connection, and Add node registers another with its pinned host key.

## Audit log

![Audit log](screenshots/audit.png)

Every change and decision the console recorded, newest first, searchable and filterable by actor and action.

## Library

![Library](screenshots/library.png)

The tool catalog for reference: each tool's group, risk level, actions, summary, prerequisites, safety notes and evidence outputs. Nothing on this screen runs a tool.

## Settings

![Settings](screenshots/settings.png)

Agent autonomy (the autonomy mode, actions per run, the approval, tool execution and network action switches, and the agent allow and block lists), admin authority, the AI provider, the environment profile, the log server and the notification channels. Each panel saves on its own, and none of these controls bypass the scope checks or the admin's approval.

## Retaking the screenshots

`scripts/verify_console.py` builds the throwaway engagement described at the top of this guide, starts the console on it, and removes it all afterwards:

```
python scripts/verify_console.py build <dir>
python scripts/verify_console.py serve <dir> --host-name analyst-laptop
python scripts/verify_console.py teardown <dir>
```

Build uses documentation addresses only (`192.0.2.0/24`, `example.test`). Both tcp-connect runs, the completed one and the one awaiting approval, scan the same three ports on `127.0.0.1`: one listener the script keeps open and two ports it bound and closed, so no service of the machine taking the screenshots appears. Serve prints a launch URL on `127.0.0.1:8800` that redirects to the console's tokened `Open:` URL, so the token stays out of the terminal and agent output; only `<dir>/console.log` holds it. Open it in a browser at 1440 by 900, wait for each screen to finish loading, generate the report before taking the Report screen, and save each screen under its name in `docs/screenshots/`. Teardown stops the listener, the console and the launch redirect, removes the engagement, its keys and every file build made, and lists what it removed.

The console host's name appears in the Tasks screen's host column, so take the screenshots on a machine whose name you are happy to publish, or give serve a `--host-name` to show instead.
