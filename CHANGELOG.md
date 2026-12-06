# Changelog

## Unreleased

Capabilities ported from artex, each bound by the engagement's authorization.

- Traffic store: a SQLite file under `<workspace>/traffic` holds every recorded HTTP exchange, with substring search over request and response bodies (FTS5 trigram index). `traffic-search` and `traffic-get`, and the Traffic screen.
- Repeater: `repeater-send` and the Traffic screen send one hand-built request with its path and query unchanged. The target must be in scope, network actions must be on, the admin starts it, and a host that resolves to a loopback, link-local or metadata address is refused unless that address is itself in scope. Each exchange is recorded and audited.
- Identity diff: `diff-identity` and the Traffic screen compare two recorded exchanges for BOLA/IDOR and answer enforced, session_expired, shared, candidate_bola, inconclusive or not_comparable. It sends nothing.
- OAST: `oast-mint`, `oast-poll` and `oast-serve`, and the OAST screen. The callback listener binds loopback only; tokens last 1 to 1440 minutes and are rate limited.
- Notifications: webhook and email channels with a minimum severity and keyword filters, saved on the engagement. A message goes out when a finding is drafted or changes status. Credentials are read from named environment variables when sending, a webhook to a private or loopback host is refused unless allowed, and delivery never blocks recording the finding. `notify-add-channel`, `notify-list`, `notify-remove-channel`, `notify-test`, and a Notifications panel in Settings.
- Intercept rules: an ordered set of allow, ask and deny rules that match a tool run by name or by its inputs and commands (text or regular expression), with the strictest match winning. A deny stops the run in every autonomy mode at prepare, start and every checkpoint; allow and ask are read by the autonomous loop. An optional LLM judge covers runs no rule matches, parses a strict verdict, and resolves any failure to ask or deny, never allow. `intercept-add-rule`, `intercept-list`, `intercept-remove-rule`, `intercept-test`, and an Intercept rules panel in Settings. Changing rules needs the admin.
- Autonomous mode: a fifth autonomy mode, budgeted unattended operation. A controller decides each prepared run with the intercept rules and the judge, approves the allowed ones through the same approval an operator uses, holds the rest, and stops those a rule denies. It cannot widen scope or flip a switch: every run still passes the full gate at prepare, approval, queue start and each checkpoint. `max_actions_per_run` is the budget, spent before each approval and refilled only by an admin switching into the mode or arming it; a stopped or frozen engagement ends or pauses the loop. With `require_approval_for_commands` on, only an explicit allow approves a run. `autonomy-status`, `autonomy-arm`, `autonomy-run`, `/api/autonomy`, and a status card in the Agent autonomy settings. A planner that proposes new runs is an input and arrives with the model pool.

## 0.8.0

- The console wears airgap-theme 1.3.1, vendored in `ui/src/airgap-theme` and checked by `theme-sync`: its tokens, cards, tables, buttons, inputs, tabs, filter chips and the animated background with the scan sweep. Status colors are green for good, amber for attention and red for bad.
- Dark is the default; the sun-and-moon button in the top bar switches to the light theme, and the browser remembers the choice.
- Every screen keeps its controls and data. Secondary text, status text and keyboard focus rings have more contrast than in 0.7.0.
