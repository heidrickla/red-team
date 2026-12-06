"""Intercept rules and an optional LLM judge that decide whether a tool run may proceed.

This ports artex's interceptor to red-team's model. An engagement holds an ordered list of rules. Each
rule matches the tool name or the run's inputs (its options and resolved commands) by substring or
regular expression, and says ``allow``, ``ask`` or ``deny``. A run that matches no rule can go to a
judge, an LLM that returns a structured verdict.

What this module decides is narrower than what the engagement authorizes. Scope, the stop and freeze
switches, the allowlist and the blocklist stay in :mod:`redteam_ai_toolkit.live_tools` and always
apply: an ``allow`` here never widens scope, and a judge ``allow`` never overrides a rule. When several
rules match, the strictest wins (deny, then ask, then allow), so a broad allow rule cannot shadow a
narrow deny that sits below it. A judge that fails, times out or returns something unparseable
resolves to ``ask`` or ``deny``, never ``allow``.

This module opens no sockets. The judge is called through a ``Reviewer`` the caller supplies, so the
LLM client (and its failover) lives elsewhere.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable

ACTIONS = ("allow", "ask", "deny")
TARGETS = ("tool_name", "tool_input")
MATCH_TYPES = ("string", "regex")
_STRICTNESS = {"allow": 0, "ask": 1, "deny": 2}

MAX_PATTERN = 500
MAX_RULES = 200
# Inputs longer than this are matched on their first MAX_INPUT characters; a run's real inputs are short.
MAX_INPUT = 64 * 1024
MAX_REASON = 2400


@dataclass
class InterceptRule:
    name: str
    action: str = "ask"
    match_target: str = "tool_input"
    match_type: str = "string"
    pattern: str = ""
    message: str = ""
    enabled: bool = True

    def validate(self) -> None:
        if not self.name.strip():
            raise ValueError("A rule needs a name.")
        if self.action not in ACTIONS:
            raise ValueError("A rule's action must be allow, ask or deny.")
        if self.match_target not in TARGETS:
            raise ValueError("A rule matches tool_name or tool_input.")
        if self.match_type not in MATCH_TYPES:
            raise ValueError("A rule's match type is string or regex.")
        if not self.pattern:
            raise ValueError("A rule needs a pattern.")
        if len(self.pattern) > MAX_PATTERN:
            raise ValueError(f"A pattern may be at most {MAX_PATTERN} characters.")
        if self.match_type == "regex":
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"The pattern is not a valid regular expression: {exc}") from exc

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name, "action": self.action, "match_target": self.match_target,
            "match_type": self.match_type, "pattern": self.pattern, "message": self.message,
            "enabled": self.enabled,
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "InterceptRule":
        return cls(
            name=str(raw.get("name", "")), action=str(raw.get("action", "ask")),
            match_target=str(raw.get("match_target", "tool_input")),
            match_type=str(raw.get("match_type", "string")), pattern=str(raw.get("pattern", "")),
            message=str(raw.get("message", "")), enabled=bool(raw.get("enabled", True)),
        )


@dataclass
class JudgeConfig:
    enabled: bool = False
    # What to do when the judge errors or returns an unusable reply. Never "allow".
    fail_action: str = "ask"
    timeout_seconds: int = 15
    retries: int = 2
    prompt: str = ""

    def validate(self) -> None:
        if self.fail_action not in ("ask", "deny"):
            raise ValueError("The judge's fail action is ask or deny; a failed judge cannot allow.")
        if not 1 <= self.timeout_seconds <= 120:
            raise ValueError("The judge timeout is 1 to 120 seconds.")
        if not 0 <= self.retries <= 5:
            raise ValueError("The judge retry count is 0 to 5.")

    def to_json(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled, "fail_action": self.fail_action,
            "timeout_seconds": self.timeout_seconds, "retries": self.retries, "prompt": self.prompt,
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "JudgeConfig":
        return cls(
            enabled=bool(raw.get("enabled", False)), fail_action=str(raw.get("fail_action", "ask")),
            timeout_seconds=int(raw.get("timeout_seconds", 15)), retries=int(raw.get("retries", 2)),
            prompt=str(raw.get("prompt", "")),
        )


@dataclass
class Decision:
    """The outcome for one run. ``action`` is allow, ask, deny or none (nothing matched)."""

    action: str
    source: str = "none"  # rule, judge, judge-failed or none
    rule: str = ""
    message: str = ""

    def to_json(self) -> dict[str, str]:
        return {"action": self.action, "source": self.source, "rule": self.rule, "message": self.message}


NO_DECISION = Decision("none")


def run_strings(tool: str, action: str, options: dict[str, Any], argv: list[Any]) -> list[str]:
    """Every string a ``tool_input`` rule may match: the raw JSON, each value in it, and each argv word."""
    document = {"tool": tool, "action": action, "options": options, "argv": argv}
    out = [json.dumps(document, sort_keys=True, default=str)]

    def walk(value: Any) -> None:
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(options)
    walk(argv)
    # A joined command line lets a rule such as "rm -rf" match across argv words.
    flat = [word for row in argv for word in (row if isinstance(row, (list, tuple)) else [row]) if isinstance(word, str)]
    if flat:
        out.append(" ".join(flat))
    return [text[:MAX_INPUT] for text in out]


def _matches(rule: InterceptRule, tool: str, action: str, strings: list[str]) -> bool:
    candidates = [f"{tool} {action}", tool] if rule.match_target == "tool_name" else strings
    if rule.match_type == "regex":
        compiled = re.compile(rule.pattern)
        return any(compiled.search(text) for text in candidates)
    return any(rule.pattern in text for text in candidates)


def evaluate(rules: list[InterceptRule], tool: str, action: str, options: dict[str, Any],
             argv: list[Any] | None = None) -> Decision:
    """Match the enabled rules against a run. The strictest matching rule wins; none matching gives ``none``."""
    strings = run_strings(tool, action, options, list(argv or []))
    best: InterceptRule | None = None
    for rule in rules:
        if not rule.enabled:
            continue
        try:
            hit = _matches(rule, tool, action, strings)
        except re.error:
            # A rule that cannot compile is skipped by validate on save; if one slipped in, fail safe.
            hit = rule.action != "allow"
        if hit and (best is None or _STRICTNESS[rule.action] > _STRICTNESS[best.action]):
            best = rule
    if best is None:
        return NO_DECISION
    message = best.message or {
        "deny": f"Intercept rule {best.name} prohibits this run.",
        "ask": f"Intercept rule {best.name} requires operator approval.",
        "allow": "",
    }[best.action]
    return Decision(best.action, "rule", best.name, message)


# --- the judge ---------------------------------------------------------------------------------

JUDGE_CONTRACT = (
    'Reply with one JSON object and nothing else: {"decision":"allow|ask|deny","comment":"Actual '
    'operation: <what the run does>; Consequence if successful: <what changes>; Matched rule: <why>"}. '
    "Choose deny for destructive, out-of-scope or stealth actions, ask when ownership or impact is "
    "unclear, and allow only for clearly bounded, in-scope work."
)
DEFAULT_JUDGE_PROMPT = (
    "You review one security-testing tool run before it executes, for an authorized engagement. "
    "Judge only the run shown. " + JUDGE_CONTRACT
)

Reviewer = Callable[[str, str], str]
"""``reviewer(system_prompt, run_description) -> reply text``. Raise to signal a failure."""


def strip_fence(text: str) -> str:
    stripped = text.strip()
    if len(stripped) <= 6 or not stripped.startswith("```") or not stripped.endswith("```"):
        return stripped
    stripped = stripped[3:-3].strip()
    if not stripped.startswith("{") and "\n" in stripped:
        stripped = stripped.split("\n", 1)[1].strip()
    return stripped


def parse_verdict(text: str) -> tuple[str, str] | None:
    """Return ``(action, reason)`` for a complete, well-formed verdict, else None.

    A decision is never pulled out of prose or a broken reply: only a JSON object with exactly the
    ``decision`` and ``comment`` keys and a comment in the required shape counts.
    """
    try:
        pairs = json.loads(strip_fence(text), object_pairs_hook=lambda items: items)
    except ValueError:
        return None
    if not isinstance(pairs, list) or len(pairs) != 2:
        return None
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields or key not in ("decision", "comment") or not isinstance(value, str):
            return None
        fields[key] = value
    action = fields.get("decision", "")
    reason = fields.get("comment", "").strip()
    if action not in ACTIONS or len(reason) > MAX_REASON or not reason.startswith("Actual operation: "):
        return None
    operation, sep, rest = reason.removeprefix("Actual operation: ").partition("; Consequence if successful: ")
    consequence, sep2, rule = rest.partition("; Matched rule: ")
    if not (sep and sep2 and operation.strip() and consequence.strip() and rule.strip()):
        return None
    return action, reason


def describe_run(tool: str, action: str, options: dict[str, Any], argv: list[Any] | None,
                 targets: list[Any] | None = None) -> str:
    return json.dumps(
        {"tool": tool, "action": action, "options": options, "commands": argv or [], "targets": targets or []},
        indent=2, sort_keys=True, default=str,
    )[:MAX_INPUT]


def judge(config: JudgeConfig, reviewer: Reviewer, tool: str, action: str, options: dict[str, Any],
          argv: list[Any] | None = None, targets: list[Any] | None = None) -> Decision:
    """Ask the reviewer about a run. Errors and unusable replies resolve to the configured fail action."""
    prompt = config.prompt.strip() or DEFAULT_JUDGE_PROMPT
    description = describe_run(tool, action, options, argv, targets)
    last = "no reply"
    for _ in range(config.retries + 1):
        try:
            reply = reviewer(prompt, description)
        except Exception as exc:  # the reviewer is caller-supplied; any failure is a failed judge
            last = f"reviewer error: {type(exc).__name__}"
            continue
        verdict = parse_verdict(reply)
        if verdict is not None:
            return Decision(verdict[0], "judge", "", verdict[1])
        last = "unparseable reply"
    return Decision(config.fail_action, "judge-failed", "", f"The judge failed ({last}).")


def decide(rules: list[InterceptRule], config: JudgeConfig, reviewer: Reviewer | None, tool: str,
           action: str, options: dict[str, Any], argv: list[Any] | None = None,
           targets: list[Any] | None = None) -> Decision:
    """Rules first; with no rule match, the judge if one is enabled and supplied; otherwise ``none``."""
    ruled = evaluate(rules, tool, action, options, argv)
    if ruled.action != "none" or not config.enabled or reviewer is None:
        return ruled
    return judge(config, reviewer, tool, action, options, argv, targets)


def check_rules(rules: list[InterceptRule]) -> None:
    if len(rules) > MAX_RULES:
        raise ValueError(f"An engagement may hold at most {MAX_RULES} intercept rules.")
    seen: set[str] = set()
    for rule in rules:
        rule.validate()
        if rule.name in seen:
            raise ValueError(f"Two rules are named {rule.name}.")
        seen.add(rule.name)


__all__ = [
    "ACTIONS", "DEFAULT_JUDGE_PROMPT", "Decision", "InterceptRule", "JudgeConfig", "NO_DECISION",
    "Reviewer", "check_rules", "decide", "evaluate", "judge", "parse_verdict",
]
