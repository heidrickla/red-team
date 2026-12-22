"""Finding notifications over webhook and email, with a severity filter and an SSRF guard.

When a finding is created or changes status, each enabled channel whose filter admits the event gets a
message. Delivery is best-effort and never raises into the caller: a channel that fails is reported in
the returned results, so one broken channel cannot block a finding from being recorded. This ports
artex's notifier to the standard library (``urllib``, ``smtplib``); the richer digest batching and the
IM channels are left for later.

Secrets never live in the config. A channel names an environment variable (``token_env``,
``password_env``) and the value is read at send time, so a saved engagement carries no credentials.
"""
from __future__ import annotations

import json
import smtplib
import ssl
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from ipaddress import ip_address
from urllib.parse import urlsplit

from redteam_ai_toolkit.outbound import open_url
from redteam_ai_toolkit.pinned import ResolvedHost

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEND_TIMEOUT = 15.0


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(str(severity).strip().casefold(), 0)


def _public_host(host: str, port: int) -> ResolvedHost:
    """Resolve ``host`` for posting; refuse it if any address is private, loopback, link-local or metadata."""
    refusal = PermissionError(f"Refusing to post to a private or loopback host: {host}")
    try:
        resolved = ResolvedHost(host, port)
    except OSError as exc:  # a name that will not resolve is treated as unsafe to post to
        raise refusal from exc
    for addr in resolved.addresses:
        if addr.is_loopback or addr.is_link_local or addr.is_private or addr.is_multicast \
                or addr.is_unspecified or addr == ip_address("169.254.169.254"):
            raise refusal
    return resolved


@dataclass
class NotificationChannel:
    """One delivery target. ``kind`` is 'webhook' or 'email'. Credentials come from the environment."""

    name: str
    kind: str
    enabled: bool = True
    min_severity: str = "Info"
    include_keywords: list[str] = field(default_factory=list)
    exclude_keywords: list[str] = field(default_factory=list)
    on_status_change: bool = True
    allow_local: bool = False
    # webhook
    url: str = ""
    token_env: str = ""
    # email
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    password_env: str = ""
    mail_from: str = ""
    mail_to: list[str] = field(default_factory=list)
    use_tls: bool = True

    def to_json(self) -> dict:
        from dataclasses import asdict
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict) -> "NotificationChannel":
        fields = {f.name for f in __import__("dataclasses").fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in fields})

    def admits(self, event: dict) -> bool:
        if not self.enabled:
            return False
        if event.get("type") == "finding_status_changed" and not self.on_status_change:
            return False
        if severity_rank(event.get("severity", "Info")) < severity_rank(self.min_severity):
            return False
        haystack = f"{event.get('title', '')} {event.get('summary', '')} {event.get('vulnclass', '')}".casefold()
        if self.exclude_keywords and any(word.casefold() in haystack for word in self.exclude_keywords):
            return False
        if self.include_keywords and not any(word.casefold() in haystack for word in self.include_keywords):
            return False
        return True


def _env(name: str) -> str:
    import os
    return os.environ.get(name, "") if name else ""


def _render_text(event: dict) -> tuple[str, str]:
    subject = f"[{event.get('severity', 'Info')}] {event.get('title', 'Finding')}"
    body = (
        f"{event.get('title', 'Finding')}\n"
        f"Severity: {event.get('severity', 'Info')}\n"
        f"Status: {event.get('status', '')}\n"
        f"Engagement: {event.get('engagement', '')}\n\n"
        f"{event.get('summary', '')}\n"
    )
    return subject, body


def _send_webhook(channel: NotificationChannel, event: dict) -> None:
    parts = urlsplit(channel.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("The webhook URL must be absolute http(s).")
    resolved = None
    if not channel.allow_local:
        resolved = _public_host(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    payload = json.dumps({"event": event}).encode("utf-8")
    request = urllib.request.Request(channel.url, data=payload, method="POST",
                                     headers={"Content-Type": "application/json"})
    token = _env(channel.token_env)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with open_url(request, timeout=_SEND_TIMEOUT, resolved=resolved) as response:
        if response.status >= 400:
            raise ValueError(f"The webhook returned {response.status}.")


def _send_email(channel: NotificationChannel, event: dict) -> None:
    if not (channel.smtp_host and channel.mail_from and channel.mail_to):
        raise ValueError("The email channel needs smtp_host, mail_from and mail_to.")
    subject, body = _render_text(event)
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = channel.mail_from
    message["To"] = ", ".join(channel.mail_to)
    message.set_content(body)
    with smtplib.SMTP(channel.smtp_host, channel.smtp_port, timeout=_SEND_TIMEOUT) as client:
        if channel.use_tls:
            client.starttls(context=ssl.create_default_context())
        password = _env(channel.password_env)
        if channel.smtp_user and password:
            client.login(channel.smtp_user, password)
        client.send_message(message)


_SENDERS = {"webhook": _send_webhook, "email": _send_email}


def dispatch(channels: list[NotificationChannel], event: dict) -> list[dict]:
    """Deliver ``event`` to every channel that admits it. Returns one result dict per attempt."""
    results: list[dict] = []
    for channel in channels:
        if not channel.admits(event):
            continue
        sender = _SENDERS.get(channel.kind)
        if sender is None:
            results.append({"channel": channel.name, "ok": False, "error": f"unknown kind {channel.kind}"})
            continue
        try:
            sender(channel, event)
            results.append({"channel": channel.name, "ok": True})
        except (OSError, ValueError, PermissionError, urllib.error.URLError, smtplib.SMTPException) as exc:
            results.append({"channel": channel.name, "ok": False, "error": str(exc)})
    return results


def finding_event(engagement_name: str, finding: dict, event_type: str = "finding_created",
                  link: str = "") -> dict:
    """Build a notification event from a finding dict (as a Finding serializes)."""
    return {
        "type": event_type, "engagement": engagement_name, "id": finding.get("id", ""),
        "title": finding.get("title", ""), "severity": finding.get("severity", "Info"),
        "status": finding.get("status", ""), "summary": finding.get("summary", ""),
        "vulnclass": " ".join(finding.get("attack_technique_ids", []) or []), "link": link,
    }


def notify_finding(engagement, finding, event_type: str = "finding_created", *, wait: bool = False) -> list[dict]:
    """Deliver a finding event to the engagement's channels without blocking the caller.

    Call sites hold the workspace lock, and a channel can take up to the send timeout, so delivery runs on
    a daemon thread by default and this returns an empty list. ``wait=True`` delivers inline and returns the
    per-channel results (tests, and the console's test-send). It never raises.
    """
    channels = list(getattr(engagement, "notification_channels", None) or [])
    if not channels:
        return []
    try:
        event = finding_event(engagement.name, finding.to_json(), event_type)
    except Exception as exc:  # a notification fault must never block recording a finding
        return [{"channel": "*", "ok": False, "error": str(exc)}]
    if wait:
        return dispatch(channels, event)
    threading.Thread(target=dispatch, args=(channels, event), daemon=True, name="redteam-notify").start()
    return []
