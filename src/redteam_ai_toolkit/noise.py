"""Noise governor: pace the requests Red-Team itself sends, and slow the scanners it launches.

``NOISE_PROFILE`` is ``quiet``, ``balanced`` or ``aggressive``, and ``aggressive`` is the default when it is
unset or empty (Lewis, 2026-12-06). ``off`` turns the governor off for a process. With a profile:

* **Pacing.** Each target host gets a token bucket (requests per second and burst), an in-flight limit and a
  random jitter before each send. A 429 or 503 backs the host off, exponentially and capped, and honours a
  ``Retry-After`` header up to the cap; the next sends to that host wait it out.
* **Caching.** A plain GET (no body) repeated inside the profile's TTL is answered from memory instead of
  hitting the target again. A caller that needs a live answer, such as a retest, sets ``no_cache``.
* **Scanner flags.** :func:`tune` rewrites a scanner's rate, concurrency and timing flags to the profile's
  low-and-slow values. It only ever lowers a value the adapter already set, so no profile can make a scanner
  faster than its adapter's own cap.

The governor limits pace, not authority: scope, switches and the deny rules are checked elsewhere and first.
An unknown profile name is an error, never a silent default, so a typo cannot leave a run unpaced.
"""
from __future__ import annotations

import hashlib
import os
import random
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

ENV = "NOISE_PROFILE"
DEFAULT = "aggressive"
OFF = ("off", "none", "disabled")
BACKOFF_STATUSES = (429, 503)
MAX_CACHE_ENTRIES = 256
MAX_CACHED_BODY = 512 * 1024


@dataclass(frozen=True)
class Profile:
    name: str
    rate: float        # requests per second per host
    burst: int         # token bucket size
    in_flight: int     # concurrent requests per host
    jitter: float      # seconds, uniform 0..jitter before each send
    backoff_base: float
    backoff_cap: float
    cache_ttl: float   # seconds
    # Scanner values (maximum): requests per second, concurrent workers, nmap timing template.
    scan_rate: int
    scan_workers: int
    nmap_timing: int


PROFILES = {
    "quiet": Profile("quiet", 1.0, 1, 1, 0.75, 5.0, 120.0, 60.0, 2, 1, 2),
    "balanced": Profile("balanced", 5.0, 5, 4, 0.25, 2.0, 60.0, 20.0, 10, 3, 3),
    "aggressive": Profile("aggressive", 25.0, 25, 12, 0.0, 1.0, 30.0, 5.0, 100, 10, 3),
}


def current_profile() -> Profile | None:
    name = os.environ.get(ENV, "").strip().casefold() or DEFAULT
    if name in OFF:
        return None
    if name not in PROFILES:
        raise ValueError(f"{ENV} must be quiet, balanced, aggressive or off (got {name!r}).")
    return PROFILES[name]


class _Host:
    def __init__(self, profile: Profile) -> None:
        self.tokens = float(profile.burst)
        self.updated = time.monotonic()
        self.blocked_until = 0.0
        self.failures = 0
        self.slots = threading.BoundedSemaphore(profile.in_flight)
        self.lock = threading.Lock()


class Governor:
    """Per-process pacing state for one profile. ``clock``, ``sleep`` and ``rand`` are injectable for tests."""

    def __init__(self, profile: Profile, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, rand: Callable[[], float] = random.random) -> None:
        self.profile = profile
        self._clock, self._sleep, self._rand = clock, sleep, rand
        self._hosts: dict[str, _Host] = {}
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.Lock()

    def _host(self, host: str) -> _Host:
        with self._lock:
            state = self._hosts.get(host.casefold())
            if state is None:
                state = self._hosts[host.casefold()] = _Host(self.profile)
                state.updated = self._clock()
            return state

    def _wait_for_token(self, state: _Host) -> None:
        while True:
            with state.lock:
                now = self._clock()
                state.tokens = min(float(self.profile.burst), state.tokens + (now - state.updated) * self.profile.rate)
                state.updated = now
                wait = max(state.blocked_until - now, 0.0)
                if wait == 0.0 and state.tokens >= 1.0:
                    state.tokens -= 1.0
                    return
                if wait == 0.0:
                    wait = (1.0 - state.tokens) / self.profile.rate
            self._sleep(wait)

    @contextmanager
    def paced(self, host: str) -> Iterator[None]:
        """Hold a slot for one request to ``host``: wait for a token, any backoff and the jitter."""
        state = self._host(host)
        state.slots.acquire()
        try:
            self._wait_for_token(state)
            if self.profile.jitter:
                self._sleep(self._rand() * self.profile.jitter)
            yield
        finally:
            state.slots.release()

    def observe(self, host: str, status: int, retry_after: str = "") -> float:
        """Record a response. A 429 or 503 blocks the host; anything else clears its failure count. Returns the wait set."""
        state = self._host(host)
        with state.lock:
            if status not in BACKOFF_STATUSES:
                state.failures = 0
                return 0.0
            state.failures += 1
            delay = min(self.profile.backoff_base * 2 ** (state.failures - 1), self.profile.backoff_cap)
            if retry_after.strip().isdigit():
                delay = max(delay, min(float(retry_after), self.profile.backoff_cap))
            state.blocked_until = max(state.blocked_until, self._clock() + delay)
            return delay

    @staticmethod
    def cache_key(method: str, url: str, headers: list[tuple[str, str]]) -> str:
        digest = hashlib.sha256(repr(sorted((n.casefold(), v) for n, v in headers)).encode()).hexdigest()[:16]
        return f"{method.upper()} {url} {digest}"

    def cache_get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            hit = self._cache.get(key)
            if hit is None:
                return None
            stored, value = hit
            if self._clock() - stored > self.profile.cache_ttl:
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return dict(value)

    def cache_put(self, key: str, result: dict[str, Any]) -> None:
        if len(str(result.get("body", ""))) > MAX_CACHED_BODY or result.get("status", 0) >= 400:
            return
        with self._lock:
            self._cache[key] = (self._clock(), dict(result))
            self._cache.move_to_end(key)
            while len(self._cache) > MAX_CACHE_ENTRIES:
                self._cache.popitem(last=False)


_governors: dict[str, Governor] = {}
_guard = threading.Lock()


def governor() -> Governor | None:
    """The process's governor for the current profile, or None when no profile is set."""
    profile = current_profile()
    if profile is None:
        return None
    with _guard:
        if profile.name not in _governors:
            _governors[profile.name] = Governor(profile)
        return _governors[profile.name]


def reset() -> None:
    with _guard:
        _governors.clear()


# Flags a scanner takes, by the tool that takes them. value kinds: rate, workers, timing.
_FLAGS: dict[str, dict[str, str]] = {
    "nuclei": {"-rate-limit": "rate", "-c": "workers"},
    "httpx": {"-rate-limit": "rate"},
    "subfinder": {"-rate-limit": "rate"},
    "ffuf": {"-rate": "rate", "-t": "workers"},
    "naabu": {"-rate": "rate", "-c": "workers"},
}


def tune(tool: str, args: tuple[str, ...]) -> tuple[str, ...]:
    """Lower a scanner's rate, worker and timing flags to the current profile. With no profile, ``args`` come back as given."""
    profile = current_profile()
    if profile is None:
        return args
    limits = {"rate": profile.scan_rate, "workers": profile.scan_workers}
    out = list(args)
    for index, item in enumerate(out[:-1]):
        kind = _FLAGS.get(tool, {}).get(item)
        if kind and out[index + 1].isdigit():
            out[index + 1] = str(min(int(out[index + 1]), limits[kind]))
        elif tool == "nmap" and item.startswith("-T") and item[2:].isdigit():
            out[index] = f"-T{min(int(item[2:]), profile.nmap_timing)}"
    if tool == "nmap" and out and out[-1].startswith("-T") and out[-1][2:].isdigit():
        out[-1] = f"-T{min(int(out[-1][2:]), profile.nmap_timing)}"
    return tuple(out)


def status() -> dict[str, Any]:
    profile = current_profile()
    if profile is None:
        return {"profile": "", "enabled": False}
    return {"profile": profile.name, "enabled": True, "rate_per_host": profile.rate, "burst": profile.burst,
            "in_flight_per_host": profile.in_flight, "jitter_seconds": profile.jitter,
            "backoff_seconds": [profile.backoff_base, profile.backoff_cap], "get_cache_seconds": profile.cache_ttl,
            "scanner_rate": profile.scan_rate, "scanner_workers": profile.scan_workers, "nmap_timing": profile.nmap_timing}
