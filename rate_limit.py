"""Exact sliding windows for admitted J1 tool calls in one gateway process."""
from collections import deque
from hashlib import sha256
from math import ceil
import os
from threading import Lock
from time import monotonic

from mcp.shared.exceptions import MCPError


RATE_LIMIT_CODE = -32006
MAX_EVENTS = 16_384


class RateLimiter:
    def __init__(self, *, read_limit=60, control_limit=3, junction_limit=6,
                 window_seconds=60, max_events=MAX_EVENTS, clock=monotonic):
        for name, value, maximum in (
            ("max_events", max_events, MAX_EVENTS), ("window_seconds", window_seconds, 86_400),
            ("read_limit", read_limit, max_events), ("control_limit", control_limit, max_events),
            ("junction_limit", junction_limit, max_events),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be an integer between 1 and {maximum}")
        self.read_limit = read_limit
        self.control_limit = control_limit
        self.junction_limit = junction_limit
        self.window = window_seconds
        self.max_events = max_events
        self.clock = clock
        self._lock = Lock()
        self._events = deque()  # (admission time, personal bucket key), oldest first
        self._personal = {}
        self._junction = deque()  # all admitted controls for the only modeled junction, J1

    @classmethod
    def from_env(cls):
        options = {}
        for name in ("read_limit", "control_limit", "junction_limit", "window_seconds"):
            variable = "MCP_RATE_" + name.upper()
            raw = os.environ.get(variable)
            if raw is not None:
                if not raw.isascii() or not raw.isdecimal() or len(raw) > 5:
                    raise ValueError(f"{variable} must be a positive integer")
                options[name] = int(raw)
        return cls(**options)

    def _expire(self, cutoff):
        while self._events and self._events[0][0] <= cutoff:
            _, key = self._events.popleft()
            bucket = self._personal[key]
            bucket.popleft()
            if not bucket:
                del self._personal[key]
        while self._junction and self._junction[0] <= cutoff:
            self._junction.popleft()

    def admit(self, issuer, subject, *, control):
        # Keep a fixed-size subject even when the signed identity is a long string.
        key = (issuer, sha256(subject.encode("utf-8", "surrogatepass")).digest(), control)
        with self._lock:
            now = self.clock()
            self._expire(now - self.window)
            bucket = self._personal.get(key)
            personal_limit = self.control_limit if control else self.read_limit
            blocked = []
            if bucket and len(bucket) >= personal_limit:
                blocked.append((bucket[0], "control_per_identity" if control else "read_per_identity"))
            if control and len(self._junction) >= self.junction_limit:
                blocked.append((self._junction[0], "control_j1"))
            if len(self._events) >= self.max_events:
                blocked.append((self._events[0][0], "limiter_capacity"))
            if blocked:
                # If multiple quotas are full, all of them must have a free slot.
                oldest, reason = max(blocked, key=lambda item: item[0])
                retry = max(1, ceil(oldest + self.window - now))
                raise MCPError(RATE_LIMIT_CODE, "Rate limit exceeded",
                               data={"reason": reason, "retryAfterSeconds": retry})

            if bucket is None:
                bucket = self._personal[key] = deque()
            bucket.append(now)
            self._events.append((now, key))
            if control:
                self._junction.append(now)
