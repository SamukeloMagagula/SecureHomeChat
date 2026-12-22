"""Structured audit log and anomaly watch for the hub.

The hub already cannot read messages — all it sees is envelope metadata.
This module captures that metadata in a rotated JSONL file and runs a
background watcher that flags obvious abuse (burst rates, repeated bad
handshakes, device ids that hop IPs) to stderr and to any subscribed
operator connection.

The audit file is written under `~/.securechat-hub/audit/YYYY-MM-DD.jsonl`
with mode 0o600 and the directory 0o700. The hub operator is assumed to
be the only one with shell access to the Pi.

Event schema (one JSON object per line):
    { "ts": <float>, "event": <str>, "peer": "<ip>:<port>",
      "device_id": "<16 hex>"?, "size": <int>?, "error": <str>? }
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Deque, Dict, Optional, Set, Tuple


logger = logging.getLogger("securechat.audit")


# Seconds in each window.
_WINDOW_SECONDS = 60.0
# Rate thresholds per source IP.
RATE_WARN_PER_MIN = 240       # 4/sec sustained
RATE_KICK_PER_MIN = 1200      # 20/sec sustained
PAIR_FAIL_WARN_PER_MIN = 5
HELLO_FAIL_WARN_PER_MIN = 3
IP_CHURN_WARN = 3             # distinct IPs for one device id in the window
# Keep the deque large enough that the kick threshold is reachable, plus
# headroom. Without this, maxlen silently caps observed rate below the
# threshold and the cooldown never fires.
_WINDOW = RATE_KICK_PER_MIN + 64


def _default_log_dir() -> Path:
    env = os.environ.get("SECURECHAT_HUB_HOME")
    base = Path(env) if env else Path.home() / ".securechat-hub"
    return base / "audit"


@dataclass
class _WindowCounter:
    """Append-only deque of event timestamps, trimmed to _WINDOW_SECONDS."""

    events: Deque[float] = field(default_factory=lambda: deque(maxlen=_WINDOW))

    def tick(self, now: float) -> int:
        cutoff = now - _WINDOW_SECONDS
        while self.events and self.events[0] < cutoff:
            self.events.popleft()
        self.events.append(now)
        return len(self.events)


class AuditLogger:
    """Writes one JSONL event per call and feeds the anomaly watcher."""

    def __init__(self, log_dir: Optional[Path] = None) -> None:
        self.log_dir = Path(log_dir) if log_dir else _default_log_dir()
        self.log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.log_dir, 0o700)
        except OSError:
            pass
        self._current_day: Optional[str] = None
        self._fh = None  # type: ignore[assignment]
        # Rolling counters, keyed by source IP.
        self._all_rate: Dict[str, _WindowCounter] = defaultdict(_WindowCounter)
        self._hello_fail: Dict[str, _WindowCounter] = defaultdict(_WindowCounter)
        self._pair_fail: Dict[str, _WindowCounter] = defaultdict(_WindowCounter)
        # device_id -> set of IPs seen in the window, with expiry timestamps.
        self._device_ips: Dict[str, Dict[str, float]] = defaultdict(dict)
        # Source IPs currently in a cooldown; value is the expiry timestamp.
        self._cooldown: Dict[str, float] = {}
        # Subscribed operator sinks: callables that take a dict.
        self._subscribers: Set[object] = set()

    # --- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass

    def _rotate(self, now: float) -> None:
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        if day == self._current_day and self._fh is not None:
            return
        self.close()
        path = self.log_dir / f"{day}.jsonl"
        # 0o600 — operator-only. Open in append so a hub restart keeps
        # the same day's log contiguous.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._fh = os.fdopen(fd, "a", encoding="utf-8")
        self._current_day = day

    # --- public API --------------------------------------------------------

    def is_cooled_down(self, peer_ip: str) -> bool:
        exp = self._cooldown.get(peer_ip)
        if exp is None:
            return False
        if exp < time.time():
            self._cooldown.pop(peer_ip, None)
            return False
        return True

    def record(
        self,
        event: str,
        *,
        peer: Optional[Tuple[str, int]] = None,
        device_id: Optional[str] = None,
        size: Optional[int] = None,
        error: Optional[str] = None,
        extra: Optional[Dict[str, object]] = None,
    ) -> None:
        now = time.time()
        self._rotate(now)
        row: Dict[str, object] = {"ts": round(now, 3), "event": event}
        if peer is not None:
            row["peer"] = f"{peer[0]}:{peer[1]}"
        if device_id is not None:
            row["device_id"] = device_id
        if size is not None:
            row["size"] = size
        if error is not None:
            row["error"] = error
        if extra:
            row.update(extra)

        line = json.dumps(row, separators=(",", ":"))
        if self._fh is not None:
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except OSError as err:
                logger.error("audit write failed: %s", err)

        self._fanout(row)
        self._watch(event, peer, device_id, now)

    def subscribe(self, sink: object) -> None:
        """Register an operator callable(dict) -> None for live alerts."""
        self._subscribers.add(sink)

    def unsubscribe(self, sink: object) -> None:
        self._subscribers.discard(sink)

    # --- internals ---------------------------------------------------------

    def _fanout(self, row: Dict[str, object]) -> None:
        dead = []
        for sink in list(self._subscribers):
            try:
                sink(row)  # type: ignore[misc]
            except Exception:
                dead.append(sink)
        for d in dead:
            self._subscribers.discard(d)

    def _alert(self, severity: str, message: str, **context: object) -> None:
        row = {
            "ts": round(time.time(), 3),
            "event": "alert",
            "severity": severity,
            "message": message,
        }
        row.update(context)
        print(f"[securechat-hub][{severity}] {message} {context}", file=sys.stderr)
        if self._fh is not None:
            try:
                self._fh.write(json.dumps(row, separators=(",", ":")) + "\n")
                self._fh.flush()
            except OSError:
                pass
        self._fanout(row)

    def _watch(
        self,
        event: str,
        peer: Optional[Tuple[str, int]],
        device_id: Optional[str],
        now: float,
    ) -> None:
        if peer is None:
            return
        ip = peer[0]

        rate = self._all_rate[ip].tick(now)
        if rate >= RATE_KICK_PER_MIN:
            self._cooldown[ip] = now + 300
            self._alert("kick", "envelope flood", peer_ip=ip, per_min=rate)
        elif rate == RATE_WARN_PER_MIN:
            self._alert("warn", "high envelope rate", peer_ip=ip, per_min=rate)

        if event == "hello_fail":
            n = self._hello_fail[ip].tick(now)
            if n >= HELLO_FAIL_WARN_PER_MIN:
                self._cooldown[ip] = now + 60
                self._alert("warn", "repeated hello failures", peer_ip=ip, count=n)
        elif event == "pair_fail":
            n = self._pair_fail[ip].tick(now)
            if n >= PAIR_FAIL_WARN_PER_MIN:
                self._cooldown[ip] = now + 300
                self._alert("warn", "pair-code brute force", peer_ip=ip, count=n)

        if device_id is not None and event in {
            "hello_ok",
            "relay",
            "prekey_message",
            "publish_prekeys",
            "fetch_prekeys",
        }:
            seen = self._device_ips[device_id]
            seen[ip] = now + _WINDOW_SECONDS
            # Expire stale entries.
            for stale_ip, exp in list(seen.items()):
                if exp < now:
                    del seen[stale_ip]
            if len(seen) >= IP_CHURN_WARN:
                self._alert(
                    "warn",
                    "device id used from multiple IPs",
                    device_id=device_id,
                    ips=list(seen.keys()),
                )
