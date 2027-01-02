"""Data models for the Ravyn rule engine.

The engine reads messages in the agreed schema version 3 format
(process_batch, process_end, canary_alert, host_batch, heartbeat)
and produces RuleMatch records. It does not make the final decision:
that is the Hybrid Decision Engine's job.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

# The seven process_stats v1 counters agreed with Pair 1.
COUNTERS = (
    "file_write",
    "bytes_written",
    "distinct_files_written",
    "file_read",
    "bytes_read",
    "file_rename",
    "file_delete",
)


def parse_time(value: str) -> datetime:
    """Parse an ISO-8601 timestamp such as 2026-12-03T09:30:11.500Z."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass
class ProcessInfo:
    guid: str
    pid: Optional[int]
    image: Optional[str]
    parent_image: Optional[str]
    status: str  # "running" or "terminated"

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ProcessInfo":
        return cls(
            guid=d.get("guid"),
            pid=d.get("pid"),
            image=d.get("image"),
            parent_image=d.get("parent_image"),
            status=d.get("status", "running"),
        )


@dataclass
class StatsScope:
    """One scope of a process_stats snapshot (last_window or since_process_start).

    Each counter maps an attribution level (high, medium, low, unknown)
    to a number, or to None when the source was not running for the
    whole scope. None is NOT the same as 0.
    """
    counters: dict[str, dict[str, Optional[int]]]

    def total(self, name: str, levels: tuple[str, ...]) -> Optional[int]:
        """Sum one counter over the given attribution levels.

        Returns None if any of those levels is None, because the rule
        cannot be evaluated on missing data.
        """
        by_level = self.counters.get(name)
        if by_level is None:
            return None
        values = [by_level.get(level) for level in levels]
        if any(v is None for v in values):
            return None
        return sum(values)


@dataclass
class ProcessStats:
    as_of: datetime
    window_seconds: float
    incomplete: bool
    capped: bool
    counted_since_agent_start: bool
    last_window: StatsScope
    since_process_start: StatsScope

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ProcessStats":
        return cls(
            as_of=parse_time(d["as_of"]),
            window_seconds=float(d["window_seconds"]),
            incomplete=bool(d.get("incomplete", False)),
            capped=bool(d.get("distinct_files_written_capped", False)),
            counted_since_agent_start=bool(d.get("counted_since_agent_start", False)),
            last_window=StatsScope(d.get("last_window", {})),
            since_process_start=StatsScope(d.get("since_process_start", {})),
        )


@dataclass
class RuleMatch:
    """Evidence produced by one rule. Not a verdict."""
    rule_id: str
    rule_version: str
    severity: str  # "low", "medium" or "high"
    scope: str  # "last_window", "since_process_start" or "canary"
    process_guid: Optional[str]
    image: Optional[str]
    attribution: str
    as_of: str
    evidence: dict[str, Any] = field(default_factory=dict)
    incomplete_data: bool = False

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()
