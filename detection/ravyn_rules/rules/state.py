"""Per-process state kept between batches.

Agreed handling:
- Keep only the snapshot with the latest as_of (higher seq if equal).
  Snapshots are full totals, so they are never added together.
- Keep an ended process's context for a grace period (60 s to start).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional


@dataclass
class ProcessState:
    latest_as_of: Optional[datetime] = None
    latest_seq: int = -1
    ended_at: Optional[datetime] = None
    # rule key -> number of consecutive snapshots where the condition held
    streaks: dict[str, int] = field(default_factory=dict)


class StateStore:
    def __init__(self, grace_seconds: float):
        self.grace = timedelta(seconds=grace_seconds)
        self.processes: dict[str, ProcessState] = {}

    def is_newer(self, guid: str, as_of: datetime, seq: int) -> bool:
        """True if this snapshot is newer than the one we already hold."""
        st = self.processes.setdefault(guid, ProcessState())
        if st.latest_as_of is None:
            return True
        if as_of > st.latest_as_of:
            return True
        return as_of == st.latest_as_of and seq > st.latest_seq

    def accept(self, guid: str, as_of: datetime, seq: int) -> None:
        st = self.processes.setdefault(guid, ProcessState())
        st.latest_as_of, st.latest_seq = as_of, seq

    def update_streak(self, guid: str, key: str, condition: bool) -> int:
        """Count consecutive snapshots where a rule's condition held."""
        st = self.processes.setdefault(guid, ProcessState())
        st.streaks[key] = st.streaks.get(key, 0) + 1 if condition else 0
        return st.streaks[key]

    def mark_ended(self, guid: str, when: datetime) -> None:
        self.processes.setdefault(guid, ProcessState()).ended_at = when

    def accepts_rule_updates(self, guid: str, now: datetime) -> bool:
        """After the grace period, a late event no longer updates rule state."""
        st = self.processes.get(guid)
        if st is None or st.ended_at is None:
            return True
        return now - st.ended_at <= self.grace
