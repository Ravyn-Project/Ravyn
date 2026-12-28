"""Rule engine: routes each message to the right rules.

Usage:
    engine = RuleEngine.from_config("rules/config.yaml")
    matches = engine.process(message_dict)
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .behavioral import ALL_RULES
from .canary import check_canary
from .models import ProcessInfo, ProcessStats, RuleMatch, parse_time
from .state import StateStore


class RuleEngine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.version = cfg["rule_version"]
        self.levels = tuple(cfg["counted_levels"])
        self.needed = int(cfg["consecutive_snapshots"])
        self.state = StateStore(cfg["process_grace_seconds"])
        self.canary_seen: dict = {}  # (canary_id, process guid, confirmed) -> time
        self.repeat = float(cfg["repeat_seconds"])
        self.reported: dict = {}  # (process guid, rule key) -> as_of of last match

    @classmethod
    def from_config(cls, path: str | Path) -> "RuleEngine":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))

    def process(self, msg: dict[str, Any]) -> list[RuleMatch]:
        kind = msg.get("message_type")
        if kind == "canary_alert":
            return check_canary(msg, self.cfg, self.version, self.canary_seen)
        if kind in ("process_batch", "process_end"):
            return self._process_stats(msg, ended=(kind == "process_end"))
        # host_batch and heartbeat carry no per-process counters for these rules.
        return []

    def _process_stats(self, msg: dict[str, Any], ended: bool) -> list[RuleMatch]:
        proc = ProcessInfo.from_dict(msg["process"])
        raw_stats = msg.get("process_stats")
        if raw_stats is None:
            return []
        stats = ProcessStats.from_dict(raw_stats)
        seq = int(msg.get("seq", 0))

        if not self.state.accepts_rule_updates(proc.guid, stats.as_of):
            return []  # past the grace period after process end
        if not self.state.is_newer(proc.guid, stats.as_of, seq):
            return []  # older or repeated snapshot: keep the one we have
        self.state.accept(proc.guid, stats.as_of, seq)
        if ended or proc.status == "terminated":
            self.state.mark_ended(proc.guid, stats.as_of)

        matches: list[RuleMatch] = []
        for rule in ALL_RULES:
            for cand in rule(stats, self.cfg, self.levels):
                key = f"{cand.rule_id}:{cand.scope}"
                streak = self.state.update_streak(proc.guid, key, cand.condition)
                # Fire on the snapshot where the streak reaches the target. A
                # last_window condition that stays true is reported again every
                # repeat_seconds, so its evidence does not expire while the
                # behaviour continues. since_process_start evidence never expires.
                due = streak == self.needed
                if cand.condition and streak > self.needed and cand.scope == "last_window":
                    last = self.reported.get((proc.guid, key))
                    due = last is not None and (stats.as_of - last).total_seconds() >= self.repeat
                if cand.condition and due:
                    self.reported[(proc.guid, key)] = stats.as_of
                    matches.append(RuleMatch(
                        rule_id=cand.rule_id,
                        rule_version=self.version,
                        severity=cand.severity,
                        scope=cand.scope,
                        process_guid=proc.guid,
                        image=proc.image,
                        attribution="+".join(self.levels),
                        as_of=raw_stats["as_of"],
                        evidence=cand.evidence,
                        # incomplete: values may be too low. A match is still
                        # valid; a non-match cannot be trusted.
                        incomplete_data=stats.incomplete,
                    ))
        return matches
