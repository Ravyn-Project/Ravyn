"""Ravyn Hybrid Decision Engine.

Combines three sources of evidence per process into one state:
  - rules:  RuleMatch records from the rule engine (R1-R4, R4E)
  - canary: RuleMatch records from the canary Fast Rule (R7)
  - ml:     per-event probabilities from the extractor's Scorer

Each signal adds points to the process's risk score. The score and the
sources behind it decide the state: Normal, Suspicious or High Risk.

Ravyn runs without an analyst, so:
  - A canary alert with an unknown process is kept for a while and its
    candidates are re-ranked whenever new evidence arrives: the only
    candidate, or the only one actively writing files, gets more points.
  - Protected system processes never get canary points as candidates and
    are flagged so that containment never acts on them automatically.
  - A canary change with no candidate at all raises a host-level alert.
  - A Suspicious process returns to Normal on its own after a quiet
    period. High Risk never returns on its own.

A decision record is produced whenever a state changes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

import yaml

NORMAL, SUSPICIOUS, HIGH_RISK = "Normal", "Suspicious", "High Risk"
LEVEL = {NORMAL: 0, SUSPICIOUS: 1, HIGH_RISK: 2}
HOST = "host"  # pseudo process for host-level alerts


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def exe_name(image: Optional[str]) -> str:
    return (image or "").replace("/", "\\").split("\\")[-1].lower()


@dataclass
class Evidence:
    key: str            # unique per process, e.g. "R1:last_window", "R7:confirmed", "ML"
    source: str         # "rules", "canary" or "ml"
    points: int
    seen_at: datetime
    expires: bool       # True for last_window rules and ML
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProcessRisk:
    guid: str
    image: Optional[str] = None
    state: str = NORMAL
    evidence: dict[str, Evidence] = field(default_factory=dict)
    ml_hits: set = field(default_factory=set)   # event_uids at or above the ML threshold
    fast_path: bool = False
    last_seen: Optional[datetime] = None
    last_evidence_at: Optional[datetime] = None


@dataclass
class PendingCanary:
    """A canary alert whose process is unknown, kept to re-rank its candidates."""
    alert_id: str
    confirmed: bool
    candidates: list[dict[str, Any]]
    seen_at: datetime
    detail: dict[str, Any]


@dataclass
class Decision:
    process_guid: str
    image: Optional[str]
    state: str
    previous_state: str
    score: int
    sources: list[str]
    reason: str
    evidence: list[dict[str, Any]]
    decided_at: str
    policy_version: str
    protected: bool = False     # never contain automatically
    host_level: bool = False    # no process identified: alert on the host

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class DecisionEngine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.points = cfg["points"]
        self.version = cfg["policy_version"]
        self.expiry = timedelta(seconds=cfg["expiry_seconds"])
        self.ml_threshold = float(cfg["ml"]["threshold"])
        self.ml_many = int(cfg["ml"]["many_events"])
        cc = cfg["canary_candidates"]
        self.pending_for = timedelta(seconds=cc["pending_seconds"])
        self.protected = {p.lower() for p in cc["protected_processes"]}
        self.quiet = timedelta(seconds=cfg["de_escalation"]["suspicious_quiet_seconds"])
        self.processes: dict[str, ProcessRisk] = {}
        self.pending: list[PendingCanary] = []

    @classmethod
    def from_config(cls, path: str | Path) -> "DecisionEngine":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f))

    # ------------------------------------------------------------------ input

    def add_rule_match(self, m: Any) -> list[Decision]:
        """A RuleMatch (object or dict) from the rule engine."""
        m = m if isinstance(m, dict) else m.to_dict()
        when = parse_time(m["as_of"])

        if m["rule_id"] == "R7":
            return self._add_canary(m, when)

        guid = m.get("process_guid")
        if not guid:
            return []
        proc = self._proc(guid, m.get("image"))
        self._put(proc, Evidence(
            key=f"{m['rule_id']}:{m['scope']}", source="rules",
            points=self.points[m["rule_id"]], seen_at=when,
            expires=(m["scope"] == "last_window"),
            detail={"rule_id": m["rule_id"], "scope": m["scope"],
                    "severity": m["severity"], "evidence": m.get("evidence", {})}))
        # New rules evidence can change which pending canary candidate stands out.
        return self._rerank_pending(guid, when) + self._evaluate(proc, when)

    def add_ml_scores(self, scored: list[dict[str, Any]]) -> list[Decision]:
        """Rows from Scorer.score(): event_uid, process_guid, timestamp, probability."""
        touched: dict[str, datetime] = {}
        for row in scored:
            guid = row.get("process_guid")
            if not guid or row["probability"] < self.ml_threshold:
                continue
            proc = self._proc(guid, None)
            when = parse_time(row["timestamp"])
            proc.ml_hits.add(row["event_uid"])
            hits = len(proc.ml_hits)
            old = proc.evidence.get("ML")
            self._put(proc, Evidence(
                key="ML", source="ml",
                points=self.points["ML_many"] if hits >= self.ml_many else self.points["ML_one"],
                seen_at=when, expires=True,
                detail={"events_at_or_above_threshold": hits, "threshold": self.ml_threshold,
                        "max_probability": max(row["probability"],
                                               old.detail["max_probability"] if old else 0.0)}))
            touched[guid] = max(when, touched.get(guid, when))
        decisions = []
        for guid, when in touched.items():
            decisions += self._evaluate(self.processes[guid], when)
        return decisions

    def tick(self, now: str | datetime) -> list[Decision]:
        """Call on every incoming message (heartbeats included).

        Drops expired pending canary alerts and returns quiet Suspicious
        processes to Normal.
        """
        now = parse_time(now) if isinstance(now, str) else now
        self.pending = [p for p in self.pending if now - p.seen_at <= self.pending_for]
        decisions = []
        for proc in self.processes.values():
            if proc.state != SUSPICIOUS or proc.last_evidence_at is None:
                continue
            if now - proc.last_evidence_at < self.quiet:
                continue
            active = self._active(proc, now)
            score = sum(e.points for e in active)
            if score < self.cfg["thresholds"]["suspicious"]:
                decisions.append(self._change(
                    proc, NORMAL, score, active, now,
                    f"no new evidence for {int(self.quiet.total_seconds())} s"))
        return decisions

    # ----------------------------------------------------------------- canary

    def _add_canary(self, m: dict[str, Any], when: datetime) -> list[Decision]:
        ev = m.get("evidence", {})
        confirmed = ev.get("confirmation") == "confirmed"
        stage = "confirmed" if confirmed else "unconfirmed"
        known = m.get("attribution") in ("high", "medium") and m.get("process_guid")
        detail = {"canary_id": ev.get("canary_id"), "canary_path": ev.get("canary_path"),
                  "confirmation": ev.get("confirmation"), "alert_id": ev.get("alert_id")}

        if known:
            proc = self._proc(m["process_guid"], m.get("image"))
            self._put(proc, Evidence(
                key=f"R7:{ev.get('canary_id')}", source="canary",
                points=self.points[f"R7_{stage}"], seen_at=when, expires=False,
                detail=detail))
            if confirmed and self.cfg["fast_path"]["canary_confirmed"]:
                proc.fast_path = True
            return self._evaluate(proc, when)

        candidates = ev.get("candidates", [])
        if not candidates:
            # No process at all: raise the host itself.
            host = self._proc(HOST, "unknown process (host-level alert)")
            self._put(host, Evidence(
                key=f"R7:host:{ev.get('canary_id')}", source="canary",
                points=self.points["R7_host_level"], seen_at=when, expires=False,
                detail=detail))
            return self._evaluate(host, when)

        pending = PendingCanary(alert_id=ev.get("alert_id"), confirmed=confirmed,
                                candidates=candidates, seen_at=when, detail=detail)
        self.pending.append(pending)
        return self._apply_pending(pending, when)

    def _rerank_pending(self, guid: str, when: datetime) -> list[Decision]:
        decisions = []
        for p in self.pending:
            if when - p.seen_at <= self.pending_for and any(c.get("guid") == guid for c in p.candidates):
                decisions += self._apply_pending(p, when)
        return decisions

    def _apply_pending(self, p: PendingCanary, now: datetime) -> list[Decision]:
        """Give each candidate canary points according to how much it stands out."""
        eligible = [c for c in p.candidates
                    if c.get("guid") and exe_name(c.get("image")) not in self.protected]
        if len(eligible) == 1:
            standout = eligible[0]["guid"]
            why = "only candidate"
        else:
            writers = [c for c in eligible if self._is_writing(c["guid"], now)]
            standout = writers[0]["guid"] if len(writers) == 1 else None
            why = "only candidate writing files" if standout else None

        stage = "confirmed" if p.confirmed else "unconfirmed"
        decisions = []
        for c in eligible:
            proc = self._proc(c["guid"], c.get("image"))
            single = c["guid"] == standout
            self._put(proc, Evidence(
                key=f"R7:candidate:{p.detail['canary_id']}", source="canary",
                points=self.points[f"R7_single_{stage}"] if single else self.points["R7_unknown"],
                seen_at=p.seen_at, expires=False,
                detail=p.detail | {"as_candidate": True,
                                   "standout": why if single else None,
                                   "candidates": len(p.candidates)}))
            decisions += self._evaluate(proc, now)
        return decisions

    def _is_writing(self, guid: str, now: datetime) -> bool:
        proc = self.processes.get(guid)
        return bool(proc) and any(e.source == "rules" for e in self._active(proc, now))

    # -------------------------------------------------------------- decision

    def _trusted_location(self, image: Optional[str]) -> bool:
        """Signed system and installed programs cannot use the rules-only fast path."""
        if not self.cfg["fast_path"].get("untrusted_location_only"):
            return False
        path = (image or "").replace("/", "\\").lower()
        return any(path.startswith(p) for p in self.cfg["fast_path"]["trusted_locations"])

    def _proc(self, guid: str, image: Optional[str]) -> ProcessRisk:
        proc = self.processes.setdefault(guid, ProcessRisk(guid=guid))
        if image and not proc.image:
            proc.image = image
        return proc

    @staticmethod
    def _put(proc: ProcessRisk, ev: Evidence) -> None:
        old = proc.evidence.get(ev.key)
        # Keep the strongest version of the same evidence (e.g. ML one -> many).
        if old is None or ev.points > old.points or (
                ev.points == old.points and ev.seen_at > old.seen_at):
            proc.evidence[ev.key] = ev
            proc.last_evidence_at = max(ev.seen_at, proc.last_evidence_at or ev.seen_at)

    def _active(self, proc: ProcessRisk, now: datetime) -> list[Evidence]:
        return [e for e in proc.evidence.values()
                if not e.expires or now - e.seen_at <= self.expiry]

    def _evaluate(self, proc: ProcessRisk, now: datetime) -> list[Decision]:
        proc.last_seen = max(now, proc.last_seen or now)
        active = self._active(proc, proc.last_seen)
        score = sum(e.points for e in active)
        sources = sorted({e.source for e in active})
        th = self.cfg["thresholds"]
        fp = self.cfg["fast_path"]

        state, reason = NORMAL, "score below the suspicious threshold"
        if score >= th["suspicious"]:
            state, reason = SUSPICIOUS, "score at or above the suspicious threshold"
        if proc.fast_path:
            state, reason = HIGH_RISK, "canary confirmed (fast path)"
        elif score >= th["high_risk"]:
            rules_ids = {e.detail.get("rule_id") for e in active if e.source == "rules"}
            rules_score = sum(e.points for e in active if e.source == "rules")
            if len(sources) >= 2:
                state, reason = HIGH_RISK, "high score from two or more sources"
            elif (sources == ["rules"] and rules_score >= fp["rules_only_min_score"]
                  and not self._trusted_location(proc.image)
                  and set(fp["rules_only_requires"]) <= rules_ids):
                state, reason = HIGH_RISK, "strong rules-only evidence (fast path)"
            elif sources == ["rules"] and self._trusted_location(proc.image):
                reason = "rules only, from a trusted location; a second source is needed"
            else:
                reason = "high score from one source only; a second source is needed"
        if proc.guid == HOST and state == HIGH_RISK:
            state = SUSPICIOUS  # without a process there is nothing to contain

        if LEVEL[state] <= LEVEL[proc.state]:
            return []  # going down only happens through tick()
        return [self._change(proc, state, score, active, now, reason)]

    def _change(self, proc: ProcessRisk, state: str, score: int,
                active: list[Evidence], now: datetime, reason: str) -> Decision:
        previous, proc.state = proc.state, state
        return Decision(
            process_guid=proc.guid, image=proc.image, state=state,
            previous_state=previous, score=score,
            sources=sorted({e.source for e in active}), reason=reason,
            evidence=[{"key": e.key, "source": e.source, "points": e.points,
                       "seen_at": e.seen_at.isoformat(), **e.detail}
                      for e in sorted(active, key=lambda e: e.seen_at)],
            decided_at=now.isoformat(), policy_version=self.version,
            protected=exe_name(proc.image) in self.protected,
            host_level=proc.guid == HOST)
