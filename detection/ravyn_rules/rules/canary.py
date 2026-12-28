"""Fast Rule R7 on canary_alert messages (schema version 3).

The Agent sends a canary alert in two stages:
  1. unconfirmed: ETW saw a process write, rename or delete the canary.
  2. confirmed:   the Watchdog checked the file and its hash changed.
Each stage produces one match per canary and process; repeats within
same_incident_seconds are ignored, later ones are a new incident.
"""
from __future__ import annotations

from typing import Any

from .models import RuleMatch, parse_time


def check_canary(msg: dict[str, Any], cfg: dict, version: str, seen: dict) -> list[RuleMatch]:
    events = msg.get("events", [])
    event_types = {ev.get("event_type") for ev in events}

    # Ignore alerts made only of reads (canary reads are still under study).
    ignored = set(cfg["canary"]["ignore_event_types"])
    if not event_types or event_types <= ignored:
        return []

    process = msg.get("process") or {}
    guid = process.get("guid")
    attribution = msg.get("attribution", "unknown")
    confirmed = msg.get("confirmation") == "confirmed"

    # One match per canary, process and stage within the incident window.
    key = (msg.get("canary_id"), guid, confirmed)
    now = parse_time(msg["sent_at"])
    last = seen.get(key)
    if last is not None and (now - last).total_seconds() <= cfg["canary"]["same_incident_seconds"]:
        return []
    seen[key] = now

    known = attribution in ("high", "medium")
    if not known:
        severity = "low"
    elif confirmed:
        severity = "high"
    else:
        severity = "medium"

    return [RuleMatch(
        rule_id="R7",
        rule_version=version,
        severity=severity,
        scope="canary",
        process_guid=guid,
        image=process.get("image"),
        attribution=attribution,
        as_of=msg.get("sent_at"),
        evidence={
            "alert_id": msg.get("alert_id"),
            "canary_id": msg.get("canary_id"),
            "canary_path": msg.get("canary_path"),
            "confirmation": msg.get("confirmation"),
            "event_types": sorted(t for t in event_types if t),
            "event_uids": [ev.get("event_uid") for ev in events],
            # When the process is unknown, the Decision Engine checks these.
            "candidates": [] if known else msg.get("candidates", []),
        },
    )]
