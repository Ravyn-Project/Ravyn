"""Tests for the Ravyn rules on schema-v3 messages.

Run:  python -m pytest -q
"""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_samples import SCENARIOS  # noqa: E402
from rules import RuleEngine  # noqa: E402

CONFIG = ROOT / "rules" / "config.yaml"
REAL_SAMPLE = ROOT.parent / "handoff" / "ravyn_agent_messages_v3_sample.json"


def run(messages):
    engine = RuleEngine.from_config(CONFIG)
    out = []
    for msg in messages:
        out.extend(engine.process(msg))
    return out


def fired(matches):
    return {(m.rule_id, m.scope) for m in matches}


def lv(value):
    return {"high": 0, "medium": value, "low": 0, "unknown": 0}


def small_batch(files, written, read, renames, deletes, seq=1):
    """A process_batch with the same values in both scopes."""
    scope = {"file_write": lv(files), "bytes_written": lv(written),
             "distinct_files_written": lv(files), "file_read": lv(files),
             "bytes_read": lv(read), "file_rename": lv(renames),
             "file_delete": lv(deletes)}
    return {"message_type": "process_batch", "seq": seq,
            "process": {"guid": "g-small", "image": "sample.exe", "status": "running"},
            "process_stats": {"as_of": f"2026-12-03T09:30:1{seq}.000Z",
                              "window_seconds": 2, "incomplete": False,
                              "last_window": scope, "since_process_start": scope}}


# --- Behavioral rules R1-R4 -------------------------------------------------

def test_fast_ransomware_fires_all_window_rules():
    got = fired(run(SCENARIOS["ransom_fast"]))
    assert {("R1", "last_window"), ("R2", "last_window"),
            ("R3", "last_window"), ("R4", "last_window")} <= got


def test_fast_ransomware_fires_within_one_second():
    first = min(m.as_of for m in run(SCENARIOS["ransom_fast"]))
    assert first <= "2026-12-15T09:00:01.000Z"


def test_slow_ransomware_caught_only_by_cumulative_scope():
    got = fired(run(SCENARIOS["ransom_slow"]))
    assert ("R1", "since_process_start") in got
    assert ("R3", "since_process_start") in got
    assert not any(scope == "last_window" for _, scope in got)


def test_benign_copy_has_no_rename_or_replacement_match():
    # Copying looks like R1/R2 (many files, read = write), which is why the
    # Decision Engine needs combined evidence. It must not trigger R3, R4 or R4E.
    got = {rule for rule, _ in fired(run(SCENARIOS["benign_copy"]))}
    assert not got & {"R3", "R4", "R4E"}


def test_benign_zip_matches_nothing():
    assert run(SCENARIOS["benign_zip"]) == []


def test_each_rule_fires_once_not_on_every_batch():
    keys = [(m.rule_id, m.scope) for m in run(SCENARIOS["ransom_fast"])]
    assert len(keys) == len(set(keys))


def test_older_or_repeated_snapshot_is_ignored():
    msgs = SCENARIOS["ransom_fast"]
    # Deliver batch 4 again after batch 5 (a retry arriving late).
    replay = msgs[:5] + [copy.deepcopy(msgs[3])] + msgs[5:]
    assert len(run(replay)) == len(run(msgs))


def test_null_counter_means_not_evaluable_not_zero():
    msg = copy.deepcopy(SCENARIOS["ransom_fast"][3])
    msg["process_stats"]["last_window"]["distinct_files_written"]["medium"] = None
    assert ("R1", "last_window") not in fired(run([msg]))


def test_incomplete_snapshot_is_flagged_on_matches():
    msgs = copy.deepcopy(SCENARIOS["ransom_fast"])
    for m in msgs:
        m["process_stats"]["incomplete"] = True
    assert all(m.incomplete_data for m in run(msgs))


# --- R4E early file replacement (weak signal) -------------------------------

def test_r4e_catches_small_encryption_pattern_with_low_severity():
    # The numbers of seq 3 in Pair 1's sample: 5 files, read ~ written, 1 rename, 1 delete.
    matches = run([small_batch(5, 21982, 21470, 1, 1)])
    r4e = [m for m in matches if m.rule_id == "R4E"]
    assert r4e and all(m.severity == "low" for m in r4e)
    assert not {m.rule_id for m in matches} & {"R1", "R2", "R3", "R4"}


def test_r4e_needs_rename_or_delete():
    assert run([small_batch(5, 21982, 21470, 0, 0)]) == []


def test_r4e_needs_read_close_to_written():
    # Wrote much more than it read: not a read-then-rewrite pattern.
    assert run([small_batch(5, 200000, 1000, 1, 1)]) == []


def test_r4e_needs_at_least_three_files():
    assert run([small_batch(2, 16384, 16000, 1, 1)]) == []


def test_r4e_catches_slow_ransomware_long_before_r3():
    matches = run(SCENARIOS["ransom_slow"])
    first = {m.rule_id: m.as_of for m in matches if m.scope == "since_process_start"}
    assert first["R4E"] < first["R3"]


# --- Canary rule R7 ---------------------------------------------------------

def test_canary_unconfirmed_medium_confirmed_high_unknown_low():
    matches = run(SCENARIOS["canary"])
    assert [(m.evidence["confirmation"], m.severity) for m in matches] == [
        ("unconfirmed", "medium"), ("confirmed", "high"), ("confirmed", "low")]


def test_canary_repeated_alert_fires_once():
    matches = run(SCENARIOS["canary"])
    keys = [(m.evidence["canary_id"], m.process_guid, m.evidence["confirmation"])
            for m in matches]
    assert len(keys) == len(set(keys))


def test_canary_unknown_process_passes_candidates_on():
    unknown = [m for m in run(SCENARIOS["canary"]) if m.attribution == "unknown"]
    assert unknown and unknown[0].evidence["candidates"]


def test_canary_read_only_alert_is_ignored():
    matches = run(SCENARIOS["canary"])
    assert all("file_read" not in m.evidence["event_types"] for m in matches)


# --- Pair 1's real schema-v3 sample -----------------------------------------

@pytest.mark.skipif(not REAL_SAMPLE.exists(), reason="Pair 1 sample file not found")
def test_real_sample_canary_and_r4e():
    msgs = json.loads(REAL_SAMPLE.read_text(encoding="utf-8"))["messages"]
    matches = run(msgs)
    canary = [m.severity for m in matches if m.rule_id == "R7"]
    assert canary == ["medium", "high"]
    assert any(m.rule_id == "R4E" for m in matches)
    assert all(m.image.endswith("sample.exe") for m in matches)


# --- Slow ransomware: R4 since_process_start and R5 -------------------------

def slow_batch(total_files, deletes, seq=1):
    """1 file in the window, many files since the process started."""
    b = small_batch(1, 500_000, 500_000, 0, 1, seq=seq)
    since = {"file_write": lv(total_files), "bytes_written": lv(total_files * 500_000),
             "distinct_files_written": lv(total_files), "file_read": lv(total_files),
             "bytes_read": lv(total_files * 500_000), "file_rename": lv(0),
             "file_delete": lv(deletes)}
    b["process_stats"]["since_process_start"] = since
    return b


def test_r4_since_start_catches_slow_ransomware():
    got = fired(run([slow_batch(30, 30)]))
    assert ("R4", "since_process_start") in got
    assert ("R4", "last_window") not in got and "R5" not in {r for r, _ in got}


def test_r5_needs_many_replaced_files():
    assert ("R5", "since_process_start") in fired(run([slow_batch(100, 95)]))
    assert ("R5", "since_process_start") not in fired(run([slow_batch(99, 99)]))
    assert ("R5", "since_process_start") not in fired(run([slow_batch(100, 50)]))


# --- Repeats ----------------------------------------------------------------

def snapshot(seq, second, files=40):
    scope = {"file_write": lv(files), "bytes_written": lv(files * 500000),
             "distinct_files_written": lv(files), "file_read": lv(files),
             "bytes_read": lv(files * 500000), "file_rename": lv(0), "file_delete": lv(0)}
    return {"message_type": "process_batch", "seq": seq,
            "process": {"guid": "g-long", "image": "s.exe", "status": "running"},
            "process_stats": {"as_of": f"2026-12-03T09:{second // 60:02d}:{second % 60:02d}.000Z",
                              "window_seconds": 2, "incomplete": False,
                              "last_window": scope, "since_process_start": scope}}


def test_continuing_behaviour_is_reported_again():
    keys = [(m.rule_id, m.scope) for m in run([snapshot(i, i) for i in range(1, 92)])]
    assert keys.count(("R1", "last_window")) == 4          # at 1, 31, 61 and 91 s
    assert keys.count(("R1", "since_process_start")) <= 1  # never expires: once is enough


def test_canary_repeat_is_new_only_after_the_incident_window():
    def alert(sent_at):
        return {"message_type": "canary_alert", "sent_at": sent_at, "alert_id": sent_at,
                "canary_id": "c1", "confirmation": "confirmed", "attribution": "unknown",
                "process": None, "candidates": [{"guid": "a", "image": "a.exe"}],
                "events": [{"event_type": "canary_modified", "event_uid": sent_at}]}
    engine = RuleEngine.from_config(CONFIG)
    assert engine.process(alert("2026-12-03T09:00:00Z"))
    assert not engine.process(alert("2026-12-03T09:00:05Z"))
    assert engine.process(alert("2026-12-03T12:00:00Z"))
