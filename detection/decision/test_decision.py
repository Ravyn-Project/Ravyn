"""Tests for the Hybrid Decision Engine.

Run (from the PROJECT folder):  python -m pytest -q decision
"""
from pathlib import Path

import pytest

from decision import DecisionEngine

CONFIG = Path(__file__).resolve().parent / "config.yaml"
G = "guid-1"


@pytest.fixture
def engine():
    return DecisionEngine.from_config(CONFIG)


def rule(rule_id, scope="last_window", t="09:30:10", guid=G, severity="medium"):
    return {"rule_id": rule_id, "scope": scope, "severity": severity,
            "process_guid": guid, "image": "x.exe", "attribution": "high+medium",
            "as_of": f"2026-12-03T{t}.000Z", "evidence": {}}


def canary(confirmation, t="09:30:10", guid=G, attribution="medium", candidates=None):
    return {"rule_id": "R7", "scope": "canary", "severity": "high",
            "process_guid": guid, "image": "x.exe", "attribution": attribution,
            "as_of": f"2026-12-03T{t}.000Z",
            "evidence": {"confirmation": confirmation, "canary_id": "c1",
                         "alert_id": f"a-{confirmation}-{t}", "candidates": candidates or []}}


def ml(prob, uid, t="09:30:10", guid=G):
    return {"event_uid": uid, "process_guid": guid, "raw_event_id": 11,
            "timestamp": f"2026-12-03T{t}.000Z", "probability": prob}


def states(decisions):
    return [d.state for d in decisions]


def test_single_medium_rule_stays_normal(engine):
    assert engine.add_rule_match(rule("R1")) == []


def test_two_medium_rules_become_suspicious_not_high(engine):
    engine.add_rule_match(rule("R1"))
    d = engine.add_rule_match(rule("R2"))
    assert states(d) == ["Suspicious"]


def test_high_score_from_rules_only_without_r4_stays_suspicious(engine):
    out = []
    for r in ("R1", "R2", "R3"):
        out += engine.add_rule_match(rule(r))
    out += engine.add_rule_match(rule("R1", scope="since_process_start"))
    assert states(out) == ["Suspicious"]  # score 80, but one source and no R4


def test_strong_rules_with_r4_reach_high_risk(engine):
    out = []
    for r in ("R1", "R2", "R4"):
        out += engine.add_rule_match(rule(r))
    assert states(out)[-1] == "High Risk"
    assert "rules-only" in out[-1].reason


def test_confirmed_canary_is_high_risk_at_once(engine):
    d = engine.add_rule_match(canary("confirmed"))
    assert states(d) == ["High Risk"]
    assert "fast path" in d[0].reason


def test_unconfirmed_canary_is_suspicious(engine):
    assert states(engine.add_rule_match(canary("unconfirmed"))) == ["Suspicious"]


def test_two_sources_reach_high_risk(engine):
    engine.add_rule_match(rule("R4"))                      # 40, rules
    d = engine.add_ml_scores([ml(0.9, "e1")])              # +15, ml -> 55
    d += engine.add_rule_match(rule("R4E"))                # +10 -> 65, two sources
    assert states(d)[-1] == "High Risk"
    assert d[-1].sources == ["ml", "rules"]


def test_ml_below_threshold_adds_nothing(engine):
    assert engine.add_ml_scores([ml(0.1, "e1"), ml(0.2, "e2")]) == []
    assert G not in engine.processes


def test_ml_many_events_upgrade_points(engine):
    engine.add_ml_scores([ml(0.9, "e1"), ml(0.9, "e2")])
    engine.add_ml_scores([ml(0.9, "e3")])
    assert engine.processes[G].evidence["ML"].points == engine.points["ML_many"]


def test_last_window_evidence_expires(engine):
    engine.add_rule_match(rule("R1", t="09:30:00"))
    # 2 minutes later: the old R1 no longer counts, so R2 alone stays Normal.
    assert engine.add_rule_match(rule("R2", t="09:32:00")) == []


def test_cumulative_and_canary_evidence_do_not_expire(engine):
    engine.add_rule_match(rule("R3", scope="since_process_start", t="09:30:00"))
    d = engine.add_rule_match(rule("R1", scope="since_process_start", t="09:40:00"))
    assert states(d) == ["Suspicious"]


def test_state_is_reported_only_when_it_goes_up(engine):
    engine.add_rule_match(rule("R1"))
    assert states(engine.add_rule_match(rule("R2"))) == ["Suspicious"]
    assert engine.add_rule_match(rule("R3")) == []  # still Suspicious: no new decision


# --- Unknown canary process: candidates ------------------------------------

def unknown(confirmation, candidates, t="09:30:10"):
    return canary(confirmation, t=t, guid=None, attribution="unknown", candidates=candidates)


def canary_points(engine, guid):
    return sum(e.points for e in engine.processes[guid].evidence.values() if e.source == "canary")


def test_several_quiet_candidates_get_small_points(engine):
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"},
                                                {"guid": "b", "image": "b.exe"}]))
    assert canary_points(engine, "a") == canary_points(engine, "b") == engine.points["R7_unknown"]
    assert engine.processes["a"].state == engine.processes["b"].state == "Normal"


def test_only_candidate_gets_single_points(engine):
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"}]))
    assert canary_points(engine, "a") == engine.points["R7_single_confirmed"]


def test_only_candidate_writing_files_stands_out(engine):
    engine.add_rule_match(rule("R4E", guid="a"))                     # a is writing files
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"},
                                                {"guid": "b", "image": "b.exe"}]))
    assert canary_points(engine, "a") == engine.points["R7_single_confirmed"]
    assert canary_points(engine, "b") == engine.points["R7_unknown"]


def test_candidate_is_reranked_when_its_evidence_arrives_later(engine):
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"},
                                                {"guid": "b", "image": "b.exe"}],
                                  t="09:30:10"))
    assert canary_points(engine, "a") == engine.points["R7_unknown"]
    d = engine.add_rule_match(rule("R4E", guid="a", t="09:30:11"))  # now a stands out
    d += engine.add_rule_match(rule("R3", guid="a", t="09:30:12"))
    assert canary_points(engine, "a") == engine.points["R7_single_confirmed"]
    assert engine.processes["a"].state == "High Risk"                # 10 + 20 + 35, two sources


def test_protected_candidate_gets_no_canary_points(engine):
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"},
                                                {"guid": "e", "image": "C:\\Windows\\explorer.exe"}]))
    assert "e" not in engine.processes
    assert canary_points(engine, "a") == engine.points["R7_single_confirmed"]  # only eligible one


def test_protected_process_is_flagged_in_decisions(engine):
    out = []
    img = {"image": "C:\\Windows\\System32\\svchost.exe"}
    for r in ("R1", "R2", "R4"):
        out += engine.add_rule_match(rule(r, guid="s") | img)
    out += engine.add_ml_scores([ml(0.9, "e1", guid="s")])   # second source
    assert out[-1].state == "High Risk" and out[-1].protected


def test_trusted_location_needs_a_second_source(engine):
    out = []
    img = {"image": "C:\\Windows\\WinSxS\\amd64_servicing\\TiWorker.exe"}
    for r in ("R1", "R2", "R3", "R4"):
        out += engine.add_rule_match(rule(r, guid="w") | img)
    assert states(out) == ["Suspicious"]                     # 100 points, rules only
    out += engine.add_rule_match(canary("confirmed", guid="w") | img)
    assert out[-1].state == "High Risk"


def test_untrusted_location_keeps_rules_only_fast_path(engine):
    out = []
    img = {"image": "C:\\Users\\labuser\\AppData\\Local\\Temp\\sample.exe"}
    for r in ("R1", "R2", "R4"):
        out += engine.add_rule_match(rule(r, guid="u") | img)
    assert out[-1].state == "High Risk"


def test_r5_slow_ransomware_reaches_high_risk_with_r4(engine):
    out = []
    for r in ("R4", "R5"):
        out += engine.add_rule_match(rule(r, scope="since_process_start", severity="high"))
    assert out[-1].state == "High Risk"


def test_no_candidates_raises_host_level_alert(engine):
    d = engine.add_rule_match(unknown("confirmed", []))
    assert states(d) == ["Suspicious"] and d[0].host_level


def test_pending_canary_expires(engine):
    engine.add_rule_match(unknown("confirmed", [{"guid": "a", "image": "a.exe"},
                                                {"guid": "b", "image": "b.exe"}],
                                  t="09:30:10"))
    engine.tick("2026-12-03T09:32:00.000Z")                           # 110 s later
    engine.add_rule_match(rule("R4E", guid="a", t="09:32:01"))
    assert canary_points(engine, "a") == engine.points["R7_unknown"]  # no re-rank


# --- Automatic de-escalation ------------------------------------------------

def test_quiet_suspicious_returns_to_normal(engine):
    engine.add_rule_match(rule("R1", t="09:30:00"))
    engine.add_rule_match(rule("R2", t="09:30:00"))
    assert engine.tick("2026-12-03T09:32:00.000Z") == []             # 2 min: still Suspicious
    d = engine.tick("2026-12-03T09:35:01.000Z")                       # > 5 min quiet
    assert [(x.previous_state, x.state) for x in d] == [("Suspicious", "Normal")]


def test_suspicious_with_lasting_evidence_does_not_return(engine):
    engine.add_rule_match(rule("R3", scope="since_process_start", t="09:30:00"))
    engine.add_rule_match(rule("R4E", scope="since_process_start", t="09:30:00"))
    assert engine.tick("2026-12-03T09:40:00.000Z") == []             # score stays 30


def test_high_risk_never_returns_on_its_own(engine):
    engine.add_rule_match(canary("confirmed", t="09:30:00"))
    assert engine.tick("2026-12-03T10:30:00.000Z") == []
    assert engine.processes[G].state == "High Risk"


def test_process_can_rise_again_after_returning_to_normal(engine):
    engine.add_rule_match(rule("R1", t="09:30:00"))
    engine.add_rule_match(rule("R2", t="09:30:00"))
    engine.tick("2026-12-03T09:36:00.000Z")
    engine.add_rule_match(rule("R1", t="09:40:00"))
    d = engine.add_rule_match(rule("R2", t="09:40:00"))
    assert states(d) == ["Suspicious"]


def test_confirmed_canary_replaces_unconfirmed_not_added(engine):
    engine.add_rule_match(canary("unconfirmed", t="09:30:10"))
    engine.add_rule_match(canary("confirmed", t="09:30:11"))
    assert canary_points(engine, G) == engine.points["R7_confirmed"]   # 60, not 35 + 60


def test_two_different_canaries_both_count(engine):
    engine.add_rule_match(canary("confirmed", t="09:30:10"))
    second = canary("confirmed", t="09:30:12")
    second["evidence"]["canary_id"] = "c2"
    engine.add_rule_match(second)
    assert canary_points(engine, G) == 2 * engine.points["R7_confirmed"]


# --- Trusted and protected programs are matched by full path ---------------

def strong_rules(engine, image, guid="p"):
    out = []
    for r in ("R1", "R2", "R4"):
        out += engine.add_rule_match(rule(r, guid=guid) | {"image": image})
    return out


@pytest.mark.parametrize("image", [
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\Windows\\Temp\\evil.exe",
])
def test_unlisted_program_under_windows_is_not_trusted(engine, image):
    assert strong_rules(engine, image)[-1].state == "High Risk"


def test_fake_system_name_is_not_protected(engine):
    img = "C:\\Users\\x\\AppData\\Local\\Temp\\svchost.exe"
    engine.add_rule_match(unknown("confirmed", [{"guid": "f", "image": img}]))
    assert canary_points(engine, "f") == engine.points["R7_single_confirmed"]
    assert not strong_rules(engine, img, guid="f")[-1].protected


def test_installed_program_still_needs_a_second_source(engine):
    out = strong_rules(engine, "C:\\Program Files\\BackupTool\\backup.exe")
    assert out[-1].state == "Suspicious"
