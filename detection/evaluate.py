"""Evaluate the whole detection pipeline on labelled scenarios.

Runs every scenario from generate_scenarios.py through the rule engine, the
extractor + ML model and the Hybrid Decision Engine, then reports the term 1
metrics: detection recall, false positive rate, detection latency and files
modified before the alert.

A scenario counts as detected when its main process reaches High Risk.
Suspicious is reported separately: it raises an alert but no response.

Run (from the PROJECT folder):
  python evaluate.py                    all files in scenarios/
  python evaluate.py scenarios/ --details
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "ravyn_rules"))
sys.path.insert(0, str(ROOT / "handoff" / "extractor"))

from decision import DecisionEngine  # noqa: E402
from reader import BatchReader  # noqa: E402
from rules import RuleEngine  # noqa: E402
from scorer import Scorer  # noqa: E402

RULES_CONFIG = ROOT / "ravyn_rules" / "rules" / "config.yaml"
DECISION_CONFIG = ROOT / "decision" / "config.yaml"


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def files_written(stats: dict) -> int:
    counter = stats["since_process_start"]["distinct_files_written"]
    return sum(v for v in counter.values() if v)


def run_scenario(path: Path, scorer: Scorer) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    sc = data["scenario"]
    guid, start = sc["process_guid"], parse_time(sc["start"])

    rules = RuleEngine.from_config(RULES_CONFIG)
    reader = BatchReader()
    decisions = DecisionEngine.from_config(DECISION_CONFIG)
    first = {}            # state -> (time, files written by then)
    files_now = 0
    reader_skips = 0
    for msg in data["messages"]:
        if msg.get("process_stats") and (msg.get("process") or {}).get("guid") == guid:
            files_now = files_written(msg["process_stats"])
        out = []
        now = msg.get("sent_at") or (msg.get("process_stats") or {}).get("as_of")
        if now:
            out += decisions.tick(now)
        for match in rules.process(msg):
            out += decisions.add_rule_match(match)
        rows, report = reader.read(msg)
        reader_skips += len(report.get("skipped_unknown_event_id") or [])
        out += decisions.add_ml_scores(scorer.score(rows))
        for d in out:
            if d.process_guid == guid and d.state not in first and d.state != "Normal":
                first[d.state] = (parse_time(d.decided_at), files_now, d.score, d.sources, d.reason)

    high = first.get("High Risk")
    susp = first.get("Suspicious")
    return {"file": path.name, "name": sc["name"], "label": sc["label"],
            "params": sc["params"],
            "high_risk": high is not None, "suspicious": susp is not None or high is not None,
            "latency_s": (high[0] - start).total_seconds() if high else None,
            "files_before_alert": high[1] if high else None,
            "score": high[2] if high else (susp[2] if susp else 0),
            "sources": (high or susp or (None, None, None, []))[3],
            "reason": (high or susp or (None, None, None, None, "stayed Normal"))[4],
            "reader_skips": reader_skips}


def main(target: str, details: bool) -> None:
    cfg = DecisionEngine.from_config(DECISION_CONFIG).cfg
    scorer = Scorer(str((DECISION_CONFIG.parent / cfg["ml"]["model"]).resolve()))
    root = Path(target)
    files = sorted(root.glob("*.json")) if root.is_dir() else [root]
    results = [run_scenario(f, scorer) for f in files]
    if not results:
        print(f"no scenario files in {target}; run generate_scenarios.py first")
        return

    print(f"{'scenario':<32} {'label':<7} {'result':<11} {'latency':>8} {'files':>6} {'score':>6}  sources")
    for r in results:
        result = "High Risk" if r["high_risk"] else ("Suspicious" if r["suspicious"] else "Normal")
        ok = (r["label"] == "ransom") == r["high_risk"]
        lat = f"{r['latency_s']:.1f}s" if r["latency_s"] is not None else "-"
        files = r["files_before_alert"] if r["files_before_alert"] is not None else "-"
        print(f"{r['file']:<32} {r['label']:<7} {result:<11} {lat:>8} {files:>6} {r['score']:>6}  "
              f"{'+'.join(r['sources'] or []) or '-'}  {'' if ok else '<-- WRONG'}")
        if details:
            print(f"      reason: {r['reason']}")
            print(f"      params: {r['params']}")

    ransom = [r for r in results if r["label"] == "ransom"]
    benign = [r for r in results if r["label"] == "benign"]
    tp = sum(r["high_risk"] for r in ransom)
    fn = len(ransom) - tp
    fp = sum(r["high_risk"] for r in benign)
    tn = len(benign) - fp
    susp_benign = sum(r["suspicious"] and not r["high_risk"] for r in benign)
    lat = [r["latency_s"] for r in ransom if r["latency_s"] is not None]
    files = [r["files_before_alert"] for r in ransom if r["files_before_alert"] is not None]

    print("\n================ SUMMARY (synthetic scenarios) ================")
    print(f"                    predicted High Risk   predicted not")
    print(f"  actual ransom     TP = {tp:<16} FN = {fn}")
    print(f"  actual benign     FP = {fp:<16} TN = {tn}")
    print()
    print(f"  Detection recall         {tp}/{len(ransom)} = {tp / len(ransom):.0%}" if ransom else "  no ransom scenarios")
    print(f"  False positive rate      {fp}/{len(benign)} = {fp / len(benign):.0%}" if benign else "  no benign scenarios")
    print(f"  Benign left Suspicious   {susp_benign}/{len(benign)}  (alert only, no response)")
    if lat:
        print(f"  Detection latency        median {statistics.median(lat):.1f}s, max {max(lat):.1f}s")
        print(f"  Files before alert       median {statistics.median(files):.0f}, max {max(files)}")

    by_name = defaultdict(lambda: [0, 0])
    for r in results:
        by_name[r["name"]][0] += ((r["label"] == "ransom") == r["high_risk"])
        by_name[r["name"]][1] += 1
    print("\n  Correct by scenario:")
    for name, (ok, n) in sorted(by_name.items()):
        print(f"    {name:<26} {ok}/{n}")

    skips = sum(r["reader_skips"] for r in results)
    if skips:
        print(f"\n  WARNING: the extractor skipped {skips} events or messages; "
              f"the ML model may not have seen all Sysmon events.")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(args[0] if args else "scenarios", "--details" in sys.argv)
