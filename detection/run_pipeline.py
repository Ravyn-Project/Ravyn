"""Run Agent messages through the whole term 1 detection pipeline.

    message -> rule engine (R1-R4, R4E, R7)  \
                                               -> Hybrid Decision Engine -> decisions
    message -> extractor + ML model          /

Works on any JSON file of schema-v3 messages: a list, one message, or
the Agent's sample format {"messages": [...]}.

Run (from the PROJECT folder):
  python run_pipeline.py handoff/ravyn_agent_messages_v3_sample.json
  python run_pipeline.py ravyn_rules/samples/
  python run_pipeline.py ravyn_rules/samples/ --verbose
"""
from __future__ import annotations

import json
import sys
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


def load(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "messages" in data:
        return data["messages"]
    return data if isinstance(data, list) else [data]


def main(target: str, verbose: bool) -> None:
    decision_engine = DecisionEngine.from_config(DECISION_CONFIG)
    model_path = (DECISION_CONFIG.parent / decision_engine.cfg["ml"]["model"]).resolve()
    scorer = Scorer(str(model_path))  # load the model once

    root = Path(target)
    files = sorted(root.glob("*.json")) if root.is_dir() else [root]
    for f in files:
        # Fresh state for each file: each file is one scenario.
        rules = RuleEngine.from_config(RULES_CONFIG)
        reader = BatchReader()
        decisions = DecisionEngine.from_config(DECISION_CONFIG)
        print(f"\n=== {f.name} ===")
        found = False
        for msg in load(f):
            out = []
            now = msg.get("sent_at") or (msg.get("process_stats") or {}).get("as_of")
            if now:
                out += decisions.tick(now)  # pending alerts expire, quiet Suspicious -> Normal
            for match in rules.process(msg):
                if verbose:
                    print(f"    rule  {match.rule_id} [{match.scope}] {match.severity}")
                out += decisions.add_rule_match(match)
            rows, _report = reader.read(msg)
            scored = scorer.score(rows)
            if verbose:
                for s in scored:
                    print(f"    ml    Event {s['raw_event_id']} p={s['probability']:.3f}")
            out += decisions.add_ml_scores(scored)
            for d in out:
                found = True
                flags = "".join([" [protected]" if d.protected else "",
                                 " [host-level]" if d.host_level else ""])
                print(f"  {d.previous_state} -> {d.state}  score={d.score}  "
                      f"sources={'+'.join(d.sources) or '-'}  {d.image or d.process_guid}{flags}")
                print(f"      reason: {d.reason}")
                for e in d.evidence:
                    print(f"      + {e['points']:>2}  {e['key']}")
        if not found:
            print("  all processes stayed Normal")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(args[0] if args else "ravyn_rules/samples", "--verbose" in sys.argv)
