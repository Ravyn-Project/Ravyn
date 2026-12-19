"""Replay JSON message files through the rule engine and print the matches.

Each file holds one message or a list of messages (schema version 3).
Works the same on synthetic samples and on real files saved by the Agent.

Run:  python replay.py samples/
      python replay.py samples/ransom_fast.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from rules import RuleEngine

CONFIG = Path(__file__).parent / "rules" / "config.yaml"


def load(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "messages" in data:
        return data["messages"]  # the Agent's sample file: {"messages": [...]}
    return data if isinstance(data, list) else [data]


def main(target: str) -> None:
    root = Path(target)
    files = sorted(root.glob("*.json")) if root.is_dir() else [root]
    for f in files:
        engine = RuleEngine.from_config(CONFIG)  # fresh state per scenario
        print(f"\n=== {f.name} ===")
        found = False
        for msg in load(f):
            for m in engine.process(msg):
                found = True
                ev = ", ".join(f"{k}={round(v, 2) if isinstance(v, float) else v}"
                               for k, v in m.evidence.items() if v not in (None, []))
                print(f"  {m.rule_id} [{m.scope}] severity={m.severity} "
                      f"at {m.as_of}  {m.image or 'unknown process'}\n      {ev}")
        if not found:
            print("  no rule matched")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "samples")
