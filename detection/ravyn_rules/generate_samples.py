"""Generate synthetic schema-v3 messages for testing the rules.

These are NOT real telemetry. They have the agreed shape so the rules
can be built and tested before the Agent and the server exist. Replace
them with real files from the Agent's local-copy setting as soon as
Pair 1 can produce them.

Every run draws new random values (rates, file sizes, durations,
bursts, canary operations), so the rules are tried on different data
each time.

Run:
  python generate_samples.py              new random samples -> samples/
  python generate_samples.py --runs 5     5 random variants of each scenario
  python generate_samples.py --seed 42    the same random values again
  python generate_samples.py --fixed      the fixed set used by the tests
"""
from __future__ import annotations

import argparse
import json
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

WINDOW = 2.0  # window_seconds (agreed default)
STEP = 0.5    # a batch every 0.5 s
STEPS_PER_WINDOW = int(WINDOW / STEP)
START = datetime(2026, 12, 15, 9, 0, 0, tzinfo=timezone.utc)

COUNTERS = ("file_write", "bytes_written", "distinct_files_written",
            "file_read", "bytes_read", "file_rename", "file_delete")


def iso(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def by_level(value: float) -> dict:
    """Put a counter value under 'medium' (ETW events matched to a process)."""
    return {"high": 0, "medium": int(round(value)), "low": 0, "unknown": 0}


def batch(guid: str, image: str, seq: int, as_of: datetime,
          since_start: dict, last_window: dict, status: str = "running") -> dict:
    """One process_batch message in the schema version 3 shape."""
    return {
        "schema_version": 3,
        "message_type": "process_end" if status == "terminated" else "process_batch",
        "host_id": "WIN-LAB01",
        "batch_id": f"WIN-LAB01:{guid}:{seq}",
        "seq": seq,
        "sent_at": iso(as_of),
        "reason": "process_end" if status == "terminated" else "max_delay",
        "process": {"guid": guid, "pid": 4520, "image": image,
                    "parent_image": "C:\\Windows\\explorer.exe",
                    "process_info_source": "sysmon_event_1", "status": status},
        "events": [],  # the ML model reads these; the rules do not
        "process_stats": {
            "as_of": iso(as_of),
            "window_seconds": WINDOW,
            "incomplete": False,
            "distinct_files_written_capped": False,
            "counted_since_agent_start": False,
            "since_process_start": {n: by_level(since_start.get(n, 0)) for n in COUNTERS},
            "last_window": {n: by_level(last_window.get(n, 0)) for n in COUNTERS},
        },
    }


def canary_msg(n: int, confirmation: str, event_type: str, attribution: str,
               guid, image, candidates=None, canary_id: str = "canary-budget") -> dict:
    """One canary_alert in the shape of Pair 1's schema version 3 sample."""
    path = f"C:\\Users\\Test\\Documents\\!RAVYN-decoy-{canary_id}.docx"
    t = iso(START + timedelta(seconds=n))
    process = None if guid is None else {
        "guid": guid, "pid": 4520, "image": image,
        "parent_image": "C:\\Windows\\explorer.exe",
        "process_info_source": "sysmon_event_1", "status": "running"}
    source = "watchdog" if event_type.startswith("canary_") else "etw"
    return {
        "schema_version": 3, "message_type": "canary_alert", "host_id": "WIN-LAB01",
        "agent_version": "0.4.0", "sent_at": t, "alert_id": f"WIN-LAB01:canary:{n}",
        "reason": "critical", "confirmation": confirmation,
        "canary_id": canary_id, "canary_path": path,
        "process": process, "attribution": attribution,
        "candidates": candidates or [],
        "events": [{"event_uid": f"WIN-LAB01-{source}-{n:06d}", "timestamp": t,
                    "source": source, "event_type": event_type,
                    "process_guid": guid, "attribution": attribution,
                    "file_path": path, "is_canary": True, "canary_id": canary_id,
                    "canary_confirmed": confirmation == "confirmed"}],
    }


# ---------------------------------------------------------------------------
# Fixed scenarios: steady rates, same values every run. Used by the tests.
# ---------------------------------------------------------------------------

def steady_batches(guid: str, image: str, per_second: dict, duration: float) -> list[dict]:
    msgs, seq, t = [], 0, STEP
    while t <= duration + 1e-9:
        seq += 1
        since = {n: per_second.get(n, 0) * t for n in COUNTERS}
        window = {n: per_second.get(n, 0) * min(t, WINDOW) for n in COUNTERS}
        msgs.append(batch(guid, image, seq, START + timedelta(seconds=t), since, window))
        t += STEP
    return msgs


SCENARIOS = {
    "ransom_fast": steady_batches(
        "guid-ransom-fast", "C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe",
        {"file_read": 25, "bytes_read": 25 * 80_000, "file_write": 25,
         "bytes_written": 25 * 80_000, "distinct_files_written": 25, "file_rename": 25},
        duration=4),
    "ransom_slow": steady_batches(
        "guid-ransom-slow", "C:\\Users\\Test\\AppData\\Roaming\\updater.exe",
        {"file_read": 0.5, "bytes_read": 0.5 * 80_000, "file_write": 0.5,
         "bytes_written": 0.5 * 80_000, "distinct_files_written": 0.5, "file_rename": 0.5},
        duration=900),
    "benign_copy": steady_batches(
        "guid-copy", "C:\\Windows\\System32\\Robocopy.exe",
        {"file_read": 30, "bytes_read": 30 * 80_000, "file_write": 30,
         "bytes_written": 30 * 80_000, "distinct_files_written": 30},
        duration=4),
    "benign_zip": steady_batches(
        "guid-zip", "C:\\Program Files\\7-Zip\\7z.exe",
        {"file_read": 40, "bytes_read": 40 * 80_000, "file_write": 40,
         "bytes_written": 1_500_000, "distinct_files_written": 0.5},
        duration=4),
    # Canary alerts in the Agent's real shape: an unconfirmed ETW alert, then
    # the Watchdog's confirmed one, a repeat, an unknown process, and a read.
    "canary": [
        canary_msg(1, "unconfirmed", "file_write", "medium",
                   "guid-ransom-fast", "C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe"),
        canary_msg(2, "confirmed", "canary_modified", "medium",
                   "guid-ransom-fast", "C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe"),
        canary_msg(3, "confirmed", "canary_modified", "medium",
                   "guid-ransom-fast", "C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe"),
        canary_msg(4, "confirmed", "canary_renamed", "unknown", None, None,
                   candidates=[{"guid": "guid-ransom-slow",
                                "image": "C:\\Users\\Test\\AppData\\Roaming\\updater.exe"}],
                   canary_id="canary-pictures"),
        canary_msg(5, "unconfirmed", "file_read", "high",
                   "guid-av", "C:\\Program Files\\Antivirus\\scan.exe",
                   canary_id="canary-notes"),
    ],
}


# ---------------------------------------------------------------------------
# Random scenarios: new values every run.
# ---------------------------------------------------------------------------

def simulate(rng: random.Random, guid: str, image: str, duration: float,
             step_activity) -> list[dict]:
    """Build batches from per-step activity, the way the Agent counts.

    step_activity(rng, t) returns the operations done in one 0.5 s step.
    since_process_start = running total; last_window = sum of the last
    2 s of steps. The last message is a process_end.
    """
    msgs, steps, total = [], [], {n: 0 for n in COUNTERS}
    n_steps = max(1, int(duration / STEP))
    for i in range(1, n_steps + 1):
        t = i * STEP
        ops = step_activity(rng, t)
        steps.append(ops)
        for n in COUNTERS:
            total[n] += ops.get(n, 0)
        recent = steps[-STEPS_PER_WINDOW:]
        window = {n: sum(s.get(n, 0) for s in recent) for n in COUNTERS}
        status = "terminated" if i == n_steps else "running"
        msgs.append(batch(guid, image, i, START + timedelta(seconds=t),
                          dict(total), window, status))
    return msgs


def jitter(rng: random.Random, rate_per_second: float, spread: float = 0.3) -> int:
    """Operations in one 0.5 s step, around the given rate, never negative."""
    mean = rate_per_second * STEP
    return max(0, round(rng.gauss(mean, mean * spread)))


def random_ransom_fast(rng: random.Random, tag: str):
    rate = rng.uniform(8, 60)                   # files per second
    size = rng.randint(20_000, 2_000_000)       # average file size in bytes
    mode = rng.choice(["rename", "delete", "rename+delete"])
    duration = rng.uniform(3, 8)

    def step(r, t):
        files = jitter(r, rate)
        return {"file_read": files, "bytes_read": files * size,
                "file_write": files, "bytes_written": int(files * size * r.uniform(1.0, 1.05)),
                "distinct_files_written": files,
                "file_rename": files if "rename" in mode else 0,
                "file_delete": files if "delete" in mode else 0}

    params = dict(files_per_second=round(rate, 1), avg_file_bytes=size,
                  mode=mode, duration_s=round(duration, 1))
    return simulate(rng, f"guid-ransom-fast-{tag}",
                    "C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe",
                    duration, step), params


def random_ransom_slow(rng: random.Random, tag: str):
    rate = rng.uniform(0.2, 1.0)
    size = rng.randint(20_000, 2_000_000)
    duration = rng.uniform(300, 1200)

    def step(r, t):
        files = 1 if r.random() < rate * STEP else 0
        return {"file_read": files, "bytes_read": files * size,
                "file_write": files, "bytes_written": files * size,
                "distinct_files_written": files, "file_rename": files}

    params = dict(files_per_second=round(rate, 2), avg_file_bytes=size,
                  duration_s=round(duration))
    return simulate(rng, f"guid-ransom-slow-{tag}",
                    "C:\\Users\\Test\\AppData\\Roaming\\updater.exe",
                    duration, step), params


def random_benign_copy(rng: random.Random, tag: str):
    rate = rng.uniform(5, 80)
    size = rng.randint(10_000, 5_000_000)
    duration = rng.uniform(3, 10)

    def step(r, t):
        files = jitter(r, rate)
        return {"file_read": files, "bytes_read": files * size,
                "file_write": files, "bytes_written": files * size,
                "distinct_files_written": files}

    params = dict(files_per_second=round(rate, 1), avg_file_bytes=size,
                  duration_s=round(duration, 1))
    return simulate(rng, f"guid-copy-{tag}", "C:\\Windows\\System32\\Robocopy.exe",
                    duration, step), params


def random_benign_zip(rng: random.Random, tag: str):
    rate = rng.uniform(10, 100)                 # files read per second
    size = rng.randint(10_000, 2_000_000)
    compression = rng.uniform(0.2, 0.7)         # archive size / input size
    duration = rng.uniform(3, 10)

    def step(r, t):
        files = jitter(r, rate)
        return {"file_read": files, "bytes_read": files * size,
                "file_write": files, "bytes_written": int(files * size * compression),
                # everything goes into one archive: one distinct file, counted once
                "distinct_files_written": 1 if t == STEP else 0}

    params = dict(files_read_per_second=round(rate, 1), avg_file_bytes=size,
                  compression=round(compression, 2), duration_s=round(duration, 1))
    return simulate(rng, f"guid-zip-{tag}", "C:\\Program Files\\7-Zip\\7z.exe",
                    duration, step), params


def random_canary(rng: random.Random, tag: str):
    culprits = [
        ("C:\\Users\\Test\\AppData\\Local\\Temp\\sample.exe", f"guid-ransom-fast-{tag}"),
        ("C:\\Program Files\\Antivirus\\scan.exe", f"guid-av-{tag}"),
        ("C:\\Windows\\explorer.exe", f"guid-explorer-{tag}"),
    ]
    msgs, shown = [], []
    for i in range(rng.randint(1, 4)):
        image, guid = rng.choice(culprits)
        canary_id = rng.choice(["canary-budget", "canary-pictures", "canary-passwords"])
        attribution = rng.choice(["high", "medium", "unknown"])
        known = attribution != "unknown"
        etw_type = rng.choice(["file_write", "file_rename", "file_delete", "file_read"])
        # ETW sees the operation first (unconfirmed) ...
        msgs.append(canary_msg(2 * i + 1, "unconfirmed", etw_type, attribution,
                               guid if known else None, image if known else None,
                               candidates=None if known else [{"guid": guid, "image": image}],
                               canary_id=canary_id))
        shown.append(f"{etw_type}/{attribution}/unconfirmed")
        # ... then, unless it was only a read, the Watchdog confirms the change.
        if etw_type != "file_read" and rng.random() < 0.8:
            wd_type = {"file_write": "canary_modified", "file_rename": "canary_renamed",
                       "file_delete": "canary_deleted"}[etw_type]
            msgs.append(canary_msg(2 * i + 2, "confirmed", wd_type, attribution,
                                   guid if known else None, image if known else None,
                                   candidates=None if known else [{"guid": guid, "image": image}],
                                   canary_id=canary_id))
            shown.append(f"{wd_type}/{attribution}/confirmed")
    return msgs, dict(alerts=shown)


RANDOM_SCENARIOS = {
    "ransom_fast": random_ransom_fast,
    "ransom_slow": random_ransom_slow,
    "benign_copy": random_benign_copy,
    "benign_zip": random_benign_zip,
    "canary": random_canary,
}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=1, help="random variants per scenario")
    ap.add_argument("--seed", type=int, help="repeat a previous random run")
    ap.add_argument("--fixed", action="store_true", help="write the fixed test set")
    args = ap.parse_args()

    out = Path(__file__).parent / "samples"
    shutil.rmtree(out, ignore_errors=True)  # remove the previous run's samples
    out.mkdir()

    if args.fixed:
        for name, msgs in SCENARIOS.items():
            (out / f"{name}.json").write_text(json.dumps(msgs, indent=2), encoding="utf-8")
            print(f"samples/{name}.json  ({len(msgs)} messages, fixed)")
        return

    seed = args.seed if args.seed is not None else random.randrange(1_000_000)
    rng = random.Random(seed)
    print(f"seed {seed}  (run again with --seed {seed} to get the same samples)\n")
    for run in range(1, args.runs + 1):
        for name, make in RANDOM_SCENARIOS.items():
            msgs, params = make(rng, str(run))
            fname = f"{name}_{run}.json"
            (out / fname).write_text(json.dumps(msgs, indent=2), encoding="utf-8")
            shown = ", ".join(f"{k}={v}" for k, v in params.items())
            print(f"samples/{fname:<22} {len(msgs):>5} messages   {shown}")


if __name__ == "__main__":
    main()
