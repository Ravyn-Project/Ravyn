"""Generate labelled test scenarios for the whole Ravyn detection pipeline.

Each scenario is one JSON file in the Agent's sample format, holding every
message type the pipeline reads:
  - process_batch / process_end with process_stats   -> Behavioral Rules
  - Sysmon events (Event 1, 7, 11, 23, 2, 13, 3, 22, 5) -> extractor + ML model
  - canary_alert, unconfirmed then confirmed            -> Canary rule
and a "scenario" block with its label (ransom or benign) and its random
parameters, so evaluate.py can score the pipeline's decisions.

These are SYNTHETIC messages in the agreed schema-v3 shape. They test that
the pipeline behaves as designed; real accuracy must be measured on real
Agent data from the ransomware simulator and benign workloads.

Run (from the PROJECT folder):
  python generate_scenarios.py                 one random variant of each scenario
  python generate_scenarios.py --runs 10       10 random variants of each
  python generate_scenarios.py --seed 42       repeat a previous run exactly
"""
from __future__ import annotations

import argparse
import json
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "WIN-LAB01"
USER_DIR = "C:\\Users\\labuser"
WINDOW = 2.0                    # window_seconds (agreed default)
STEP = 0.5                      # a batch every 0.5 s
MAX_FILE_EVENTS_PER_STEP = 4    # Sysmon file events kept per step, to keep files small
START = datetime(2026, 12, 15, 9, 0, 0, tzinfo=timezone.utc)
COUNTERS = ("file_write", "bytes_written", "distinct_files_written",
            "file_read", "bytes_read", "file_rename", "file_delete")
DOC_EXT = [".docx", ".xlsx", ".pdf", ".jpg", ".png", ".txt", ".pptx", ".csv"]
FOLDERS = ["Documents", "Pictures", "Desktop", "Downloads", "Documents\\Projects",
           "Documents\\Finance", "Pictures\\2026", "Music"]


def iso(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def lv(value: float) -> dict:
    """A counter split by attribution level; ETW counts are 'medium'."""
    return {"high": 0, "medium": int(round(value)), "low": 0, "unknown": 0}


class Builder:
    """Builds the messages of one scenario, the way the Agent would send them."""

    def __init__(self, rng: random.Random, tag: str, image: str, parent: str):
        self.rng, self.tag = rng, tag
        self.guid = "{%08x-%04x-%04x-%04x-%012x}" % (
            rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(16),
            rng.getrandbits(16), rng.getrandbits(48))
        self.pid = rng.randint(1000, 9000)
        self.image, self.parent = image, parent
        self.messages: list[dict] = []
        self.pending_events: list[dict] = []
        self.steps: list[dict] = []
        self.total = {n: 0 for n in COUNTERS}
        self.seq = 0
        self.n_sysmon = 0
        self.n_canary = 0

    # --- Sysmon events ---------------------------------------------------

    def sysmon(self, t: float, event_id: int, event_type: str, **fields) -> None:
        self.n_sysmon += 1
        ts = iso(START + timedelta(seconds=t))
        self.pending_events.append({
            "event_uid": f"{HOST}-sysmon-{self.tag}-{self.n_sysmon:06d}",
            "timestamp": ts, "received_at": ts, "late": False,
            "source": "sysmon", "provider": "Microsoft-Windows-Sysmon",
            "raw_event_id": event_id, "event_type": event_type, "rule_name": "-",
            "pid": self.pid, "process_guid": self.guid, "image": self.image,
            "attribution": "high", "attribution_method": "sysmon_process_guid",
            "is_canary": False, "dedup_status": "unique", "duplicate_of": None,
            **fields})

    def process_create(self, t: float) -> None:
        self.sysmon(t, 1, "process_create", parent_image=self.parent,
                    command_line=f'"{self.image}"', parent_command_line=self.parent,
                    user=f"{HOST}\\labuser", integrity_level="Medium")

    def image_loads(self, t: float, dlls: list[str]) -> None:
        for i, dll in enumerate(dlls):
            self.sysmon(t + 0.01 * i, 7, "image_load",
                        image_loaded=f"C:\\Windows\\System32\\{dll}",
                        original_file_name=dll, signed=True)

    def file_create(self, t: float, path: str) -> None:
        self.sysmon(t, 11, "file_create", file_path=path)

    def file_delete(self, t: float, path: str) -> None:
        # Sysmon Event 23 is kept by the extractor even when marked duplicate of ETW.
        self.sysmon(t, 23, "file_delete_archived", file_path=path, is_executable=False,
                    archived=True, dedup_status="duplicate",
                    duplicate_of=f"{HOST}-etw-{self.tag}-{self.n_sysmon:06d}")

    # --- counters and batches --------------------------------------------

    def step(self, t: float, ops: dict) -> None:
        """Record one 0.5 s step of file activity and send its batch."""
        self.steps.append(ops)
        for n in COUNTERS:
            self.total[n] += ops.get(n, 0)
        recent = self.steps[-int(WINDOW / STEP):]
        window = {n: sum(s.get(n, 0) for s in recent) for n in COUNTERS}
        self._batch(t, window, "running")

    def end(self, t: float) -> None:
        self.sysmon(t, 5, "process_terminate")
        recent = self.steps[-int(WINDOW / STEP):]
        window = {n: sum(s.get(n, 0) for s in recent) for n in COUNTERS}
        self._batch(t, window, "terminated")

    def _batch(self, t: float, window: dict, status: str) -> None:
        self.seq += 1
        as_of = iso(START + timedelta(seconds=t))
        self.messages.append({
            "schema_version": 3,
            "message_type": "process_end" if status == "terminated" else "process_batch",
            "host_id": HOST, "agent_version": "0.4.0", "sent_at": as_of,
            "batch_id": f"{HOST}:{self.guid}:{self.seq}", "seq": self.seq,
            "reason": "process_end" if status == "terminated" else "max_delay",
            "process": {"guid": self.guid, "guid_source": "sysmon", "pid": self.pid,
                        "image": self.image, "parent_image": self.parent,
                        "process_info_source": "sysmon_event_1", "status": status},
            "events": self.pending_events,
            "process_stats": {
                "as_of": as_of, "window_seconds": WINDOW, "incomplete": False,
                "distinct_files_written_capped": False, "counted_since_agent_start": False,
                "since_process_start": {n: lv(self.total[n]) for n in COUNTERS},
                "last_window": {n: lv(window[n]) for n in COUNTERS}}})
        self.pending_events = []

    # --- canary ----------------------------------------------------------

    def canary(self, t: float, operation: str, confirm_delay: float = 0.8) -> None:
        """ETW sees the change first (unconfirmed); the Watchdog confirms it later."""
        canary_id = f"canary-{self.tag}"
        path = f"{USER_DIR}\\Documents\\!RAVYN-decoy-do-not-modify.docx"
        etw_type = {"modify": "file_write", "rename": "file_rename",
                    "delete": "file_delete", "read": "file_read"}[operation]
        stages = [("unconfirmed", etw_type, t)]
        if operation != "read":
            wd = {"modify": "canary_modified", "rename": "canary_renamed",
                  "delete": "canary_deleted"}[operation]
            stages.append(("confirmed", wd, t + confirm_delay))
        for confirmation, event_type, at in stages:
            self.n_canary += 1
            ts = iso(START + timedelta(seconds=at))
            source = "watchdog" if event_type.startswith("canary_") else "etw"
            self.messages.append({
                "schema_version": 3, "message_type": "canary_alert", "host_id": HOST,
                "agent_version": "0.4.0", "sent_at": ts,
                "alert_id": f"{HOST}:canary:{self.tag}:{self.n_canary}",
                "reason": "critical", "confirmation": confirmation,
                "canary_id": canary_id, "canary_path": path,
                "process": {"guid": self.guid, "guid_source": "sysmon", "pid": self.pid,
                            "image": self.image, "parent_image": self.parent,
                            "process_info_source": "sysmon_event_1", "status": "running"},
                "attribution": "medium", "candidates": [],
                "events": [{"event_uid": f"{HOST}-{source}-{self.tag}-c{self.n_canary}",
                            "timestamp": ts, "source": source, "event_type": event_type,
                            "pid": self.pid, "process_guid": self.guid,
                            "attribution": "medium", "file_path": path,
                            "is_canary": True, "canary_id": canary_id,
                            "canary_confirmed": confirmation == "confirmed"}]})

    def finished(self) -> list[dict]:
        return sorted(self.messages, key=lambda m: m["sent_at"])


def jitter(rng: random.Random, rate: float, spread: float = 0.3) -> int:
    mean = rate * STEP
    return max(0, round(rng.gauss(mean, mean * spread)))


def user_file(rng: random.Random) -> str:
    return f"{USER_DIR}\\{rng.choice(FOLDERS)}\\file_{rng.randint(1, 99999)}{rng.choice(DOC_EXT)}"


# ---------------------------------------------------------------------------
# Ransomware scenarios
# ---------------------------------------------------------------------------

def ransom(rng: random.Random, tag: str, name: str, rate_range, duration_range):
    """Reads each file, writes an encrypted copy, then renames or deletes the original."""
    rate = rng.uniform(*rate_range)
    size = rng.randint(20_000, 2_000_000)
    duration = rng.uniform(*duration_range)
    mode = rng.choice(["rename", "delete", "rename+delete"])
    ext = rng.choice([".locked", ".enc", ".crypt", ".ravynsim"])
    touches_canary = rng.random() < 0.6
    drops_notes = rng.random() < 0.7
    image = rng.choice([f"{USER_DIR}\\AppData\\Local\\Temp\\{rng.choice(['sample', 'svc_update', 'a1b2c3'])}.exe",
                        f"{USER_DIR}\\AppData\\Roaming\\{rng.choice(['updater', 'helper'])}.exe",
                        f"{USER_DIR}\\Downloads\\invoice_{rng.randint(100, 999)}.exe"])
    b = Builder(rng, tag, image, "C:\\Windows\\explorer.exe")

    b.process_create(0.05)
    b.image_loads(0.1, ["bcrypt.dll", "advapi32.dll", "crypt32.dll"])
    if rng.random() < 0.5:
        b.sysmon(0.2, 13, "registry_value_set",
                 registry_key=f"HKU\\S-1-5-21-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{tag}",
                 registry_value=image)
    if rng.random() < 0.4:
        b.sysmon(0.25, 22, "dns_query", query_name="c2.example.invalid",
                 query_status="9003", query_results="-")

    n_steps = max(2, int(duration / STEP))
    canary_step = rng.randint(1, n_steps - 1) if touches_canary else None
    for i in range(1, n_steps + 1):
        t = i * STEP
        files = jitter(rng, rate) if rate * STEP >= 1 else int(rng.random() < rate * STEP)
        ops = {"file_read": files, "bytes_read": files * size, "file_write": files,
               "bytes_written": int(files * size * rng.uniform(1.0, 1.05)),
               "distinct_files_written": files,
               "file_rename": files if "rename" in mode else 0,
               "file_delete": files if "delete" in mode else 0}
        for k in range(min(files, MAX_FILE_EVENTS_PER_STEP)):
            original = user_file(rng)
            b.file_create(t - STEP + 0.05 + 0.1 * k, original + ext)
            if "delete" in mode:
                b.file_delete(t - STEP + 0.07 + 0.1 * k, original)
        if drops_notes and i <= 3:
            b.file_create(t - 0.05, f"{USER_DIR}\\{rng.choice(FOLDERS)}\\README_RESTORE.txt")
        if i == canary_step:
            b.canary(t - 0.2, rng.choice(["modify", "rename", "delete"]))
        b.step(t, ops)
    b.end(n_steps * STEP + 0.3)

    return b, dict(files_per_second=round(rate, 2), avg_file_bytes=size, mode=mode,
                   duration_s=round(duration, 1), touches_canary=touches_canary,
                   ransom_notes=drops_notes, image=image.split("\\")[-1])


def ransom_fast(rng, tag):
    return ransom(rng, tag, "ransom_fast", (10, 60), (3, 8))


def ransom_moderate(rng, tag):
    """Between fast and slow: too slow for R1-R4 thresholds, enough for R4E."""
    return ransom(rng, tag, "ransom_moderate", (2, 6), (6, 15))


def ransom_slow(rng, tag):
    return ransom(rng, tag, "ransom_slow", (0.2, 1.0), (300, 900))


# ---------------------------------------------------------------------------
# Benign scenarios (several chosen to look like ransomware on purpose)
# ---------------------------------------------------------------------------

def benign(rng, tag, image, parent, dlls, duration, per_step, canary_read=False,
           file_events=None, extra=None):
    b = Builder(rng, tag, image, parent)
    b.process_create(0.05)
    b.image_loads(0.1, dlls)
    if extra:
        extra(b)
    n_steps = max(2, int(duration / STEP))
    read_step = rng.randint(1, n_steps) if canary_read else None
    for i in range(1, n_steps + 1):
        t = i * STEP
        ops = per_step(rng, t)
        if file_events:
            file_events(b, t, ops)
        if i == read_step:
            b.canary(t - 0.2, "read")
        b.step(t, ops)
    b.end(n_steps * STEP + 0.3)
    return b


def benign_copy(rng, tag):
    rate, size, duration = rng.uniform(5, 80), rng.randint(10_000, 5_000_000), rng.uniform(3, 10)
    dest = rng.choice(["E:\\Backup", "\\\\nas\\share", f"{USER_DIR}\\Documents\\Copy"])

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": f, "bytes_read": f * size, "file_write": f,
                "bytes_written": f * size, "distinct_files_written": f}

    def events(b, t, ops):
        for k in range(min(ops["distinct_files_written"], MAX_FILE_EVENTS_PER_STEP)):
            b.file_create(t - STEP + 0.05 + 0.1 * k, f"{dest}\\file_{rng.randint(1, 99999)}.docx")

    b = benign(rng, tag, "C:\\Windows\\System32\\Robocopy.exe", "C:\\Windows\\System32\\cmd.exe",
               ["kernel32.dll", "ntdll.dll"], duration, per_step, file_events=events)
    return b, dict(files_per_second=round(rate, 1), avg_file_bytes=size, duration_s=round(duration, 1))


def benign_zip(rng, tag):
    rate, size = rng.uniform(10, 100), rng.randint(10_000, 2_000_000)
    compression, duration = rng.uniform(0.2, 0.7), rng.uniform(3, 10)
    archive = f"{USER_DIR}\\Documents\\archive_{rng.randint(1, 999)}.7z"

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": f, "bytes_read": f * size, "file_write": f,
                "bytes_written": int(f * size * compression),
                "distinct_files_written": 1 if t == STEP else 0}

    def events(b, t, ops):
        if t == STEP:
            b.file_create(0.3, archive)

    b = benign(rng, tag, "C:\\Program Files\\7-Zip\\7z.exe", "C:\\Windows\\explorer.exe",
               ["7z.dll", "kernel32.dll"], duration, per_step, file_events=events)
    return b, dict(files_read_per_second=round(rate, 1), compression=round(compression, 2),
                   duration_s=round(duration, 1))


def benign_backup(rng, tag):
    """Copies files, then deletes old backup versions: a hard negative for R4."""
    rate, size, duration = rng.uniform(5, 40), rng.randint(50_000, 3_000_000), rng.uniform(4, 10)
    prune = rng.uniform(0.3, 1.0)  # share of written files whose old copy is deleted

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": f, "bytes_read": f * size, "file_write": f,
                "bytes_written": f * size, "distinct_files_written": f,
                "file_delete": int(f * prune)}

    def events(b, t, ops):
        for k in range(min(ops["distinct_files_written"], MAX_FILE_EVENTS_PER_STEP)):
            name = f"file_{rng.randint(1, 99999)}.docx"
            b.file_create(t - STEP + 0.05 + 0.1 * k, f"E:\\Backups\\2026-12-15\\{name}")
            if k < ops["file_delete"]:
                b.file_delete(t - STEP + 0.07 + 0.1 * k, f"E:\\Backups\\2026-12-08\\{name}")

    b = benign(rng, tag, "C:\\Program Files\\BackupTool\\backup.exe",
               "C:\\Windows\\System32\\services.exe", ["vssapi.dll", "kernel32.dll"],
               duration, per_step, file_events=events)
    return b, dict(files_per_second=round(rate, 1), prune_ratio=round(prune, 2),
                   duration_s=round(duration, 1))


def benign_office_save(rng, tag):
    """Safe-save: write a temp file, delete the old one, rename the temp: a hard negative for R4E."""
    saves, size = rng.randint(2, 6), rng.randint(20_000, 500_000)
    duration = saves * rng.uniform(5, 20)
    save_steps = set(rng.sample(range(1, int(duration / STEP) + 1), saves))

    def per_step(r, t):
        if round(t / STEP) in save_steps:
            return {"file_read": 1, "bytes_read": size, "file_write": 2, "bytes_written": size,
                    "distinct_files_written": 1, "file_rename": 1, "file_delete": 1}
        return {}

    def events(b, t, ops):
        if ops:
            b.file_create(t - 0.3, f"{USER_DIR}\\Documents\\~WRL{rng.randint(1000, 9999)}.tmp")

    b = benign(rng, tag, "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
               "C:\\Windows\\explorer.exe", ["mso.dll", "kernel32.dll"], duration,
               per_step, file_events=events)
    return b, dict(saves=saves, duration_s=round(duration, 1))


def benign_av_scan(rng, tag):
    """Reads very many files, writes almost nothing, and reads the canary."""
    rate, duration = rng.uniform(50, 300), rng.uniform(5, 15)

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": f, "bytes_read": f * rng.randint(10_000, 1_000_000)}

    b = benign(rng, tag, "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
               "C:\\Windows\\System32\\services.exe", ["mpengine.dll"], duration, per_step,
               canary_read=True)
    return b, dict(files_read_per_second=round(rate), duration_s=round(duration, 1))


def benign_installer_temp(rng, tag):
    """Runs from Temp (looks suspicious to the ML model) and writes many new files, no renames."""
    rate, size, duration = rng.uniform(10, 60), rng.randint(10_000, 2_000_000), rng.uniform(4, 12)
    app = rng.choice(["NotepadPlusPlus", "VLC", "Python", "Zoom"])

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": max(1, f // 5), "bytes_read": f * size // 5, "file_write": f,
                "bytes_written": f * size, "distinct_files_written": f}

    def events(b, t, ops):
        for k in range(min(ops["distinct_files_written"], MAX_FILE_EVENTS_PER_STEP)):
            b.file_create(t - STEP + 0.05 + 0.1 * k,
                          f"C:\\Program Files\\{app}\\lib\\part_{rng.randint(1, 9999)}.dll")

    def extra(b):
        b.sysmon(0.2, 13, "registry_value_set",
                 registry_key=f"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{app}",
                 registry_value=f"C:\\Program Files\\{app}\\uninstall.exe")

    b = benign(rng, tag, f"{USER_DIR}\\AppData\\Local\\Temp\\{app}_setup.exe",
               "C:\\Windows\\explorer.exe", ["msi.dll", "kernel32.dll"], duration, per_step,
               file_events=events, extra=extra)
    return b, dict(files_per_second=round(rate, 1), app=app, duration_s=round(duration, 1))


def benign_windows_update(rng, tag):
    """Writes and renames many files (staged updates): the hardest negative for R3/R4."""
    rate, size, duration = rng.uniform(5, 40), rng.randint(50_000, 5_000_000), rng.uniform(5, 15)

    def per_step(r, t):
        f = jitter(r, rate)
        return {"file_read": f, "bytes_read": f * size, "file_write": f,
                "bytes_written": f * size, "distinct_files_written": f, "file_rename": f}

    def events(b, t, ops):
        for k in range(min(ops["distinct_files_written"], MAX_FILE_EVENTS_PER_STEP)):
            b.file_create(t - STEP + 0.05 + 0.1 * k,
                          f"C:\\Windows\\WinSxS\\Temp\\PendingRenames\\{rng.randint(1, 99999)}.dll")

    b = benign(rng, tag, "C:\\Windows\\WinSxS\\amd64_microsoft-windows-servicingstack\\TiWorker.exe",
               "C:\\Windows\\System32\\svchost.exe", ["wcp.dll", "kernel32.dll"], duration,
               per_step, file_events=events)
    return b, dict(files_per_second=round(rate, 1), duration_s=round(duration, 1))


SCENARIOS = {
    "ransom": [ransom_fast, ransom_moderate, ransom_slow],
    "benign": [benign_copy, benign_zip, benign_backup, benign_office_save,
               benign_av_scan, benign_installer_temp, benign_windows_update],
}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=1, help="random variants of each scenario")
    ap.add_argument("--seed", type=int, help="repeat a previous random run")
    ap.add_argument("--out", default="scenarios", help="output folder")
    args = ap.parse_args()

    out = Path(__file__).resolve().parent / args.out
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    seed = args.seed if args.seed is not None else random.randrange(1_000_000)
    rng = random.Random(seed)
    print(f"seed {seed}  (run again with --seed {seed} to get the same scenarios)\n")

    for run in range(1, args.runs + 1):
        for label, makers in SCENARIOS.items():
            for make in makers:
                name = make.__name__
                tag = f"{name}-{run}"
                b, params = make(rng, tag)
                data = {"schema_version": 3,
                        "scenario": {"name": name, "label": label, "run": run, "seed": seed,
                                     "process_guid": b.guid, "image": b.image,
                                     "start": iso(START), "params": params},
                        "messages": b.finished()}
                fname = f"{name}_{run}.json"
                (out / fname).write_text(json.dumps(data, indent=1), encoding="utf-8")
                shown = ", ".join(f"{k}={v}" for k, v in params.items())
                print(f"{args.out}/{fname:<32} {label:<6} {len(data['messages']):>5} msgs  {shown}")


if __name__ == "__main__":
    main()
