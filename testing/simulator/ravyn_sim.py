#!/usr/bin/env python3
"""Ravyn safe ransomware simulator (Pair 3, doc 16.3).

Produces the file activity of ransomware (read, write, rename, delete) on dummy
files that this program generated itself. It is a detection test tool.

It does NOT encrypt anything: file content is replaced by random bytes, which
look the same as encrypted data to Sysmon/ETW. The dummy files are restored by
generating them again from their seed, so there is no key.

Safety limits (fixed in the code, not settings):
  - Works only in TARGET, and only if the marker file matches the inventory.
  - Changes a file only if it is in the inventory AND its SHA-256 still equals
    the dummy file we generated. Anything else is skipped and logged.
  - The only other files touched are the test canaries listed in canaries.json,
    which must also be inside TARGET.
  - Links and junctions are refused. Limits on files, rate and duration.
  - No network, no persistence, no change to Defender, Sysmon or the Agent.
"""
import argparse, hashlib, json, os, random, shutil, subprocess, sys, threading, time, uuid
from datetime import datetime, timezone

VERSION = "0.1"
WINDOWS = os.name == "nt"
ROOT = r"C:\Workload" if WINDOWS else "/tmp/ravyn_workload"
TARGET = os.path.join(ROOT, "SimTarget")
BASE = os.path.join(ROOT, "RavynSim")
MARKER = os.path.join(TARGET, "RAVYN_SIM_TARGET.marker")
INVENTORY = os.path.join(BASE, "inventory.json")
CANARIES = os.path.join(BASE, "canaries.json")
SCENARIOS = os.path.join(BASE, "scenarios.json")
RUNS = os.path.join(BASE, "runs")
ACTIVITY = os.path.join(BASE, "lab_activity.jsonl")
STOP = os.path.join(BASE, "STOP")

NOTE_NAME = "RAVYN_SIM_NOTE.txt"
NOTE_TEXT = ("RAVYN LAB TEST - harmless note written by the Ravyn simulator.\r\n"
             "Only generated dummy files were changed. No payment, no contact, no key.\r\n"
             "Run 'restore' to bring the dummy files back.\r\n")
EXTENSIONS = (".locked", ".enc")
TYPES = (".docx", ".xlsx", ".pdf", ".jpg", ".txt")
FOLDERS = ("Documents", "Documents/Reports", "Finance", "Finance/2026",
           "Pictures", "Projects", "Projects/Lab", "Shared")
PATTERNS = ("new_file", "rename", "both", "in_place")
LOCATIONS = ("temp", "roaming", "downloads")
MAX_FILES, MAX_RATE, MAX_SECONDS, MAX_WORKERS = 1000, 100, 20 * 60, 8
MAX_FILE_BYTES = 5 * 1024 * 1024
CHUNK = 64 * 1024
IDLE_SECONDS = 90      # Canary Manager restores a canary after 60 s without activity


class SimError(Exception):
    pass


def utc(ts=None):
    d = datetime.now(timezone.utc) if ts is None else datetime.fromtimestamp(ts, timezone.utc)
    return d.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def log_activity(action, start, **extra):
    """Setup and restore also write many files; Pair 2 must not count them as a run."""
    os.makedirs(BASE, exist_ok=True)
    row = {"action": action, "pid": os.getpid(), "start": utc(start), "end": utc(), **extra}
    with open(ACTIVITY, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


# ---------- safety checks ----------

def same(a, b):
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def safe_path(rel):
    """Absolute path of rel inside TARGET. Refuses '..', other drives, links, junctions."""
    full = os.path.normpath(os.path.join(TARGET, *rel.replace("\\", "/").split("/")))
    prefix = os.path.normcase(TARGET) + os.sep
    if not os.path.normcase(full).startswith(prefix) or ":" in os.path.splitdrive(full)[1]:
        raise SimError(f"outside the test folder: {rel}")
    if not same(os.path.realpath(full), full):
        raise SimError(f"link or junction refused: {rel}")
    return full


def check_target():
    if not same(os.path.realpath(TARGET), TARGET):
        raise SimError("the test folder is a link or junction")
    if not os.path.isfile(MARKER) or not os.path.isfile(INVENTORY):
        raise SimError("no marker or inventory: run 'setup' first")
    inv = load(INVENTORY)
    with open(MARKER, encoding="utf-8") as f:
        if f.read().strip() != inv["marker_id"]:
            raise SimError("the marker does not match the inventory")
    return inv


def load_canaries():
    rels = load(CANARIES)["canaries"] if os.path.isfile(CANARIES) else []
    for rel in rels:
        safe_path(rel)
    return rels


# ---------- dummy files ----------

def dummy_bytes(ext, size, seed):
    """Same seed, same bytes. Correct file signature, readable filler (not a real document)."""
    rng = random.Random(seed)
    head = {".docx": b"PK\x03\x04", ".xlsx": b"PK\x03\x04", ".pdf": b"%PDF-1.7\n",
            ".jpg": b"\xff\xd8\xff\xe0", ".txt": b""}[ext]
    words = ("report budget meeting project student result table figure network "
             "invoice december sample total draft review").split()
    block = " ".join(rng.choice(words) for _ in range(600)).encode() + b"\r\n"
    return (head + f"RAVYN DUMMY {seed}\r\n".encode() + block * (size // len(block) + 1))[:size]


def cmd_setup(args):
    start = time.time()
    if not 20 <= args.files <= MAX_FILES:
        raise SimError(f"--files must be 20 to {MAX_FILES}")
    if os.path.exists(TARGET):
        if not same(os.path.realpath(TARGET), TARGET):
            raise SimError("the test folder is a link or junction")
        canaries = {os.path.normcase(safe_path(c)) for c in load_canaries()}
        found = [os.path.join(d, n) for d, _, names in os.walk(TARGET) for n in names]
        if any(os.path.normcase(p) not in canaries for p in found):
            raise SimError("the test folder already has files; setup never overwrites them")
    rng = random.Random(args.seed)
    files = []
    for i in range(args.files):
        ext = TYPES[i % len(TYPES)]
        rel = f"{FOLDERS[i % len(FOLDERS)]}/dummy_{i:04d}{ext}"
        size = int(20_000 * (args.max_kb * 1000 / 20_000) ** rng.random())
        seed = f"{args.seed}-{i}"
        data = dummy_bytes(ext, size, seed)
        path = safe_path(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "xb") as f:
            f.write(data)
        files.append({"path": rel, "size": size, "seed": seed,
                      "sha256": hashlib.sha256(data).hexdigest()})
    marker = str(uuid.uuid4())
    with open(MARKER, "w", encoding="utf-8") as f:
        f.write(marker)
    save(INVENTORY, {"marker_id": marker, "seed": args.seed, "created": utc(), "files": files})
    log_activity("setup", start, files=len(files))
    print(f"Created {len(files)} dummy files ({sum(f['size'] for f in files) / 1e6:.0f} MB) in {TARGET}")


def cmd_restore(args=None):
    start = time.time()
    inv = check_target()
    fixed = removed = 0
    for item in inv["files"]:
        path = safe_path(item["path"])
        for ext in EXTENSIONS:
            if os.path.isfile(path + ext):
                os.remove(safe_path(item["path"] + ext)); removed += 1
        if os.path.isfile(path):
            with open(path, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() == item["sha256"]:
                    continue
        data = dummy_bytes(os.path.splitext(path)[1], item["size"], item["seed"])
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise SimError(f"cannot regenerate {item['path']}")
        with open(path, "wb") as f:
            f.write(data)
        fixed += 1
    # Canaries themselves are restored by the Canary Manager, never here.
    for rel in load_canaries():
        for ext in EXTENSIONS:
            if os.path.isfile(safe_path(rel + ext)):
                os.remove(safe_path(rel + ext)); removed += 1
    for folder in ("",) + FOLDERS:
        note = safe_path(f"{folder}/{NOTE_NAME}".lstrip("/"))
        if os.path.isfile(note):
            os.remove(note); removed += 1
    log_activity("restore", start, restored=fixed, removed=removed)
    print(f"Restored {fixed} files, removed {removed} simulator files")


def cmd_verify(args=None):
    inv = check_target()
    bad = []
    for item in inv["files"]:
        path = safe_path(item["path"])
        ok = False
        if os.path.isfile(path):
            with open(path, "rb") as f:
                ok = hashlib.sha256(f.read()).hexdigest() == item["sha256"]
        if not ok:
            bad.append(item["path"])
    missing = [c for c in load_canaries() if not os.path.isfile(safe_path(c))]
    print(f"{len(inv['files']) - len(bad)} of {len(inv['files'])} dummy files are original; "
          f"{len(missing)} test canaries missing")
    return 1 if bad or missing else 0


# ---------- scenario and plan ----------

def check_scenario(s):
    def need(ok, msg):
        if not ok:
            raise SimError(f"scenario {s.get('name')}: {msg}")
    lo, hi = s["rate"]
    need(0.1 <= lo <= hi <= MAX_RATE, f"rate must be 0.1 to {MAX_RATE} files/s")
    need(s["pattern"] in PATTERNS, "unknown pattern")
    need(1 <= s["files"] <= MAX_FILES, "bad number of files")
    need(s["extension"] in EXTENSIONS, "unknown extension")
    need(s["canary"] in ("none", "early", "late"), "canary must be none, early or late")
    need(s["location"] in LOCATIONS, "unknown location")
    need(1 <= s["workers"] <= MAX_WORKERS, "bad number of workers")
    need(s["process_tree"] in ("direct", "launcher"), "unknown process_tree")
    if s["canary"] != "none":
        need(s["canary_count"] >= 1, "canary_count must be at least 1")
    return s


def make_plan(s, seed, inv, canaries):
    """Fixed list of steps with their planned times. Same seed, same plan."""
    rng = random.Random(seed)
    if s["files"] > len(inv["files"]):
        raise SimError(f"needs {s['files']} files, setup created {len(inv['files'])}")
    chosen = rng.sample([f["path"] for f in inv["files"]], s["files"])
    steps = [{"kind": "file", "path": p} for p in chosen]
    if s["canary"] != "none":
        if s["canary_count"] > len(canaries):
            raise SimError(f"needs {s['canary_count']} test canaries, canaries.json has {len(canaries)}")
        at = int(len(steps) * (0.05 if s["canary"] == "early" else 0.9))
        for i, c in enumerate(rng.sample(canaries, s["canary_count"])):
            steps.insert(at + i, {"kind": "canary", "path": c})
    t, seen, out = 0.0, set(), []
    for i, st in enumerate(steps):
        st["pattern"] = ("new_file", "rename")[i % 2] if s["pattern"] == "both" else s["pattern"]
        st["at"], st["worker"] = round(t, 4), i % s["workers"]
        out.append(st)
        folder = st["path"].replace("\\", "/").rpartition("/")[0]
        if s["note"] and folder in FOLDERS and folder not in seen:
            seen.add(folder)
            out.append({"kind": "note", "path": f"{folder}/{NOTE_NAME}",
                        "at": st["at"], "worker": st["worker"]})
        t += 1 / rng.uniform(*s["rate"])
    if t > MAX_SECONDS:
        raise SimError(f"planned {t:.0f} s is above the {MAX_SECONDS} s limit")
    return out


# ---------- worker (the process that detection must catch) ----------

def emit(**row):
    # Reported through a pipe, so logging adds no file writes to this process.
    os.write(1, (json.dumps(row) + "\n").encode())


def process_start():
    if WINDOWS:
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.GetCurrentProcess.restype = wintypes.HANDLE
        k.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        t = [wintypes.FILETIME() for _ in range(4)]
        if k.GetProcessTimes(k.GetCurrentProcess(), *[ctypes.byref(x) for x in t]):
            ticks = (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime
            return utc(ticks / 1e7 - 11644473600), "GetProcessTimes"
    return utc(SCRIPT_START), "program start"


def process_row(role):
    started, source = process_start()
    cmd = [sys.executable] + (sys.argv[1:] if getattr(sys, "frozen", False) else sys.argv)
    return {"role": role, "pid": os.getpid(), "parent_pid": os.getppid(), "image": sys.executable,
            "command_line": subprocess.list2cmdline(cmd), "start": started, "start_source": source}


def write_random(path, size, mode, op):
    with open(path, mode, buffering=0) as f:
        emit(type="op", ts=utc(), op="write", path=path, bytes=size, **op)
        left = size
        while left:
            left -= f.write(os.urandom(min(CHUNK, left)))


def do_step(st, inv, canaries, ext, op):
    path = safe_path(st["path"])
    if st["kind"] == "note":
        if os.path.basename(path) != NOTE_NAME or os.path.exists(path):
            raise SimError("note refused")
        with open(path, "xb", buffering=0) as f:
            emit(type="op", ts=utc(), op="write", path=path, bytes=len(NOTE_TEXT), **op)
            f.write(NOTE_TEXT.encode())
        return
    if st["kind"] == "canary":
        if st["path"] not in canaries:
            raise SimError("not a test canary")
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            raise SimError("canary too large")
        with open(path, "rb", buffering=0) as f:
            f.read()
    else:
        item = inv.get(st["path"])
        if item is None:
            raise SimError("not in the inventory")
        size, digest = 0, hashlib.sha256()
        with open(path, "rb", buffering=0) as f:
            while chunk := f.read(CHUNK):
                size += len(chunk); digest.update(chunk)
        if digest.hexdigest() != item["sha256"]:
            raise SimError("content is not our dummy file")
    new = path + ext
    if st["pattern"] != "in_place" and os.path.exists(new):
        raise SimError("output already exists; run 'restore'")
    if st["pattern"] == "new_file":
        write_random(new, size, "xb", op)
        emit(type="op", ts=utc(), op="delete", path=path, **op)
        os.remove(path)
    else:
        write_random(path, size, "r+b", op)
        if st["pattern"] == "rename":
            emit(type="op", ts=utc(), op="rename", path=path, new_path=new, **op)
            os.rename(path, new)


def cmd_worker(args):
    emit(type="process", **process_row("worker"))
    inv = {f["path"]: f for f in check_target()["files"]}
    canaries, plan = load_canaries(), load(args.plan)
    ext = plan["extension"]
    if ext not in EXTENSIONS:
        raise SimError("unknown extension")
    t0 = time.monotonic()
    for n, st in enumerate(plan["steps"]):
        if st["worker"] != args.index:
            continue
        time.sleep(max(0, min(st["at"], MAX_SECONDS) - (time.monotonic() - t0)))
        if os.path.exists(STOP) or time.monotonic() - t0 > MAX_SECONDS:
            emit(type="stopped", ts=utc(), pid=os.getpid())
            return 3
        op = {"pid": os.getpid(), "step": n, "kind": st["kind"]}
        try:
            do_step(st, inv, canaries, ext, op)
            emit(type="done", ts=utc(), path=st["path"], **op)
        except (SimError, OSError) as e:
            emit(type="skipped", ts=utc(), path=st["path"], reason=str(e), **op)
    emit(type="finished", ts=utc(), pid=os.getpid())
    return 0


def self_command(program=None):
    if getattr(sys, "frozen", False):
        return [program or sys.executable]
    return [sys.executable, program or os.path.abspath(__file__)]


def cmd_launcher(args):
    """Parent process that starts the workers after a short delay (attack chain test)."""
    emit(type="process", **process_row("launcher"))
    time.sleep(3)
    kids = [subprocess.Popen(self_command() + ["_worker", "--plan", args.plan, "--index", str(i)],
                             stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr)
            for i in range(args.workers)]
    return max(k.wait() for k in kids)


# ---------- run ----------

def stage_program(location):
    """Copies this program to the scenario's location (doc 17.1: path affects the ML score)."""
    home = os.path.expanduser("~")
    parent = {"temp": os.environ.get("TEMP") or "/tmp",
              "roaming": os.environ.get("APPDATA") or os.path.join(home, ".config"),
              "downloads": os.path.join(home, "Downloads")}[location]
    dest = os.path.join(parent, "RavynSim")
    tag = os.path.join(dest, "RAVYN_SIM_STAGED.marker")
    if os.path.lexists(dest):
        if os.path.islink(dest) or not os.path.isfile(tag):
            raise SimError(f"{dest} exists and is not ours")
        shutil.rmtree(dest)
    if getattr(sys, "frozen", False):
        shutil.copytree(os.path.dirname(sys.executable), dest)
        program = os.path.join(dest, os.path.basename(sys.executable))
    else:
        os.makedirs(dest)
        program = shutil.copy(os.path.abspath(__file__), dest)
    with open(tag, "w") as f:
        f.write("Created by the Ravyn simulator; safe to delete.\n")
    return dest, program


def unstage(dest):
    for _ in range(5):
        try:
            return shutil.rmtree(dest)
        except OSError:
            time.sleep(1)
    print(f"Warning: could not remove {dest}")


def run_scenario(name, seed, run_number):
    scenarios = {s["name"]: s for s in load(SCENARIOS)["scenarios"]}
    if name not in scenarios:
        raise SimError(f"unknown scenario: {name}")
    s = check_scenario(scenarios[name])
    inv, canaries = check_target(), load_canaries()
    steps = make_plan(s, seed, inv, canaries)
    for st in steps:
        exists = os.path.isfile(safe_path(st["path"]))
        if exists == (st["kind"] == "note"):
            raise SimError(f"{st['path']} is not in its starting state; run 'restore' and wait for the canaries")
    if os.path.exists(STOP):
        os.remove(STOP)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    folder = os.path.join(RUNS, f"{stamp}_{name}_r{run_number}")
    os.makedirs(folder)
    plan = os.path.join(folder, "plan.json")
    save(plan, {"extension": s["extension"], "steps": steps})
    rows, lock = [], threading.Lock()
    controller = process_row("controller")
    dest, program = stage_program(s["location"])

    def read(proc, log):
        for line in proc.stdout:
            with lock:
                try:
                    rows.append(json.loads(line))
                    log.write(line.decode())
                except ValueError:
                    rows.append({"type": "bad_line"})

    interrupted, procs = False, []
    errors = open(os.path.join(folder, "errors.txt"), "wb")
    with open(os.path.join(folder, "events.jsonl"), "w", encoding="utf-8") as log:
        def start(*a):
            procs.append(subprocess.Popen(self_command(program) + list(a), stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=errors, cwd=dest))
        try:
            if s["process_tree"] == "launcher":
                start("_launcher", "--plan", plan, "--workers", str(s["workers"]))
            else:
                for i in range(s["workers"]):
                    start("_worker", "--plan", plan, "--index", str(i))
            threads = [threading.Thread(target=read, args=(p, log)) for p in procs]
            for t in threads:
                t.start()
            while any(t.is_alive() for t in threads):
                time.sleep(0.2)
        except KeyboardInterrupt:
            interrupted = True
            open(STOP, "w").close()
            print("Stopping...")
        for t in threads:
            t.join()
        codes = [p.wait() for p in procs]
    errors.close()
    unstage(dest)

    ops = sorted((r for r in rows if r["type"] == "op"), key=lambda r: r["ts"])
    done = [r for r in rows if r["type"] == "done"]
    skipped = [r for r in rows if r["type"] == "skipped"]
    finished = sum(r["type"] == "finished" for r in rows)
    files_done = sum(r["kind"] == "file" for r in done)
    if interrupted or finished < s["workers"]:
        status = "interrupted"       # stopped by the user, or killed (for example by containment)
    else:
        status = "completed_with_skips" if skipped else "completed"
    seconds = None
    if ops:
        a, b = (datetime.fromisoformat(x.replace("Z", "+00:00"))
                for x in (ops[0]["ts"], max(r["ts"] for r in done) if done else ops[-1]["ts"]))
        seconds = (b - a).total_seconds()
    touched = {}
    for r in ops:
        if r["kind"] == "canary":
            touched.setdefault(r["path"], r["ts"])
    keep = ("ts", "op", "path", "new_path", "bytes", "pid", "kind")
    manifest = {
        "manifest_version": "0.1", "simulator_version": VERSION,
        "scenario": name, "run_number": run_number, "label": "ransomware",
        "status": status, "parameters": s, "seed": seed, "inventory_seed": inv["seed"],
        "content": "random bytes, no encryption",
        "start_time": ops[0]["ts"] if ops else None,
        "end_time": max(r["ts"] for r in done) if done else (ops[-1]["ts"] if ops else None),
        "planned_seconds": steps[-1]["at"], "actual_seconds": seconds,
        "actual_rate": round(files_done / seconds, 2) if seconds else None,
        "files_changed": files_done, "steps_skipped": skipped, "exit_codes": codes,
        "processes": [controller] + [{k: v for k, v in r.items() if k != "type"}
                                     for r in rows if r["type"] == "process"],
        "canary": [{"path": p, "first_touched": t} for p, t in touched.items()] or "not touched",
        "file_operations": [{k: r[k] for k in keep if k in r} for r in ops],
    }
    save(os.path.join(folder, "manifest.json"), manifest)
    print(f"{name} run {run_number}: {status}, {files_done} files in {seconds or 0:.1f} s, "
          f"{len(skipped)} skipped\n  {folder}")
    if interrupted:
        raise KeyboardInterrupt
    return manifest


def cmd_run(args):
    seed = args.seed if args.seed is not None else random.randrange(1, 2**31)
    m = run_scenario(args.scenario, seed, args.run_number)
    print(f"Next: 'restore', then wait {IDLE_SECONDS} s before another run")
    return 0 if m["status"] == "completed" else 1


def cmd_suite(args):
    names = args.scenarios or [s["name"] for s in load(SCENARIOS)["scenarios"]]
    failed = 0
    for n in range(1, args.runs + 1):
        for name in names:
            m = run_scenario(name, args.seed + n, n)
            failed += m["status"] != "completed"
            time.sleep(5)            # let the last events leave the Agent before restoring
            cmd_restore()
            print(f"Waiting {args.wait} s")
            time.sleep(args.wait)
    print(f"Suite finished, {failed} runs not completed cleanly")
    return 1 if failed else 0


def cmd_list(args):
    for s in load(SCENARIOS)["scenarios"]:
        check_scenario(s)
        print(f"{s['name']:<26} {s['pattern']:<9} {s['rate'][0]}-{s['rate'][1]}/s  {s['files']} files  "
              f"canary {s['canary']}  workers {s['workers']}  {s['process_tree']}  {s['location']}")


def main():
    p = argparse.ArgumentParser(description="Ravyn safe ransomware simulator")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("setup"); a.set_defaults(fn=cmd_setup)
    a.add_argument("--files", type=int, default=300)
    a.add_argument("--max-kb", type=int, default=3000, choices=range(20, 5001), metavar="20-5000")
    a.add_argument("--seed", type=int, default=1)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    a = sub.add_parser("run"); a.set_defaults(fn=cmd_run)
    a.add_argument("scenario"); a.add_argument("--seed", type=int)
    a.add_argument("--run-number", type=int, default=1)
    a = sub.add_parser("suite"); a.set_defaults(fn=cmd_suite)
    a.add_argument("scenarios", nargs="*"); a.add_argument("--runs", type=int, default=1)
    a.add_argument("--seed", type=int, default=1000)
    a.add_argument("--wait", type=int, default=IDLE_SECONDS)
    sub.add_parser("restore").set_defaults(fn=cmd_restore)
    sub.add_parser("verify").set_defaults(fn=cmd_verify)
    a = sub.add_parser("_worker"); a.set_defaults(fn=cmd_worker)
    a.add_argument("--plan", required=True); a.add_argument("--index", type=int, required=True)
    a = sub.add_parser("_launcher"); a.set_defaults(fn=cmd_launcher)
    a.add_argument("--plan", required=True); a.add_argument("--workers", type=int, required=True)
    args = p.parse_args()
    try:
        return args.fn(args) or 0
    except SimError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


SCRIPT_START = time.time()
if __name__ == "__main__":
    sys.exit(main())
