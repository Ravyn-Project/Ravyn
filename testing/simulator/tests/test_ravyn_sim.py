"""Linux only (the CI runner): uses /tmp/ravyn_workload, never C:\\Workload."""
import json, os, shutil, signal, subprocess, sys, time, unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import ravyn_sim as r  # noqa: E402

CAN = ["test-canary-1.docx", "Finance/test-canary-2.docx", "Shared/test-canary-3.docx"]
def cli(*a): return subprocess.run([sys.executable, f"{HERE}/ravyn_sim.py", *map(str, a)], capture_output=True, text=True)
def scen(**k):
    s = dict(name="T", rate=[80, 100], pattern="rename", extension=".locked", files=40, canary="none",
             canary_count=0, note=False, location="temp", process_tree="direct", workers=1); s.update(k)
    r.save(r.SCENARIOS, {"scenarios": [s]})
def last():
    d = os.path.join(r.RUNS, sorted(os.listdir(r.RUNS), key=lambda x: os.path.getmtime(os.path.join(r.RUNS, x)))[-1])
    return r.load(os.path.join(d, "manifest.json"))
def counts(m):
    c = {}
    for o in m["file_operations"]: c[o["op"]] = c.get(o["op"], 0) + 1
    return c

@unittest.skipIf(os.name == "nt", "Linux only")
class T(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(r.ROOT, ignore_errors=True)
        r.save(r.CANARIES, {"canaries": CAN})
        x = cli("setup", "--files", 60, "--max-kb", 200); self.assertEqual(x.returncode, 0, x.stderr)
        self.canaries()
    def canaries(self):
        for c in CAN:
            with open(r.safe_path(c), "wb") as f: f.write(b"canary" * 1000)
    def go(self, code=0, **k):
        scen(**k); x = cli("run", "T", "--seed", 5); self.assertEqual(x.returncode, code, x.stdout + x.stderr); return last()
    def back(self):
        self.assertEqual(cli("restore").returncode, 0); self.canaries()
        x = cli("verify"); self.assertEqual(x.returncode, 0, x.stdout)
        left = [n for _, _, f in os.walk(r.TARGET) for n in f if n.endswith(r.EXTENSIONS) or n == r.NOTE_NAME]
        self.assertEqual(left, [])

    def test_patterns(self):
        for p, want in (("new_file", {"write": 40, "delete": 40}), ("rename", {"write": 40, "rename": 40}),
                        ("both", {"write": 40, "rename": 20, "delete": 20}), ("in_place", {"write": 40})):
            m = self.go(pattern=p); self.assertEqual(counts(m), want); self.assertEqual(m["canary"], "not touched"); self.back()
    def test_canary_note(self):
        for w in ("early", "late"):
            m = self.go(canary=w, canary_count=2, note=True); self.assertEqual(len(m["canary"]), 2)
            order = list(dict.fromkeys(o["path"] for o in m["file_operations"] if o["kind"] != "note"))
            pos = order.index(m["canary"][0]["path"]); self.assertTrue(pos < 5 if w == "early" else pos > 30)
            self.assertTrue(any(o["kind"] == "note" for o in m["file_operations"])); self.back()
    def test_restore_leaves_canary(self):
        self.go(canary="early", canary_count=1, pattern="in_place"); cli("restore")
        changed = [c for c in CAN if open(r.safe_path(c), "rb").read() != b"canary" * 1000]; self.assertEqual(len(changed), 1)
    def test_workers_and_launcher(self):
        m = self.go(workers=4, process_tree="launcher")
        by = {}
        for p in m["processes"]: by.setdefault(p["role"], []).append(p)
        self.assertEqual(len(by["worker"]), 4); L = by["launcher"][0]
        self.assertEqual(L["parent_pid"], by["controller"][0]["pid"])
        self.assertTrue(all(w["parent_pid"] == L["pid"] for w in by["worker"]))
        self.assertEqual(len({o["pid"] for o in m["file_operations"]}), 4); self.assertEqual(m["files_changed"], 40); self.back()
    def test_rate(self):
        m = self.go(rate=[10, 10], files=30); self.assertAlmostEqual(m["actual_rate"], 10, delta=1.0)
    def test_same_seed_same_plan(self):
        scen(files=30); s = r.load(r.SCENARIOS)["scenarios"][0]; inv = r.check_target()
        self.assertEqual(r.make_plan(s, 9, inv, CAN), r.make_plan(s, 9, inv, CAN))
    def test_foreign_content_kept(self):
        for f in r.check_target()["files"]:
            with open(r.safe_path(f["path"]), "wb") as h: h.write(b"my real file")
        m = self.go(code=1); self.assertEqual(m["file_operations"], []); self.assertEqual(len(m["steps_skipped"]), 40)
        for f in r.check_target()["files"]: self.assertEqual(open(r.safe_path(f["path"]), "rb").read(), b"my real file")
    def test_unlisted_file_kept(self):
        p = r.safe_path("Documents/other.docx"); open(p, "w").write("x"); self.go(files=60)
        self.assertEqual(r.hashlib.sha256(open(p,"rb").read()).hexdigest(), r.hashlib.sha256(b"x").hexdigest())
    def test_refusals(self):
        for bad in ("../x.txt", "Documents/../../x", "/etc/passwd/../../../x/../../.."):
            with self.assertRaises(r.SimError): r.safe_path(bad)
        out = "/tmp/ravyn_outside.txt"; open(out, "w").write("keep")
        os.symlink(out, os.path.join(r.TARGET, "link.txt"))
        with self.assertRaises(r.SimError): r.safe_path("link.txt")
        r.save(r.CANARIES, {"canaries": ["../../ravyn_outside.txt"]}); scen(canary="early", canary_count=1)
        self.assertEqual(cli("run", "T").returncode, 2); self.assertEqual(open(out).read(), "keep"); os.remove(out)
    def test_marker_required(self):
        scen(); open(r.MARKER, "w").write("wrong"); self.assertEqual(cli("run", "T").returncode, 2)
        os.remove(r.MARKER)
        for c in ("run T", "restore", "verify"): self.assertEqual(cli(*c.split()).returncode, 2)
    def test_setup_never_overwrites(self): self.assertEqual(cli("setup").returncode, 2)
    def test_limits(self):
        for k in (dict(rate=[1, 500]), dict(files=5000), dict(workers=99), dict(rate=[0.1, 0.1], files=60 * 3)):
            scen(**k); self.assertEqual(cli("run", "T").returncode, 2)
    def test_second_run_without_restore(self):
        self.go(); self.assertEqual(cli("run", "T", "--seed", 5).returncode, 2); self.back()
    def test_killed_worker(self):
        scen(rate=[5, 5]); p = subprocess.Popen([sys.executable, f"{HERE}/ravyn_sim.py", "run", "T"], stdout=subprocess.DEVNULL)
        time.sleep(3); k = subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()
        os.kill(int(k[0]), signal.SIGKILL); p.wait(20); m = last()
        self.assertEqual(m["status"], "interrupted"); self.assertGreater(m["files_changed"], 3); self.back()
    def test_ctrl_c(self):
        scen(rate=[5, 5]); p = subprocess.Popen([sys.executable, f"{HERE}/ravyn_sim.py", "run", "T"], stdout=subprocess.DEVNULL)
        time.sleep(3); p.send_signal(signal.SIGINT); self.assertEqual(p.wait(20), 130); self.assertEqual(last()["status"], "interrupted"); self.back()
    def test_shipped_scenarios(self):
        inv = {"files": [{"path": f"Documents/{i}.txt"} for i in range(300)]}
        ss = r.load(f"{HERE}/scenarios.json")["scenarios"]
        for s in ss:
            for seed in range(20):
                t = r.make_plan(r.check_scenario(s), seed, inv, CAN)[-1]["at"]
                if s["rate"] == [0.2, 1]: self.assertTrue(300 <= t <= 900, (s["name"], t))
        print("\nscenarios:", len(ss))

if __name__ == "__main__":
    unittest.main()
