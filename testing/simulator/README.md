# Ravyn simulator (Pair 3, doc 16.3)

Status: v0.1. Unit tests pass on Linux. On a Windows 11 VM, S05, S14 and S15 passed (run, restore, verify). Not yet run with the Ravyn Agent.

It changes only dummy files it generated itself, in `C:\Workload\SimTarget`. It writes random bytes instead of encrypting, so there is no key; `restore` generates the files again from their seed.

## Build (Windows, Python 3.10 or later)

```
pip install pyinstaller
pyinstaller --onedir --console --name RavynSim ravyn_sim.py
```

1. Copy the folder `dist\RavynSim` to `C:\Workload\RavynSim\app`.
2. Copy `scenarios.json`, `canaries.json` and `run_round.ps1` to `C:\Workload\RavynSim`.
3. Take a VM snapshot.

Use `--onedir`, not `--onefile`: onefile adds an extra process and writes files in `%TEMP%`.
Run the built exe, not the .py. With the .py the process path is python.exe, so the location scenarios are not valid.
If Defender blocks the exe, stop and tell Pair 1. Do not turn Defender off or add an exclusion.

## Test canaries

After `setup`, Pair 1 adds the 3 test canaries listed in `canaries.json` (paths relative to `SimTarget`).

`restore` never restores canaries; the Canary Manager does, after 60 s without activity.

## Use

Run from `C:\Workload\RavynSim\app`:

| Command | Does |
|---|---|
| `.\RavynSim.exe setup` | Creates 300 dummy files (about 180 MB) |
| `.\RavynSim.exe list` | Shows the scenarios |
| `.\RavynSim.exe run S01_fast_newfile` | One run |
| `.\RavynSim.exe restore` | Brings the dummy files back |
| `.\RavynSim.exe verify` | Checks files and canaries |

For a full round of all scenarios use `run_round.ps1`; see `README_PAIR1.md`.

Stop a run with Ctrl+C. First run on Windows: `setup`, `run S05_fast_small`, `restore`, `verify`.

## Output

Each run has a folder in `C:\Workload\RavynSim\runs` with `manifest.json` (for Pair 2), `plan.json`, `events.jsonl` and `errors.txt`.

- `start_time` is the first write, rename or delete. All times are UTC.
- Operation times are taken just before each operation.
- `status`: `completed`, `completed_with_skips`, or `interrupted` (stopped or killed).
- `both` alternates file by file between new file + delete and overwrite + rename.
- `setup` and `restore` also change many files. Their times are in `lab_activity.jsonl`; exclude them from the results.

## Known limits

- Random bytes instead of encryption (doc 16.3 says "encrypts"). The rules and the model do not read file content (doc 17.1).
- Dummy files have the right signature but do not open as real documents.
- The controller starts every process, so it is part of the process chain in "direct" runs too.
- Deleted files are archived by Sysmon in `C:\Sysmon`; the suite adds a lot of data there.

## Tests

From `testing/`: `python -m pytest -q` (Linux; CI runs this on every pull request).

Built programs (`dist/`, `build/`) stay out of Git.
