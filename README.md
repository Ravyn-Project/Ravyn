# Ravyn

Windows-focused early ransomware detection system (academic lab project).
It watches process and file activity on a Windows endpoint, detects
ransomware-like encryption behavior as early as possible, and raises an alert
with its evidence. Term 1 scope is detection only; the pipeline ends at an
alert on the dashboard.

## Repository layout

| Folder | Owner | Contents |
|---|---|---|
| `agent/` | Pair 1 | Windows Agent, Sysmon config (C5), ETW, Watchdog, Canary Manager |
| `detection/` | Pair 2 | Feature extractor, Fast and Behavioral Rules, ML scoring, Hybrid Decision Engine |
| `testing/` | Pair 3 | Safe ransomware simulator (dummy files only), benign workloads, test matrix |
| `backend/` | Pair 4 | Ingestion API, database, dashboard |
| `contracts/` | All pairs | JSON Schemas for every message between pairs, and sample files |
| `docs/` | All pairs | Project documentation |

## Working rules

1. **Contracts first.** Every message between pairs has a JSON Schema in
   `contracts/` before code is written for it. See `contracts/README.md`.
2. **Contract changes need every affected pair.** A PR that changes a contract
   needs a review from every pair that sends or receives that message.
3. **Test against samples** in `contracts/samples/`, so no pair waits for another.
4. **Branches and pull requests.** No direct pushes to `main`.
5. **CI must pass** before merging (see below).
6. **Model binaries stay out of Git**; their metadata stays in.
7. **No secrets in Git.** Use local config files covered by `.gitignore`.
   Commit a `.env.example` with placeholder values instead.
8. **Safety.** Term 1 uses the simulator on dummy files inside isolated VMs only.

## Branch naming

`<pair>/<short-description>`, for example `p4/ingestion-auth`, `p1/etw-counters`.

## Continuous integration

Every pull request to `main` runs `.github/workflows/ci.yml`:

| Check | What it does |
|---|---|
| Contracts | Validates every `contracts/*.schema.json` and every sample against its schema |
| Repo hygiene | Fails if model binaries or secret files were committed |
| Tests (detection, backend, testing) | Runs `pytest` in each folder that has tests |

Run the contract check locally before opening a PR:

```bash
pip install -r .github/scripts/requirements.txt
python .github/scripts/validate_contracts.py contracts
```
