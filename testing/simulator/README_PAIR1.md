# Ravyn simulator on WIN-LAB01 (for Pair 1)

It changes only dummy files it made itself, in `C:\Workload\SimTarget`, and the 3 test canaries. It writes random bytes and does not encrypt. No network use, no install, no Python needed.

Disk: about 180 MB for the files, plus up to about 2.2 GB in `C:\Sysmon` per round.

## Setup (once)

1. Take a VM snapshot.
2. Copy our `RavynSim` folder to `C:\Workload\RavynSim`.
3. In PowerShell:

```
cd C:\Workload\RavynSim\app
.\RavynSim.exe setup
```

4. Create and register the 3 test canaries:
   - `C:\Workload\SimTarget\!RAVYN-sim-canary.docx`
   - `C:\Workload\SimTarget\Finance\!RAVYN-sim-canary.xlsx`
   - `C:\Workload\SimTarget\Shared\!RAVYN-sim-canary.pdf`
5. Check. It must say `300 of 300 dummy files are original; 0 test canaries missing`:

```
.\RavynSim.exe verify
```

## First test

Turn the Agent's JSON copy on, then:

```
cd C:\Workload\RavynSim
powershell -ExecutionPolicy Bypass -File .\run_round.ps1 -Round 0 -Only "S05_fast_small,S14_launcher_canary"
```

`-ExecutionPolicy Bypass` applies to this one command only. Send us the result before the full rounds.

## Full round (about 1 hour)

```
powershell -ExecutionPolicy Bypass -File .\run_round.ps1 -Round 1
```

It runs all 15 scenarios. After each one it restores the files and waits 90 s, so the Canary Manager can put the canaries back. Slow scenarios show nothing for about 8 minutes; this is normal. Do not use the VM during a round.

## Scenarios

| Scenario | Files | Canaries touched | Run time |
|---|---|---|---|
| S01_fast_newfile | 200 | 0 | 7 s |
| S02_fast_rename_canary | 200 | 1 | 7 s |
| S03_fast_both_canary_late | 300 | 3 | 11 s |
| S04_fast_inplace | 200 | 0 | 7 s |
| S05_fast_small | 20 | 0 | 1 s |
| S06_moderate_newfile | 200 | 0 | 1 min |
| S07_moderate_rename | 200 | 0 | 1 min |
| S08_moderate_inplace | 200 | 0 | 1 min |
| S09_slow_rename | 240 | 0 | 8 min |
| S10_slow_inplace | 240 | 0 | 8 min |
| S11_slow_newfile_canary | 240 | 1 | 8 min |
| S12_workers_fast | 300 | 0 | 10 s |
| S13_workers_moderate | 200 | 0 | 1 min |
| S14_launcher_canary | 200 | 2 | 8 s |
| S15_launcher_workers | 200 | 0 | 1 min |

## Between rounds

1. Copy the Agent's JSON files for the round. Start and end times (UTC) of every run are in `C:\Workload\RavynSim\rounds.csv`.
2. Clean the Sysmon archive.
3. Run `.\RavynSim.exe verify` in the `app` folder.
4. Start the next round with the next number: `-Round 2`.

## If something goes wrong

- Stop a round with Ctrl+C. Then run `.\RavynSim.exe restore`, wait 60 s, and run `verify`.
- If Defender blocks or removes the program, stop and tell us. Do not add an exclusion.
- `setup` and `restore` also change many files and can raise alerts. Ignore these alerts; their times are in `lab_activity.jsonl`.

## What to send after each round

- To Pair 2: the Agent's JSON files and the `runs` folder.
- To us: `runs`, `rounds.csv` and `lab_activity.jsonl`.
