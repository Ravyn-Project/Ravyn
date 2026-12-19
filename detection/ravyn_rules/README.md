# Ravyn rules: Behavioral Rules and Canary (Fast) Rules

Pair 2 code for the term 1 rules. It reads messages in the agreed
schema version 3 format and produces `RuleMatch` records (evidence).
The final verdict belongs to the Hybrid Decision Engine.

It needs no server and no Agent: it works on JSON files.

## Layout

```
rules/
  models.py       message and RuleMatch data models
  state.py        latest snapshot per process, streaks, grace period
  behavioral.py   R1-R4 on process_stats
  canary.py       R7 canary Fast Rule
  engine.py       routes each message to the right rules
  config.yaml     all thresholds (placeholders, not validated)
generate_samples.py   synthetic schema-v3 scenarios -> samples/
replay.py             runs JSON files through the rules and prints matches
tests/test_rules.py   pytest tests
```

## Run

```
pip install pyyaml pytest
python generate_samples.py
python replay.py samples/
python -m pytest -q
```

## Rules

| Rule | Scope | Input counters | Fires when |
| --- | --- | --- | --- |
| R1 Mass File Modification | last_window | distinct_files_written | files per second >= threshold |
| R1 | since_process_start | distinct_files_written | total distinct files >= threshold |
| R2 Abnormal I/O | last_window | file_write, bytes_written, bytes_read | many writes, enough bytes, bytes_read / bytes_written near 1 |
| R3 Mass Rename | last_window | file_rename | renames per second >= threshold |
| R3 | since_process_start | file_rename | total renames >= threshold |
| R4 File Replacement | last_window | distinct_files_written, file_rename, file_delete | many files and renames or deletes on about as many files |
| R7 Canary | canary_alert | canary operation | any modify, rename or delete of a canary |

R5 (entropy) and R6 (file type) are planned extensions; content sampling
is not part of the first data delivery version.

## Handling rules from the data delivery agreement

- Attribution: `high` + `medium` are counted (`counted_levels` in config).
- `null` means the source was not running: the rule is not evaluated. It is not 0.
- `incomplete: true`: a match is still valid, and is flagged `incomplete_data`.
- Only the snapshot with the latest `as_of` (higher `seq` if equal) is used;
  snapshots are never added together. Late or repeated ones are ignored.
- After `process_end`, rule state is kept for `process_grace_seconds` (60 s).
- Each rule fires once per process and scope, when its condition has held
  for `consecutive_snapshots` snapshots in a row.

## Calibration

Every threshold in `config.yaml` is a placeholder.

1. Get real files from the Agent's local-copy setting while running benign
   workloads (copying, archiving, backups, builds, legitimate encryption).
2. Replay them and record the highest value of each counter per workload.
3. Set each threshold above the benign maximum with a margin.
4. Replay simulator runs and check that they still exceed the thresholds;
   record how many files changed before the first match.

Note: the benign copy scenario already triggers R1 and R2. This is expected:
copying is fast, many-file, read-equals-write activity. It does not trigger
R3 or R4, which is why the Decision Engine combines evidence instead of
trusting a single rule.

## Assumptions to confirm with Pair 1

- Field names of `canary_alert` (`events[].operation`, `canary_path`,
  `candidate_processes`) must match the schema version 3 sample file.
- Synthetic samples put all counts under `medium` (ETW attribution).
