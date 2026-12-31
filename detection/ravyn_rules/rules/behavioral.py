"""Behavioral Rules R1-R4 and R4E on the Agent's process_stats snapshots.

Each check returns a list of Candidate results: the rule's condition and
the numbers behind it. The engine decides when a candidate becomes a
RuleMatch (consecutive snapshots, grace period).

R4E is a weak, low-severity version of R4 for the early, small-scale pattern.

R5 (entropy) and R6 (file type) are planned extensions: content
sampling is not part of the first version of the data delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .models import ProcessStats


@dataclass
class Candidate:
    rule_id: str
    scope: str
    condition: bool
    severity: str
    evidence: dict[str, Any]
    evaluable: bool = True  # False when a needed value is None


def _rate(value: Optional[int], seconds: float) -> Optional[float]:
    if value is None or seconds <= 0:
        return None
    return value / seconds


def _ratio(a: Optional[int], b: Optional[int]) -> Optional[float]:
    if a is None or b is None or b == 0:
        return None
    return a / b


def r1_mass_file_modification(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    c = cfg["R1_mass_file_modification"]
    w = s.window_seconds
    files_lw = s.last_window.total("distinct_files_written", levels)
    files_total = s.since_process_start.total("distinct_files_written", levels)
    rate = _rate(files_lw, w)
    return [
        Candidate(
            rule_id="R1",
            scope="last_window",
            condition=rate is not None and rate >= c["files_per_second"],
            severity="medium",
            evidence={"distinct_files_written": files_lw, "window_seconds": w,
                      "files_per_second": rate, "threshold": c["files_per_second"]},
            evaluable=rate is not None,
        ),
        Candidate(
            rule_id="R1",
            scope="since_process_start",
            condition=files_total is not None and files_total >= c["total_distinct_files"],
            severity="medium",
            evidence={"distinct_files_written": files_total,
                      "threshold": c["total_distinct_files"]},
            evaluable=files_total is not None,
        ),
    ]


def r2_abnormal_io(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    c = cfg["R2_abnormal_io"]
    w = s.window_seconds
    writes = s.last_window.total("file_write", levels)
    b_written = s.last_window.total("bytes_written", levels)
    b_read = s.last_window.total("bytes_read", levels)
    write_rate = _rate(writes, w)
    rw_ratio = _ratio(b_read, b_written)
    evaluable = None not in (write_rate, b_written, rw_ratio)
    condition = evaluable and (
        write_rate >= c["min_writes_per_second"]
        and b_written >= c["min_bytes_written"]
        and c["read_write_ratio_min"] <= rw_ratio <= c["read_write_ratio_max"]
    )
    return [Candidate(
        rule_id="R2",
        scope="last_window",
        condition=bool(condition),
        severity="medium",
        evidence={"writes_per_second": write_rate, "bytes_written": b_written,
                  "bytes_read": b_read, "read_write_bytes_ratio": rw_ratio},
        evaluable=evaluable,
    )]


def r3_mass_rename(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    c = cfg["R3_mass_rename"]
    w = s.window_seconds
    ren_lw = s.last_window.total("file_rename", levels)
    ren_total = s.since_process_start.total("file_rename", levels)
    rate = _rate(ren_lw, w)
    return [
        Candidate(
            rule_id="R3",
            scope="last_window",
            condition=rate is not None and rate >= c["renames_per_second"],
            severity="medium",
            evidence={"file_rename": ren_lw, "renames_per_second": rate,
                      "threshold": c["renames_per_second"]},
            evaluable=rate is not None,
        ),
        Candidate(
            rule_id="R3",
            scope="since_process_start",
            condition=ren_total is not None and ren_total >= c["total_renames"],
            severity="medium",
            evidence={"file_rename": ren_total, "threshold": c["total_renames"]},
            evaluable=ren_total is not None,
        ),
    ]


def r4_file_replacement(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    """R4 on both scopes: fast ransomware in last_window, slower ransomware since start."""
    c = cfg["R4_file_replacement"]
    out = []
    for scope, stats, min_files in (
            ("last_window", s.last_window, c["min_distinct_files"]),
            ("since_process_start", s.since_process_start, c["min_total_files"])):
        files = stats.total("distinct_files_written", levels)
        renames = stats.total("file_rename", levels)
        deletes = stats.total("file_delete", levels)
        rename_ratio = _ratio(renames, files)
        delete_ratio = _ratio(deletes, files)
        evaluable = files is not None and (rename_ratio is not None or delete_ratio is not None)
        condition = evaluable and files >= min_files and (
            (rename_ratio is not None and rename_ratio >= c["rename_ratio"])
            or (delete_ratio is not None and delete_ratio >= c["delete_ratio"])
        )
        out.append(Candidate(
            rule_id="R4", scope=scope, condition=bool(condition),
            severity="high",  # write + rename/delete on the same files is the strongest pattern
            evidence={"distinct_files_written": files, "file_rename": renames,
                      "file_delete": deletes, "rename_ratio": rename_ratio,
                      "delete_ratio": delete_ratio},
            evaluable=evaluable,
        ))
    return out


def r5_sustained_file_replacement(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    """Slow ransomware: many files replaced over the process lifetime, however slowly."""
    c = cfg["R5_sustained_file_replacement"]
    st = s.since_process_start
    files = st.total("distinct_files_written", levels)
    renames = st.total("file_rename", levels)
    deletes = st.total("file_delete", levels)
    replaced = None if renames is None or deletes is None else max(renames, deletes)
    replace_ratio = _ratio(replaced, files)
    evaluable = files is not None and replace_ratio is not None
    condition = evaluable and files >= c["min_total_files"] and replace_ratio >= c["replace_ratio"]
    return [Candidate(
        rule_id="R5", scope="since_process_start", condition=bool(condition),
        severity="high",
        evidence={"distinct_files_written": files, "file_rename": renames,
                  "file_delete": deletes, "replace_ratio": replace_ratio},
        evaluable=evaluable,
    )]


def r4e_early_file_replacement(s: ProcessStats, cfg: dict, levels) -> list[Candidate]:
    """Weak signal: the encryption pattern on only a few files.

    Read and rewrite at about the same size, plus renames or deletes, on a
    handful of files. Too small for R1-R4, so it is reported as low severity
    evidence for the Decision Engine to combine with ML and canary signals.
    """
    c = cfg["R4E_early_file_replacement"]
    out = []
    for scope_name, scope in (("last_window", s.last_window),
                              ("since_process_start", s.since_process_start)):
        files = scope.total("distinct_files_written", levels)
        b_written = scope.total("bytes_written", levels)
        b_read = scope.total("bytes_read", levels)
        renames = scope.total("file_rename", levels)
        deletes = scope.total("file_delete", levels)
        rw_ratio = _ratio(b_read, b_written)
        replaced = None if renames is None or deletes is None else renames + deletes
        replace_ratio = _ratio(replaced, files)
        evaluable = None not in (files, b_written, rw_ratio, replace_ratio)
        condition = evaluable and (
            files >= c["min_distinct_files"]
            and b_written >= c["min_bytes_written"]
            and c["read_write_ratio_min"] <= rw_ratio <= c["read_write_ratio_max"]
            and replaced >= 1
            and replace_ratio >= c["min_replace_ratio"]
        )
        out.append(Candidate(
            rule_id="R4E",
            scope=scope_name,
            condition=bool(condition),
            severity="low",
            evidence={"distinct_files_written": files, "bytes_written": b_written,
                      "bytes_read": b_read, "read_write_bytes_ratio": rw_ratio,
                      "file_rename": renames, "file_delete": deletes,
                      "replace_ratio": replace_ratio},
            evaluable=evaluable,
        ))
    return out


ALL_RULES = (r1_mass_file_modification, r2_abnormal_io, r3_mass_rename,
             r4_file_replacement, r4e_early_file_replacement,
             r5_sustained_file_replacement)
