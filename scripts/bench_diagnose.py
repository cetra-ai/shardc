#!/usr/bin/env python3
"""Diagnostic telemetry sampler and trace analyzer for shardc."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import json
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time
from typing import Any
import unittest


TRACE_RECORD_FIELDS: tuple[str, ...] = (
    "crate_name",
    "crate_type",
    "opt_level",
    "target_triple",
    "is_build_script",
    "is_proc_macro",
    "pid",
    "start_unix_ms",
    "total_ms",
    "exit_code",
    "classify_ms",
    "collect_ms",
    "ac_lookup_ms",
    "find_missing_ms",
    "upload_ms",
    "queue_wait_ms",
    "remote_exec_ms",
    "download_ms",
    "local_exec_ms",
    "bytes_uploaded",
    "bytes_downloaded",
    "thin_target_bytes_avoided",
    "input_files",
    "output_files",
    "outcome",
    "fallback_reason",
    "cgu_sharded",
    "from_action_cache",
    "link_mode",
)

PHASE_FIELDS: tuple[str, ...] = (
    "classify_ms",
    "collect_ms",
    "ac_lookup_ms",
    "find_missing_ms",
    "upload_ms",
    "queue_wait_ms",
    "remote_exec_ms",
    "download_ms",
    "local_exec_ms",
)

CANONICAL_OUTCOMES: tuple[str, ...] = (
    "remote_hit",
    "remote_miss",
    "sharded",
    "local_fallback",
    "local_only",
    "disabled",
    "error",
)

NON_REMOTE_AUDIT_OUTCOMES = frozenset(
    ("local_fallback", "local_only", "disabled", "error")
)

_VM_RSS_RE = re.compile(r"^VmRSS:\s+(\d+)\s+kB\b", re.MULTILINE)
_MEMINFO_LINE_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s+kB\b")


def read_proc_cpu_snapshot(stat_path: str = "/proc/stat") -> tuple[int, int]:
    """Reads aggregate CPU (idle_ticks, total_ticks) from /proc/stat."""
    with open(stat_path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("cpu "):
                parts = line.split()[1:]
                vals = [int(p) for p in parts]
                total = sum(vals)
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                return idle, total
    raise ValueError(f"Missing aggregate 'cpu ' line in {stat_path}")


def read_proc_net_snapshot(net_dev_path: str = "/proc/net/dev") -> tuple[int, int]:
    """Reads total (rx_bytes, tx_bytes) across all non-loopback interfaces."""
    rx_total = 0
    tx_total = 0
    with open(net_dev_path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    for line in lines[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        fields = rest.split()
        if len(fields) >= 9:
            rx_total += int(fields[0])
            tx_total += int(fields[8])
    return rx_total, tx_total


def read_proc_mem_used_mib(meminfo_path: str = "/proc/meminfo") -> float:
    """Reads used memory in MiB from /proc/meminfo."""
    values: dict[str, int] = {}
    with open(meminfo_path, "r", encoding="utf-8") as fh:
        for line in fh:
            match = _MEMINFO_LINE_RE.match(line)
            if match:
                values[match.group(1)] = int(match.group(2))
    mem_total = values.get("MemTotal", 0)
    if "MemAvailable" in values:
        used_kb = max(0, mem_total - values["MemAvailable"])
    else:
        mem_free = values.get("MemFree", 0)
        buffers = values.get("Buffers", 0)
        cached = values.get("Cached", 0)
        used_kb = max(0, mem_total - mem_free - buffers - cached)
    return used_kb / 1024.0


def classify_proc_role(argv: list[str], proc_name: str = "shardc") -> str | None:
    """Classifies a process argv into coordinator, worker, daemon, rustc, or None."""
    if not argv:
        return None
    exe = os.path.basename(argv[0])
    if exe == proc_name:
        idx = 1
        while idx < len(argv):
            tok = argv[idx]
            if tok == "--config":
                idx += 2
                continue
            if tok.startswith("--config=") or tok in (
                "--no-cache",
                "--thin-target",
                "--no-thin-target",
            ):
                idx += 1
                continue
            break
        if idx < len(argv) and argv[idx] in ("coordinator", "worker", "daemon"):
            return argv[idx]
        return None
    if exe == "rustc":
        return "rustc"
    return None


def scan_proc_rss_mib(
    proc_root: str = "/proc", proc_name: str = "shardc"
) -> dict[str, float]:
    """Scans /proc/[0-9]+/{cmdline,status} and sums VmRSS MiB by process role."""
    rss_by_role: dict[str, float] = {
        "coordinator_rss_mib": 0.0,
        "worker_rss_mib": 0.0,
        "daemon_rss_mib": 0.0,
        "rustc_rss_mib": 0.0,
    }
    try:
        entries = os.scandir(proc_root)
    except OSError:
        return rss_by_role

    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            cmdline_path = os.path.join(entry.path, "cmdline")
            status_path = os.path.join(entry.path, "status")
            try:
                with open(cmdline_path, "r", encoding="utf-8", errors="replace") as fh:
                    raw_cmd = fh.read()
                argv = [tok for tok in raw_cmd.split("\0") if tok]
                role = classify_proc_role(argv, proc_name=proc_name)
                if role is None:
                    continue
                with open(status_path, "r", encoding="utf-8", errors="replace") as fh:
                    status_text = fh.read()
                match = _VM_RSS_RE.search(status_text)
                if match:
                    rss_mib = int(match.group(1)) / 1024.0
                    rss_by_role[f"{role}_rss_mib"] += rss_mib
            except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
                continue
    return rss_by_role


def run_sample_sys(
    out_path: Path,
    interval: float = 1.0,
    duration: float | None = None,
    proc_name: str = "shardc",
) -> int:
    """Samples Linux /proc CPU, memory, network, and process RSS to JSONL."""
    if interval <= 0:
        raise ValueError("--interval must be > 0")
    if duration is not None and duration < 0:
        raise ValueError("--duration must be >= 0")

    if out_path.parent and str(out_path.parent) != ".":
        out_path.parent.mkdir(parents=True, exist_ok=True)

    stop_requested = False

    def _handle_stop(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    try:
        prev_idle, prev_total = read_proc_cpu_snapshot()
        prev_rx, prev_tx = read_proc_net_snapshot()
        prev_mono = time.monotonic()
        deadline = (prev_mono + duration) if duration is not None else None

        with open(out_path, "w", encoding="utf-8") as out_fh:
            while not stop_requested:
                now_mono = time.monotonic()
                if deadline is not None:
                    remaining = deadline - now_mono
                    if remaining <= 0:
                        break
                    sleep_s = min(interval, remaining)
                else:
                    sleep_s = interval

                # Sleep in short slices so SIGINT/SIGTERM wakes cleanly.
                sleep_end = now_mono + sleep_s
                while not stop_requested:
                    left = sleep_end - time.monotonic()
                    if left <= 0:
                        break
                    time.sleep(min(left, 0.05))

                if stop_requested:
                    break

                cur_idle, cur_total = read_proc_cpu_snapshot()
                cur_rx, cur_tx = read_proc_net_snapshot()
                cur_mono = time.monotonic()
                dt = cur_mono - prev_mono

                total_delta = cur_total - prev_total
                idle_delta = cur_idle - prev_idle
                if total_delta > 0:
                    busy_pct = 100.0 * (total_delta - idle_delta) / total_delta
                    busy_pct = max(0.0, min(100.0, busy_pct))
                else:
                    busy_pct = 0.0

                if dt > 0:
                    rx_mb_s = max(0, cur_rx - prev_rx) / dt / 1_000_000.0
                    tx_mb_s = max(0, cur_tx - prev_tx) / dt / 1_000_000.0
                else:
                    rx_mb_s = 0.0
                    tx_mb_s = 0.0

                mem_used_mib = read_proc_mem_used_mib()
                rss = scan_proc_rss_mib(proc_name=proc_name)

                sample = {
                    "ts_unix_ms": int(time.time() * 1000),
                    "cpu_busy_pct": round(busy_pct, 2),
                    "mem_used_mib": round(mem_used_mib, 2),
                    "net_rx_mb_s": round(rx_mb_s, 4),
                    "net_tx_mb_s": round(tx_mb_s, 4),
                    "coordinator_rss_mib": round(rss["coordinator_rss_mib"], 2),
                    "worker_rss_mib": round(rss["worker_rss_mib"], 2),
                    "daemon_rss_mib": round(rss["daemon_rss_mib"], 2),
                    "rustc_rss_mib": round(rss["rustc_rss_mib"], 2),
                }
                out_fh.write(json.dumps(sample) + "\n")
                out_fh.flush()

                prev_idle, prev_total = cur_idle, cur_total
                prev_rx, prev_tx = cur_rx, cur_tx
                prev_mono = cur_mono
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    return 0


def parse_trace_jsonl(trace_path: Path) -> tuple[list[dict[str, Any]], int]:
    """Parses TraceRecord JSONL, returning (records, malformed_line_count)."""
    records: list[dict[str, Any]] = []
    malformed = 0
    with open(trace_path, "r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(obj, dict):
                malformed += 1
                continue
            records.append(obj)
    return records, malformed


def parse_sys_jsonl(sys_path: Path) -> list[dict[str, Any]]:
    """Parses system telemetry JSONL records."""
    samples: list[dict[str, Any]] = []
    with open(sys_path, "r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                samples.append(obj)
    return samples


def _rmeta_unlock_weight(unit: dict[str, Any]) -> float:
    """Extracts the rmeta-unlock edge weight for a Cargo UNIT_DATA unit."""
    rmeta_time = unit.get("rmeta_time")
    if rmeta_time is not None:
        return float(rmeta_time)
    sections = unit.get("sections")
    if isinstance(sections, dict) and "frontend" in sections:
        fe = sections["frontend"]
        if isinstance(fe, (list, tuple)) and len(fe) >= 2:
            return float(fe[1])
        if isinstance(fe, dict) and "end" in fe:
            return float(fe["end"])
    return float(unit["duration"])


def extract_cargo_unit_data(html: str) -> list[dict[str, Any]]:
    """Extracts the UNIT_DATA JSON array from Cargo --timings HTML via raw_decode."""
    marker = "const UNIT_DATA ="
    idx = html.find(marker)
    if idx == -1:
        raise ValueError("Could not find 'const UNIT_DATA =' in timings HTML")
    start_idx = idx + len(marker)
    length = len(html)
    while start_idx < length and html[start_idx].isspace():
        start_idx += 1
    units, _ = json.JSONDecoder().raw_decode(html, start_idx)
    if not isinstance(units, list):
        raise ValueError("UNIT_DATA did not decode to a JSON list")
    return units


def compute_cargo_critical_path(units: list[dict[str, Any]]) -> dict[str, Any]:
    """Computes exact pipelined DAG critical path in seconds across Cargo units."""
    if not units:
        return {
            "unit_count": 0,
            "critical_path_s": 0.0,
            "total_unit_duration_s": 0.0,
            "critical_units": [],
        }

    units_by_id: dict[Any, dict[str, Any]] = {u["i"]: u for u in units}
    adj: dict[Any, list[tuple[Any, float]]] = {uid: [] for uid in units_by_id}
    indegree: dict[Any, int] = {uid: 0 for uid in units_by_id}

    for uid, unit in units_by_id.items():
        full_dur = float(unit["duration"])
        for v in unit.get("unlocked_units") or []:
            if v in units_by_id:
                adj[uid].append((v, full_dur))
                indegree[v] += 1
        rmeta_w = _rmeta_unlock_weight(unit)
        for v in unit.get("unlocked_rmeta_units") or []:
            if v in units_by_id:
                adj[uid].append((v, rmeta_w))
                indegree[v] += 1

    earliest_start: dict[Any, float] = {uid: 0.0 for uid in units_by_id}
    predecessor: dict[Any, Any] = {uid: None for uid in units_by_id}
    queue: deque[Any] = deque(uid for uid, deg in indegree.items() if deg == 0)
    visited = 0

    while queue:
        u = queue.popleft()
        visited += 1
        u_start = earliest_start[u]
        for v, weight in adj[u]:
            cand = u_start + weight
            if cand > earliest_start[v]:
                earliest_start[v] = cand
                predecessor[v] = u
            indegree[v] -= 1
            if indegree[v] == 0:
                queue.append(v)

    if visited != len(units_by_id):
        raise ValueError("Cycle detected in Cargo UNIT_DATA dependency graph")

    end_uid = max(
        units_by_id,
        key=lambda uid: earliest_start[uid] + float(units_by_id[uid]["duration"]),
    )
    critical_path_s = earliest_start[end_uid] + float(units_by_id[end_uid]["duration"])

    chain: list[str] = []
    cur: Any = end_uid
    while cur is not None:
        u_obj = units_by_id[cur]
        name = str(u_obj.get("name", cur))
        target = str(u_obj.get("target", ""))
        label = f"{name} ({target.strip()})" if target.strip() else name
        chain.append(label)
        cur = predecessor[cur]
    chain.reverse()

    total_unit_duration_s = sum(float(u["duration"]) for u in units)
    return {
        "unit_count": len(units),
        "critical_path_s": critical_path_s,
        "total_unit_duration_s": total_unit_duration_s,
        "critical_units": chain,
    }


def _compute_concurrency(records: list[dict[str, Any]]) -> tuple[int, float]:
    """Computes (peak_concurrent, avg_concurrent) from trace start_unix_ms + total_ms."""
    if not records:
        return 0, 0.0

    min_start = min(int(r.get("start_unix_ms", 0)) for r in records)
    max_end = max(
        int(r.get("start_unix_ms", 0)) + int(r.get("total_ms", 0)) for r in records
    )
    wall_span_ms = max(0, max_end - min_start)
    sum_total_ms = sum(int(r.get("total_ms", 0)) for r in records)
    avg_conc = (sum_total_ms / wall_span_ms) if wall_span_ms > 0 else 0.0

    events: list[tuple[int, int]] = []
    for r in records:
        start = int(r.get("start_unix_ms", 0))
        dur = int(r.get("total_ms", 0))
        if dur > 0:
            events.append((start, 1))
            events.append((start + dur, -1))

    if not events:
        return 1, avg_conc

    # Process end events (-1) before start events (+1) at identical timestamps.
    events.sort(key=lambda item: (item[0], item[1]))
    cur = 0
    peak = 0
    for _, delta in events:
        cur += delta
        if cur > peak:
            peak = cur
    return peak, avg_conc


def _dominant_phase(record: dict[str, Any]) -> str:
    """Returns the dominant phase name for a TraceRecord."""
    total_ms = int(record.get("total_ms", 0))
    phase_sum = 0
    best_name = "other"
    best_val = -1
    for key in PHASE_FIELDS:
        val = int(record.get(key, 0))
        phase_sum += val
        if val > best_val:
            best_val = val
            best_name = key[:-3]  # strip "_ms"
    other_ms = max(0, total_ms - phase_sum)
    if other_ms > best_val or best_val <= 0:
        return "other"
    return best_name


def _fmt_bytes(num_bytes: int) -> str:
    """Formats byte counts cleanly with MiB/GiB alongside exact bytes."""
    if num_bytes >= 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 ** 3):.2f} GiB ({num_bytes:,} B)"
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 ** 2):.2f} MiB ({num_bytes:,} B)"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.2f} KiB ({num_bytes:,} B)"
    return f"{num_bytes:,} B"


def _fmt_ms(ms: int) -> str:
    return f"{ms:,} ms ({ms / 1000.0:.2f} s)"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def build_diagnostic_report(
    records: list[dict[str, Any]],
    title: str = "shardc Diagnostic Report",
    cargo_cp: dict[str, Any] | None = None,
    sys_samples: list[dict[str, Any]] | None = None,
    malformed_lines: int = 0,
) -> str:
    """Builds the correlated Markdown diagnostic report."""
    lines: list[str] = [f"# {title}", ""]
    if malformed_lines > 0:
        lines.append(
            f"> Note: skipped {malformed_lines} malformed JSONL line(s) while parsing trace."
        )
        lines.append("")

    total_invocations = len(records)
    outcome_counts: dict[str, int] = defaultdict(int)
    for rec in records:
        outcome_counts[str(rec.get("outcome", "unknown"))] += 1

    if records:
        min_start = min(int(r.get("start_unix_ms", 0)) for r in records)
        max_end = max(
            int(r.get("start_unix_ms", 0)) + int(r.get("total_ms", 0)) for r in records
        )
        wall_span_ms = max(0, max_end - min_start)
    else:
        wall_span_ms = 0

    sum_crate_ms = sum(int(r.get("total_ms", 0)) for r in records)
    effective_parallelism = (sum_crate_ms / wall_span_ms) if wall_span_ms > 0 else 0.0
    total_uploaded = sum(int(r.get("bytes_uploaded", 0)) for r in records)
    total_downloaded = sum(int(r.get("bytes_downloaded", 0)) for r in records)
    total_thin_target_avoided = sum(int(r.get("thin_target_bytes_avoided", 0)) for r in records)

    # 1. Summary Table
    lines.extend(
        [
            "## 1. Summary",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Total invocations | {total_invocations:,} |",
            f"| Wall span | {_fmt_ms(wall_span_ms)} |",
            f"| Sum of crate durations | {_fmt_ms(sum_crate_ms)} |",
            f"| Effective parallelism | {effective_parallelism:.2f}x |",
            f"| Bytes uploaded | {_fmt_bytes(total_uploaded)} |",
            f"| Bytes downloaded | {_fmt_bytes(total_downloaded)} |",
            f"| Thin ./target bytes avoided | {_fmt_bytes(total_thin_target_avoided)} |",
            "",
            "### Outcome Breakdown",
            "",
            "| Outcome | Count | Share |",
            "|---|---:|---:|",
        ]
    )
    extra_outcomes = sorted(
        k for k in outcome_counts if k not in CANONICAL_OUTCOMES
    )
    for outcome in (*CANONICAL_OUTCOMES, *extra_outcomes):
        cnt = outcome_counts.get(outcome, 0)
        pct = (100.0 * cnt / total_invocations) if total_invocations > 0 else 0.0
        lines.append(f"| `{outcome}` | {cnt:,} | {pct:.1f}% |")
    lines.append("")

    # 2. Phase Time Budget
    phase_totals_ms: dict[str, int] = {k: 0 for k in PHASE_FIELDS}
    other_total_ms = 0
    for rec in records:
        p_sum = 0
        for key in PHASE_FIELDS:
            val = int(rec.get(key, 0))
            phase_totals_ms[key] += val
            p_sum += val
        other_total_ms += max(0, int(rec.get("total_ms", 0)) - p_sum)

    lines.extend(
        [
            "## 2. Phase Time Budget",
            "",
            "| Phase | Aggregate Time (s) | Aggregate Time (ms) | % of Total Crate Time |",
            "|---|---:|---:|---:|",
        ]
    )
    for key in PHASE_FIELDS:
        ms = phase_totals_ms[key]
        pct = (100.0 * ms / sum_crate_ms) if sum_crate_ms > 0 else 0.0
        lines.append(f"| `{key}` | {ms / 1000.0:.3f} | {ms:,} | {pct:.1f}% |")
    other_pct = (100.0 * other_total_ms / sum_crate_ms) if sum_crate_ms > 0 else 0.0
    lines.append(
        f"| `other_ms` | {other_total_ms / 1000.0:.3f} | {other_total_ms:,} | {other_pct:.1f}% |"
    )
    lines.append("")

    # 3. Top 15 Slowest Crates
    top15 = sorted(records, key=lambda r: int(r.get("total_ms", 0)), reverse=True)[:15]
    lines.extend(
        [
            "## 3. Top 15 Slowest Crates",
            "",
            "| Crate | Type | Outcome | Total (ms) | Dominant Phase | Remote (ms) | Upload (ms) | Download (ms) | Queue (ms) | Local (ms) | Uploaded (B) | Downloaded (B) | Thin ./target Avoided (B) |",
            "|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for rec in top15:
        cname = _md_escape(str(rec.get("crate_name") or "<unnamed>"))
        ctype = _md_escape(str(rec.get("crate_type") or "-"))
        outcome = _md_escape(str(rec.get("outcome") or "-"))
        dom = _dominant_phase(rec)
        lines.append(
            f"| `{cname}` | `{ctype}` | `{outcome}` | {int(rec.get('total_ms', 0)):,} | "
            f"`{dom}` | {int(rec.get('remote_exec_ms', 0)):,} | "
            f"{int(rec.get('upload_ms', 0)):,} | {int(rec.get('download_ms', 0)):,} | "
            f"{int(rec.get('queue_wait_ms', 0)):,} | {int(rec.get('local_exec_ms', 0)):,} | "
            f"{int(rec.get('bytes_uploaded', 0)):,} | {int(rec.get('bytes_downloaded', 0)):,} | "
            f"{int(rec.get('thin_target_bytes_avoided', 0)):,} |"
        )
    if not top15:
        lines.append("| *(no records)* | - | - | 0 | - | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |")
    lines.append("")

    # 4. Fallback & Local-Only Audit
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        outcome = str(rec.get("outcome", "unknown"))
        reason_raw = rec.get("fallback_reason")
        if outcome not in NON_REMOTE_AUDIT_OUTCOMES and reason_raw is None:
            continue
        reason = str(reason_raw) if reason_raw is not None else "<none>"
        key = (outcome, reason)
        entry = grouped.get(key)
        if entry is None:
            entry = {"count": 0, "sum_ms": 0, "examples": []}
            grouped[key] = entry
        entry["count"] += 1
        entry["sum_ms"] += int(rec.get("total_ms", 0))
        cname = str(rec.get("crate_name") or "<unnamed>")
        if cname not in entry["examples"] and len(entry["examples"]) < 5:
            entry["examples"].append(cname)

    sorted_audit = sorted(
        grouped.items(), key=lambda kv: kv[1]["sum_ms"], reverse=True
    )
    lines.extend(
        [
            "## 4. Fallback & Local-Only Audit",
            "",
            "| Outcome | Fallback Reason | Count | Total Time (ms) | Example Crates (up to 5) |",
            "|---|---|---:|---:|---|",
        ]
    )
    for (outcome, reason), info in sorted_audit:
        examples_str = ", ".join(f"`{_md_escape(c)}`" for c in info["examples"])
        lines.append(
            f"| `{_md_escape(outcome)}` | `{_md_escape(reason)}` | {info['count']:,} | "
            f"{info['sum_ms']:,} | {examples_str} |"
        )
    if not sorted_audit:
        lines.append("| *(none)* | - | 0 | 0 | - |")
    lines.append("")

    # 5. Critical Path & Concurrency
    peak_conc, avg_conc = _compute_concurrency(records)
    if cargo_cp is not None:
        cp_ms = cargo_cp["critical_path_s"] * 1000.0
        cp_source = (
            f"Cargo `--timings` DAG ({cargo_cp['unit_count']} units)"
        )
    else:
        cp_ms = float(max((int(r.get("total_ms", 0)) for r in records), default=0))
        cp_source = "Max single-crate `total_ms` (no `--timings-html` provided)"

    wall_vs_cp = (wall_span_ms / cp_ms) if cp_ms > 0 else 0.0
    lines.extend(
        [
            "## 5. Critical Path & Concurrency",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Critical path source | {cp_source} |",
            f"| Amdahl lower bound (critical path) | {cp_ms / 1000.0:.3f} s ({cp_ms:,.1f} ms) |",
            f"| Wall span vs critical path ratio | {wall_vs_cp:.2f}x |",
            f"| Peak concurrent `rustc` invocations | {peak_conc:,} |",
            f"| Average concurrent `rustc` invocations | {avg_conc:.2f} |",
        ]
    )
    if cargo_cp is not None and cargo_cp.get("critical_units"):
        chain_preview = " -> ".join(
            f"`{_md_escape(u)}`" for u in cargo_cp["critical_units"][:10]
        )
        if len(cargo_cp["critical_units"]) > 10:
            chain_preview += f" -> ... ({len(cargo_cp['critical_units'])} total)"
        lines.append(f"| Critical chain | {chain_preview} |")
    lines.append("")

    # 6. System Telemetry (optional)
    if sys_samples is not None:
        lines.extend(["## 6. System Telemetry", ""])
        if not sys_samples:
            lines.append("*(No system telemetry samples recorded.)*")
            lines.append("")
        else:
            n = len(sys_samples)
            cpu_vals = [float(s.get("cpu_busy_pct", 0.0)) for s in sys_samples]
            mem_vals = [float(s.get("mem_used_mib", 0.0)) for s in sys_samples]
            rx_vals = [float(s.get("net_rx_mb_s", 0.0)) for s in sys_samples]
            tx_vals = [float(s.get("net_tx_mb_s", 0.0)) for s in sys_samples]
            coord_rss = [float(s.get("coordinator_rss_mib", 0.0)) for s in sys_samples]
            worker_rss = [float(s.get("worker_rss_mib", 0.0)) for s in sys_samples]
            daemon_rss = [float(s.get("daemon_rss_mib", 0.0)) for s in sys_samples]
            rustc_rss = [float(s.get("rustc_rss_mib", 0.0)) for s in sys_samples]

            lines.extend(
                [
                    "| Metric | Average | Peak |",
                    "|---|---:|---:|",
                    f"| Samples | {n:,} | - |",
                    f"| CPU busy % | {sum(cpu_vals) / n:.1f}% | {max(cpu_vals):.1f}% |",
                    f"| System memory used (MiB) | {sum(mem_vals) / n:.1f} | {max(mem_vals):.1f} |",
                    f"| Network RX (MB/s) | {sum(rx_vals) / n:.3f} | {max(rx_vals):.3f} |",
                    f"| Network TX (MB/s) | {sum(tx_vals) / n:.3f} | {max(tx_vals):.3f} |",
                    f"| `coordinator` RSS (MiB) | {sum(coord_rss) / n:.1f} | {max(coord_rss):.1f} |",
                    f"| `worker` RSS (MiB) | {sum(worker_rss) / n:.1f} | {max(worker_rss):.1f} |",
                    f"| `daemon` RSS (MiB) | {sum(daemon_rss) / n:.1f} | {max(daemon_rss):.1f} |",
                    f"| `rustc` RSS (MiB) | {sum(rustc_rss) / n:.1f} | {max(rustc_rss):.1f} |",
                    "",
                ]
            )

    return "\n".join(lines)


def run_analyze(
    trace_path: Path,
    timings_html: Path | None = None,
    sys_log: Path | None = None,
    title: str | None = None,
    out_path: Path | None = None,
) -> int:
    """Runs the `analyze` subcommand."""
    records, malformed = parse_trace_jsonl(trace_path)
    cargo_cp: dict[str, Any] | None = None
    if timings_html is not None:
        html_text = timings_html.read_text(encoding="utf-8")
        units = extract_cargo_unit_data(html_text)
        cargo_cp = compute_cargo_critical_path(units)

    sys_samples: list[dict[str, Any]] | None = None
    if sys_log is not None:
        sys_samples = parse_sys_jsonl(sys_log)

    report_title = title or f"Diagnostic Report: {trace_path.name}"
    report = build_diagnostic_report(
        records=records,
        title=report_title,
        cargo_cp=cargo_cp,
        sys_samples=sys_samples,
        malformed_lines=malformed,
    )

    if out_path is not None:
        if out_path.parent and str(out_path.parent) != ".":
            out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
        if not report.endswith("\n"):
            sys.stdout.write("\n")
    return 0


class BenchDiagnoseSelfTests(unittest.TestCase):
    """Built-in self-test suite for bench_diagnose.py."""

    @staticmethod
    def _make_record(**overrides: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "crate_name": "demo_crate",
            "crate_type": "lib",
            "opt_level": "2",
            "target_triple": "x86_64-unknown-linux-gnu",
            "is_build_script": False,
            "is_proc_macro": False,
            "pid": 1234,
            "start_unix_ms": 1_700_000_000_000,
            "total_ms": 100,
            "exit_code": 0,
            "classify_ms": 2,
            "collect_ms": 8,
            "ac_lookup_ms": 0,
            "find_missing_ms": 5,
            "upload_ms": 10,
            "queue_wait_ms": 15,
            "remote_exec_ms": 40,
            "download_ms": 10,
            "local_exec_ms": 0,
            "bytes_uploaded": 1024,
            "bytes_downloaded": 2048,
            "thin_target_bytes_avoided": 4096,
            "input_files": 12,
            "output_files": 2,
            "outcome": "remote_miss",
            "fallback_reason": None,
            "cgu_sharded": False,
            "from_action_cache": False,
            "link_mode": "worker_native_libc",
        }
        rec.update(overrides)
        return rec

    def test_trace_record_schema_has_exact_29_fields(self) -> None:
        self.assertEqual(len(TRACE_RECORD_FIELDS), 29)
        rec = self._make_record()
        self.assertEqual(tuple(rec.keys()), TRACE_RECORD_FIELDS)

    def test_ac_lookup_ms_budget_and_legacy_trace_compat(self) -> None:
        rec_new = self._make_record(
            crate_name="warm_hit",
            total_ms=100,
            classify_ms=2,
            collect_ms=8,
            ac_lookup_ms=25,
            find_missing_ms=0,
            upload_ms=0,
            queue_wait_ms=0,
            remote_exec_ms=0,
            download_ms=15,
            outcome="remote_hit",
            from_action_cache=True,
        )
        rec_legacy = self._make_record(
            crate_name="legacy_rec",
            total_ms=100,
            classify_ms=2,
            collect_ms=8,
            find_missing_ms=10,
            upload_ms=10,
            queue_wait_ms=10,
            remote_exec_ms=40,
            download_ms=10,
        )
        rec_legacy.pop("ac_lookup_ms")

        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "trace.jsonl"
            with open(trace_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(rec_new) + "\n")
                fh.write(json.dumps(rec_legacy) + "\n")
            parsed, malformed = parse_trace_jsonl(trace_path)
            self.assertEqual(malformed, 0)
            self.assertEqual(len(parsed), 2)
            report = build_diagnostic_report(parsed, title="AC Lookup Test")
            self.assertIn("| `ac_lookup_ms` | 0.025 | 25 |", report)
            # other_ms: (100 - (2+8+25+15)) + (100 - (2+8+0+10+10+10+40+10)) = 50 + 10 = 60 ms
            self.assertIn("| `other_ms` | 0.060 | 60 |", report)

    def test_trace_parsing_summary_phase_budget_and_top15(self) -> None:
        base_t = 1_700_000_000_000
        records = []
        # Create 18 crates with distinct durations to test Top 15 sorting + clamping
        for idx in range(18):
            dur = (idx + 1) * 100
            records.append(
                self._make_record(
                    crate_name=f"crate_{idx:02d}",
                    start_unix_ms=base_t + idx * 50,
                    total_ms=dur,
                    classify_ms=5,
                    collect_ms=10,
                    find_missing_ms=5,
                    upload_ms=20,
                    queue_wait_ms=10,
                    remote_exec_ms=dur - 70,
                    download_ms=10,
                    local_exec_ms=0,
                    bytes_uploaded=100 * (idx + 1),
                    bytes_downloaded=200 * (idx + 1),
                    thin_target_bytes_avoided=300 * (idx + 1),
                    outcome="remote_hit" if idx % 2 == 0 else "remote_miss",
                    from_action_cache=(idx % 2 == 0),
                )
            )
        # Add one record whose phases sum to > total_ms so per-record other_ms clamps to 0
        records.append(
            self._make_record(
                crate_name="overlapped_hedge",
                start_unix_ms=base_t,
                total_ms=50,
                remote_exec_ms=40,
                local_exec_ms=40,
                outcome="local_fallback",
                fallback_reason="speculative_hedge_won",
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "trace.jsonl"
            with open(trace_path, "w", encoding="utf-8") as fh:
                for rec in records:
                    fh.write(json.dumps(rec) + "\n")
                fh.write("\n")  # blank line ignored

            parsed, malformed = parse_trace_jsonl(trace_path)
            self.assertEqual(malformed, 0)
            self.assertEqual(len(parsed), 19)

            report = build_diagnostic_report(parsed, title="Synthetic Test")
            self.assertIn("## 1. Summary", report)
            self.assertIn("| Total invocations | 19 |", report)
            self.assertIn("| `remote_hit` | 9 |", report)
            self.assertIn("| `remote_miss` | 9 |", report)
            self.assertIn("| `local_fallback` | 1 |", report)
            self.assertIn("## 2. Phase Time Budget", report)
            # Each of the first 18 records has other_ms = 10; 19th clamps to 0 -> 180 ms total
            self.assertIn("| `other_ms` | 0.180 | 180 |", report)
            self.assertIn("## 3. Top 15 Slowest Crates", report)
            self.assertIn("`crate_17`", report)
            self.assertIn("`crate_03`", report)
            # Slowest 15 are crate_17..crate_03; crate_02 (300ms) is excluded from top 15
            top15_section = report.split("## 3. Top 15 Slowest Crates")[1].split(
                "## 4. Fallback"
            )[0]
            self.assertNotIn("`crate_02`", top15_section)
            self.assertNotIn("`crate_01`", top15_section)
            self.assertNotIn("`crate_00`", top15_section)

    def test_dominant_phase_and_concurrency_sweep(self) -> None:
        r1 = self._make_record(
            crate_name="a", start_unix_ms=1000, total_ms=200, remote_exec_ms=150
        )
        r2 = self._make_record(
            crate_name="b", start_unix_ms=1100, total_ms=200, upload_ms=160, remote_exec_ms=10
        )
        r3 = self._make_record(
            crate_name="c",
            start_unix_ms=1300,  # starts right when r2 ends -> does not overlap r2
            total_ms=100,
            classify_ms=0,
            collect_ms=0,
            find_missing_ms=0,
            upload_ms=0,
            queue_wait_ms=0,
            remote_exec_ms=0,
            download_ms=0,
            local_exec_ms=0,
        )
        self.assertEqual(_dominant_phase(r1), "remote_exec")
        self.assertEqual(_dominant_phase(r2), "upload")
        self.assertEqual(_dominant_phase(r3), "other")

        peak, avg = _compute_concurrency([r1, r2, r3])
        self.assertEqual(peak, 2)
        # sum = 500ms over wall span [1000, 1400] = 400ms -> 1.25
        self.assertAlmostEqual(avg, 1.25, places=6)

    def test_fallback_audit_grouping_and_example_cap(self) -> None:
        records = [
            self._make_record(
                crate_name=f"bs_{i}",
                is_build_script=True,
                outcome="local_only",
                fallback_reason="build script",
                total_ms=100,
                remote_exec_ms=0,
                local_exec_ms=90,
            )
            for i in range(7)
        ] + [
            self._make_record(
                crate_name="fb_1",
                outcome="local_fallback",
                fallback_reason="input_collection_failed",
                total_ms=1000,
                remote_exec_ms=0,
                local_exec_ms=950,
            ),
            self._make_record(
                crate_name="ok_remote",
                outcome="remote_hit",
                fallback_reason=None,
                total_ms=50,
            ),
        ]
        report = build_diagnostic_report(records)
        audit = report.split("## 4. Fallback & Local-Only Audit")[1].split(
            "## 5. Critical Path"
        )[0]
        # input_collection_failed (1000ms) sorted before build script (700ms)
        self.assertLess(
            audit.index("input_collection_failed"), audit.index("build script")
        )
        self.assertIn("`bs_0`, `bs_1`, `bs_2`, `bs_3`, `bs_4`", audit)
        self.assertNotIn("`bs_5`", audit)
        self.assertNotIn("ok_remote", audit)

    def test_cargo_unit_data_raw_decode_and_critical_path(self) -> None:
        unit_data = [
            {
                "i": 0,
                "name": "dep_rmeta",
                "target": " lib",
                "duration": 7.0,
                "rmeta_time": 3.0,
                "unlocked_rmeta_units": [1],
                "unlocked_units": [2],
            },
            {
                "i": 1,
                "name": "mid_sections_list",
                "target": " lib",
                "duration": 6.0,
                "rmeta_time": None,
                "sections": {"frontend": [0.0, 2.5]},
                "unlocked_rmeta_units": [3],
                "unlocked_units": [],
            },
            {
                "i": 2,
                "name": "side_bin",
                "target": " bin",
                "duration": 5.0,
                "unlocked_rmeta_units": [],
                "unlocked_units": [],
            },
            {
                "i": 3,
                "name": "leaf_sections_dict",
                "target": " bin",
                "duration": 4.0,
                "sections": {"frontend": {"start": 0.0, "end": 1.5}},
                "unlocked_rmeta_units": [4],
                "unlocked_units": [],
            },
            {
                "i": 4,
                "name": "fallback_dur_edge",
                "target": " lib",
                "duration": 2.5,
                "unlocked_rmeta_units": [5],
                "unlocked_units": [],
            },
            {
                "i": 5,
                "name": "final_bin",
                "target": " bin",
                "duration": 1.5,
                "unlocked_rmeta_units": [],
                "unlocked_units": [],
            },
        ]
        # Include decoy JS braces/semicolons around UNIT_DATA to ensure raw_decode handles HTML cleanly.
        html = (
            "<html><head><script>const OTHER = {a: [1, 2];};</script></head>"
            f"<body><script>\nconst UNIT_DATA = {json.dumps(unit_data)};\n"
            "render(UNIT_DATA);</script></body></html>"
        )
        decoded = extract_cargo_unit_data(html)
        self.assertEqual(len(decoded), 6)
        cp = compute_cargo_critical_path(decoded)
        # Path 0 ->(3.0)-> 1 ->(2.5)-> 3 ->(1.5)-> 4 ->(2.5 fallback)-> 5 (+1.5 dur) = 11.0
        # vs 0 ->(7.0 full)-> 2 (+5.0 dur) = 12.0!
        self.assertAlmostEqual(cp["critical_path_s"], 12.0, places=6)

        # Verify pure rmeta pipelined chain without unit 2 exercises all 4 weight branches:
        # 3.0 (rmeta_time) + 2.5 (frontend list[1]) + 1.5 (frontend dict['end']) + 2.5 (duration fallback) + 1.5 = 11.0
        decoded_no_side = [u for u in decoded if u["i"] != 2]
        decoded_no_side[0]["unlocked_units"] = []
        cp_rmeta = compute_cargo_critical_path(decoded_no_side)
        self.assertAlmostEqual(cp_rmeta["critical_path_s"], 11.0, places=6)

    def test_classify_proc_role_handles_cli_flags_and_wrapper(self) -> None:
        self.assertEqual(
            classify_proc_role(["/usr/local/bin/shardc", "coordinator", "--listen", "0.0.0.0:9000"]),
            "coordinator",
        )
        self.assertEqual(
            classify_proc_role(
                [
                    "shardc",
                    "--config",
                    "/etc/mr.toml",
                    "--no-cache",
                    "--thin-target",
                    "worker",
                    "--coordinator",
                    "127.0.0.1:9000",
                ]
            ),
            "worker",
        )
        self.assertEqual(
            classify_proc_role(
                ["shardc", "--config=/etc/mr.toml", "--no-thin-target", "daemon"]
            ),
            "daemon",
        )
        # RUSTC_WRAPPER invocation must NOT match coordinator/worker/daemon even if --crate-name worker appears!
        self.assertIsNone(
            classify_proc_role(
                [
                    "shardc",
                    "/home/u/.rustup/toolchains/stable/bin/rustc",
                    "--crate-name",
                    "worker",
                    "--crate-type",
                    "lib",
                ]
            )
        )
        self.assertEqual(
            classify_proc_role(["/usr/bin/rustc", "--crate-name", "worker"]),
            "rustc",
        )

    def test_sample_sys_live_proc_and_full_analyze_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sys_path = Path(tmp) / "sys.jsonl"
            trace_path = Path(tmp) / "trace.jsonl"
            html_path = Path(tmp) / "cargo-timing.html"
            report_path = Path(tmp) / "report.md"

            rc = run_sample_sys(
                out_path=sys_path, interval=0.1, duration=0.25, proc_name="shardc"
            )
            self.assertEqual(rc, 0)
            sys_samples = parse_sys_jsonl(sys_path)
            self.assertGreaterEqual(len(sys_samples), 1)
            for s in sys_samples:
                for key in (
                    "ts_unix_ms",
                    "cpu_busy_pct",
                    "mem_used_mib",
                    "net_rx_mb_s",
                    "net_tx_mb_s",
                    "coordinator_rss_mib",
                    "worker_rss_mib",
                    "daemon_rss_mib",
                    "rustc_rss_mib",
                ):
                    self.assertIn(key, s)
                self.assertGreaterEqual(s["cpu_busy_pct"], 0.0)
                self.assertLessEqual(s["cpu_busy_pct"], 100.0)
                self.assertGreater(s["mem_used_mib"], 0.0)

            trace_records = [
                self._make_record(
                    crate_name="alpha",
                    start_unix_ms=1000,
                    total_ms=500,
                    remote_exec_ms=400,
                ),
                self._make_record(
                    crate_name="beta",
                    start_unix_ms=1200,
                    total_ms=600,
                    outcome="sharded",
                    cgu_sharded=True,
                    remote_exec_ms=450,
                ),
            ]
            with open(trace_path, "w", encoding="utf-8") as fh:
                for rec in trace_records:
                    fh.write(json.dumps(rec) + "\n")

            unit_data = [
                {
                    "i": 0,
                    "name": "alpha",
                    "target": " lib",
                    "duration": 0.4,
                    "rmeta_time": 0.2,
                    "unlocked_rmeta_units": [1],
                    "unlocked_units": [],
                },
                {
                    "i": 1,
                    "name": "beta",
                    "target": " bin",
                    "duration": 0.5,
                    "unlocked_rmeta_units": [],
                    "unlocked_units": [],
                },
            ]
            html_path.write_text(
                f"<script>const UNIT_DATA = {json.dumps(unit_data)};</script>",
                encoding="utf-8",
            )

            rc_analyze = run_analyze(
                trace_path=trace_path,
                timings_html=html_path,
                sys_log=sys_path,
                title="End-to-End Self-Test Report",
                out_path=report_path,
            )
            self.assertEqual(rc_analyze, 0)
            md = report_path.read_text(encoding="utf-8")
            for heading in (
                "# End-to-End Self-Test Report",
                "## 1. Summary",
                "## 2. Phase Time Budget",
                "## 3. Top 15 Slowest Crates",
                "## 4. Fallback & Local-Only Audit",
                "## 5. Critical Path & Concurrency",
                "## 6. System Telemetry",
            ):
                self.assertIn(heading, md)
            self.assertIn("Cargo `--timings` DAG (2 units)", md)
            self.assertIn("0.700 s", md)


def run_self_test() -> int:
    """Runs the built-in unittest suite."""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BenchDiagnoseSelfTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_diagnose.py",
        description="shardc Linux telemetry sampler and trace diagnostic analyzer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sys = sub.add_parser(
        "sample-sys",
        help="Sample 1-second Linux /proc CPU, memory, network, and RSS telemetry.",
    )
    p_sys.add_argument("--out", required=True, type=Path, help="Output JSONL path.")
    p_sys.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Sampling interval in seconds (default: 1.0).",
    )
    p_sys.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Optional total duration in seconds before exiting.",
    )
    p_sys.add_argument(
        "--procs",
        default="shardc",
        help="Binary basename for coordinator/worker/daemon classification (default: shardc).",
    )

    p_an = sub.add_parser(
        "analyze",
        help="Generate a correlated Markdown diagnostic report from trace JSONL.",
    )
    p_an.add_argument(
        "--trace", required=True, type=Path, help="Path to SHARDC_TRACE_FILE JSONL."
    )
    p_an.add_argument(
        "--timings-html",
        type=Path,
        default=None,
        help="Optional Cargo --timings HTML report for DAG critical-path calculation.",
    )
    p_an.add_argument(
        "--sys-log",
        type=Path,
        default=None,
        help="Optional JSONL emitted by `sample-sys`.",
    )
    p_an.add_argument(
        "--title", default=None, help="Optional Markdown report title."
    )
    p_an.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output Markdown file (defaults to stdout).",
    )

    sub.add_parser("self-test", help="Run built-in unittest verification suite.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "sample-sys":
        return run_sample_sys(
            out_path=args.out,
            interval=args.interval,
            duration=args.duration,
            proc_name=args.procs,
        )
    if args.command == "analyze":
        return run_analyze(
            trace_path=args.trace,
            timings_html=args.timings_html,
            sys_log=args.sys_log,
            title=args.title,
            out_path=args.out,
        )
    if args.command == "self-test":
        return run_self_test()
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
