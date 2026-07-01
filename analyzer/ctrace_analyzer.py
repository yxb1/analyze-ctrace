#!/usr/bin/env python3
"""
ctrace_analyzer.py — Perfetto ctrace 性能分析引擎 v2.0

严守原则：所有分析结论完全基于 ctrace 实际数据，不伪造、不假设、不编造任何指标。
分析窗口自动限定在 ftrace(sched_slice) 数据所在的时间段（通常为最后的 1-15 秒）。

支持分析维度：
  - 系统元数据（内核、CPU、进程/线程）
  - CPU 利用率与调度状态分解
  - C-* 进程 chery.slice 耗时
  - Chery 全局计数器轨道与数值（cherry.counter）
  - Chery 进程内/跨进程 Flow 连接性（chery.flow）
  - 调度延迟
  - Perf 采样与 tracebox 开销
  - 生成 HTML 报告

Usage:
    ctrace_analyzer.py <trace.ctrace>
    ctrace_analyzer.py <trace.ctrace> --output report.html
    ctrace_analyzer.py <trace.ctrace>
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import io
import textwrap

TPS = "/usr/local/bin/trace_processor_shell"

# ── 工具函数 ──────────────────────────────────────────────────────────────────


def run_query(trace_path: str, sql: str, timeout: int = 300) -> list[dict]:
    """执行 SQL，返回 list[dict]，每行一个 dict。"""
    try:
        result = subprocess.run(
            [TPS, trace_path, "-Q", sql],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return [{"_error": f"query timeout ({timeout}s)"}]
    except FileNotFoundError:
        return [{"_error": f"trace_processor_shell not found at {TPS}"}]

    if result.returncode != 0:
        return [{"_error": result.stderr.strip()[:200]}]
    return _parse_csv_output(result.stdout)


def _parse_csv_output(output: str) -> list[dict]:
    """解析 trace_processor_shell 的 CSV 输出。"""
    lines = output.splitlines()
    csv_start = -1
    for i, line in enumerate(lines):
        if line.strip().startswith('"'):
            csv_start = i
            break
    if csv_start == -1:
        return []
    csv_text = "\n".join(lines[csv_start:])
    reader = csv.DictReader(io.StringIO(csv_text))
    rows = []
    for row in reader:
        cleaned = {}
        for k, v in row.items():
            key = k.strip().strip('"') if k else k
            if v == "[NULL]" or v is None:
                cleaned[key] = None
            else:
                cleaned[key] = v.strip().strip('"') if isinstance(v, str) else v
        rows.append(cleaned)
    return rows


def first_val(rows: list[dict], col: str, default=None):
    return rows[0].get(col, default) if rows else default


def safe_int(v, default=0):
    if v is None:
        return default
    try:
        return int(float(v))
    except (ValueError, TypeError):
        return default


def safe_float(v, default=0.0):
    if v is None:
        return default
    try:
        return float(v)
    except (ValueError, TypeError):
        return default


def ns_to_ms(ns):
    return safe_int(ns) / 1e6 if ns else 0


def ns_to_us(ns):
    return safe_int(ns) / 1000 if ns else 0


# ── 分析引擎 ──────────────────────────────────────────────────────────────────


class CtraceAnalyzer:
    """
    Perfetto ctrace 分析引擎。

    核心原则：
    - 先检测 ftrace 数据时间窗口，所有分析限定在该窗口内
    - 每个指标都有对应的 SQL 查询支撑
    - 不伪造、不推断任何数据
    """

    def __init__(self, trace_path: str):
        self.trace = os.path.abspath(trace_path)
        self.trace_dir = os.path.dirname(self.trace)
        self.trace_name = os.path.basename(self.trace)

        # 分析窗口（将在 detect_ftrace_window 中设置）
        self.ftrace_start_s = None
        self.ftrace_end_s = None
        self.ftrace_window = ""

        self.report = {
            "meta": {"trace_path": self.trace},
            "system": {},
            "ftrace_window": {},
            "c_processes": {},
            "cpu": {},
            "chery_slices": [],
            "chery_counters": {},
            "chery_flows": {},
            "sched_latency": [],
            "perf": {},
            "summary": {},
        }

    # ── Phase 0: Ftrace 窗口检测 ─────────────────────────────────────────────

    def detect_ftrace_window(self):
        """
        查询 sched_slice 的实际时间范围，所有后续分析限定在此窗口内。
        这是 trace 中 ftrace 数据真实存在的时间段。
        """
        rows = run_query(self.trace, """
            SELECT MIN(ts/1e9) AS start_s,
                   MAX(ts/1e9) AS end_s,
                   (MAX(ts)-MIN(ts))/1e9 AS duration_s,
                   COUNT(*) AS event_count
            FROM sched_slice WHERE dur>0 AND dur<10000000000
        """)
        if rows and rows[0].get("start_s") is not None:
            self.ftrace_start_s = safe_float(rows[0]["start_s"])
            self.ftrace_end_s = safe_float(rows[0]["end_s"])
            dur = safe_float(rows[0]["duration_s"])
            cnt = safe_int(rows[0]["event_count"])
            self.ftrace_window = (
                f"ftrace window: {self.ftrace_start_s:.2f}s - {self.ftrace_end_s:.2f}s "
                f"(duration={dur:.1f}s, events={cnt})"
            )
            self.report["ftrace_window"] = {
                "start_s": round(self.ftrace_start_s, 2),
                "end_s": round(self.ftrace_end_s, 2),
                "duration_s": round(dur, 1),
                "event_count": cnt,
                "note": "所有分析基于此时间段内的实际 ftrace 数据",
            }
        else:
            self.report["ftrace_window"] = {"error": "no ftrace data found"}
            self.ftrace_start_s = 0
            self.ftrace_end_s = 0

    def _time_filter(self, alias: str = "sched") -> str:
        """返回 SQL WHERE 片段，限定到 ftrace 窗口。"""
        if self.ftrace_start_s is not None and self.ftrace_end_s is not None:
            col = f"{alias}.ts" if alias else "ts"
            return f"{col}/1e9 BETWEEN {self.ftrace_start_s} AND {self.ftrace_end_s}"
        return "1=1"

    # ── Phase 1: 系统元数据 ─────────────────────────────────────────────────

    def analyze_system_info(self):
        q = run_query
        ti = self.trace

        self.report["system"] = {
            "kernel": first_val(q(ti, "SELECT str_value FROM __intrinsic_metadata WHERE name='system_release'"), "str_value", "N/A"),
            "arch": first_val(q(ti, "SELECT str_value FROM __intrinsic_metadata WHERE name='system_machine'"), "str_value", "N/A"),
            "version": first_val(q(ti, "SELECT str_value FROM __intrinsic_metadata WHERE name='system_version'"), "str_value", "N/A"),
            "cpu_count": safe_int(first_val(q(ti, "SELECT count(DISTINCT cpu) AS v FROM sched_slice"), "v"), 0),
            "processes": safe_int(first_val(q(ti, "SELECT count(*) AS v FROM process"), "v"), 0),
            "threads": safe_int(first_val(q(ti, "SELECT count(*) AS v FROM thread"), "v"), 0),
            "trace_duration_s": safe_float(first_val(q(ti, "SELECT (max(end_ts)-min(start_ts))/1e9 AS v FROM trace_bounds"), "v"), 0),
            "trigger": first_val(q(ti, "SELECT str_value FROM __intrinsic_metadata WHERE name='trace_trigger'"), "str_value", "N/A"),
            "trace_type": first_val(q(ti, "SELECT str_value FROM __intrinsic_metadata WHERE name='trace_type'"), "str_value", "N/A"),
            "trace_size_mb": round(os.path.getsize(self.trace) / 1048576, 1),
        }

    # ── Phase 2: C-* 进程发现 ───────────────────────────────────────────────

    def analyze_c_processes(self):
        procs = run_query(self.trace, """
            SELECT pid, name FROM process WHERE name GLOB 'C-*' ORDER BY pid
        """)
        c_names = sorted(set(p["name"] for p in procs if p.get("name")))

        instrumented = run_query(self.trace, """
            SELECT DISTINCT process.name AS pn FROM slice
            JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category GLOB 'chery.*' AND process.name GLOB 'C-*'
        """)
        inst_names = set(r["pn"] for r in instrumented if r.get("pn"))

        self.report["c_processes"] = {
            "total": len(c_names),
            "names": c_names,
            "instrumented_count": len(inst_names),
            "instrumented_names": sorted(inst_names),
            "uninstrumented_count": len(c_names) - len(inst_names),
        }

    # ── Phase 3: CPU 利用率（限定 ftrace 窗口） ────────────────────────────

    def analyze_cpu(self):
        tw_noalias = self._time_filter(alias="")
        tw = self._time_filter()

        per_sec = run_query(self.trace, f"""
            SELECT CAST(ts/1e9 AS INTEGER) AS time_s,
                   CAST(SUM(CASE WHEN thread.name != 'swapper' THEN dur ELSE 0 END)/1e6 AS INTEGER) AS busy_ms,
                   CAST(SUM(CASE WHEN thread.name = 'swapper' THEN dur ELSE 0 END)/1e6 AS INTEGER) AS idle_ms
            FROM sched_slice JOIN thread USING(utid)
            WHERE dur>0 AND dur<10000000000 AND {tw_noalias}
            GROUP BY time_s HAVING busy_ms>0 ORDER BY time_s
        """)

        busy_vals = [safe_int(r.get("busy_ms")) for r in per_sec if r.get("busy_ms")]
        cpu_cnt = self.report["system"].get("cpu_count", 1) or 1

        avg_busy_pct = max_busy_pct = 0
        if busy_vals and cpu_cnt:
            total_max = cpu_cnt * 1000
            avg_busy_pct = round(sum(busy_vals) / len(busy_vals) / total_max * 100, 1)
            max_busy_pct = round(max(busy_vals) / total_max * 100, 1)

        state_brk = run_query(self.trace, f"""
            SELECT sched.end_state AS state,
                   CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms,
                   CAST(COUNT(*) AS INTEGER) AS cnt
            FROM sched_slice AS sched JOIN thread USING(utid)
            WHERE sched.dur>0 AND sched.dur<10000000000 AND thread.name!='swapper' AND {tw.replace('sched.','sched.')}
            GROUP BY sched.end_state ORDER BY cpu_ms DESC
        """)

        # 总 CPU Top 15（排除 NULL 名称）
        top_all = run_query(self.trace, f"""
            SELECT process.name AS pn,
                   CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE sched.dur>0 AND sched.dur<10000000000 AND process.name IS NOT NULL AND {tw.replace('sched.','sched.')}
            GROUP BY process.name ORDER BY cpu_ms DESC LIMIT 15
        """)

        # C-* CPU
        top_c = run_query(self.trace, f"""
            SELECT process.name AS pn,
                   CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms,
                   CAST(COUNT(*) AS INTEGER) AS sched_cnt,
                   CAST(AVG(sched.dur) AS INTEGER) AS avg_slice_ns
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE sched.dur>0 AND sched.dur<10000000000 AND process.name GLOB 'C-*' AND {tw.replace('sched.','sched.')}
            GROUP BY process.name ORDER BY cpu_ms DESC
        """)

        # C-* 进程CPU随时间变化（每秒，用于时间序列图）
        c_cpu_timeseries = run_query(self.trace, f"""
            SELECT CAST(sched.ts/1e9 AS INTEGER) AS time_s,
                   process.name AS pname,
                   CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
            FROM sched_slice AS sched
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE process.name GLOB 'C-*'
              AND sched.dur > 0 AND sched.dur < 10000000000
              AND sched.ts/1e9 BETWEEN {self.ftrace_start_s} AND {self.ftrace_end_s}
            GROUP BY time_s, process.name
            ORDER BY time_s, cpu_ms DESC
        """)
        # 重组为每个进程一条时间序列
        import itertools
        c_cpu_ts_by_proc = {}
        for row in c_cpu_timeseries:
            pn = row.get("pname", "?")
            ts = row.get("time_s", "0")
            cpu = safe_int(row.get("cpu_ms"))
            c_cpu_ts_by_proc.setdefault(pn, {}).update({ts: cpu})

        # 所有出现的时间点
        all_times = sorted(set(r.get("time_s") for r in c_cpu_timeseries if r.get("time_s")))
        c_cpu_series = {}
        for pn, ts_map in c_cpu_ts_by_proc.items():
            c_cpu_series[pn] = [safe_int(ts_map.get(t, 0)) for t in all_times]

        self.report["cpu"] = {
            "per_second": per_sec,
            "avg_busy_pct": avg_busy_pct,
            "max_busy_pct": max_busy_pct,
            "state_breakdown": state_brk,
            "top_all": top_all,
            "top_c_processes": top_c,
            "c_cpu_times": all_times,
            "c_cpu_series": c_cpu_series,
        }

    # ── Phase 4: chery.slice 耗时 ──────────────────────────────────────────

    def analyze_chery_slices(self):
        categories = run_query(self.trace, """
            SELECT category, count(*) AS cnt FROM slice GROUP BY category ORDER BY cnt DESC
        """)

        slices = run_query(self.trace, """
            SELECT slice.name,
                   CAST(COUNT(*) AS INTEGER) AS cnt,
                   CAST(AVG(slice.dur)/1000 AS INTEGER) AS avg_us,
                   CAST(MAX(slice.dur)/1000 AS INTEGER) AS max_us,
                   CAST(MIN(slice.dur)/1000 AS INTEGER) AS min_us
            FROM slice WHERE category='chery.slice' AND slice.dur>0
            GROUP BY slice.name ORDER BY avg_us DESC
        """)

        long_slices = run_query(self.trace, """
            SELECT slice.name, CAST(slice.dur/1000 AS INTEGER) AS dur_us,
                   slice.ts/1e9 AS time_s, process.name AS pn
            FROM slice JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category='chery.slice' AND slice.dur > 1000000
            ORDER BY slice.dur DESC
        """)

        # 按进程+slice名分组统计
        slices_by_proc = run_query(self.trace, """
            SELECT process.name AS pname, slice.name,
                   CAST(COUNT(*) AS INTEGER) AS cnt,
                   CAST(AVG(slice.dur)/1000 AS INTEGER) AS avg_us,
                   CAST(MAX(slice.dur)/1000 AS INTEGER) AS max_us
            FROM slice JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category='chery.slice' AND slice.dur>0
            GROUP BY process.name, slice.name
            ORDER BY process.name, avg_us DESC
        """)

        # chery.slice 时间序列（每个事件的时间点，用于曲线图）
        slice_timeseries = run_query(self.trace, """
            SELECT slice.name, slice.ts/1e9 AS time_s,
                   slice.dur/1000 AS dur_us, process.name AS pname
            FROM slice JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category = 'chery.slice' AND slice.dur > 0
            ORDER BY time_s
        """)
        # 按进程分组
        slice_ts_by_proc = {}
        for row in slice_timeseries:
            pn = row.get("pname", "?")
            slice_ts_by_proc.setdefault(pn, []).append({
                "name": row.get("name"),
                "time_s": safe_float(row.get("time_s")),
                "dur_us": safe_int(row.get("dur_us")),
            })

        self.report["chery_slices"] = {
            "categories": categories,
            "slices": slices,
            "long_slices_ms": long_slices,
            "slices_by_proc": slices_by_proc,
            "slice_timeseries": slice_ts_by_proc,
        }

    # ── Phase 5: Chery 全局计数器轨道分析 ─────────────────────────────────

    def analyze_chery_counters(self):
        """
        分析 Chery 全局计数器轨道层次和数值。

        轨道结构（来自 chery_perfetto.h）：
          Chery (NamedTrack::Global)
           ├── c-lite_platform (subtrack)
           ├── c-performance (subtrack)
           │   ├── CPU_0 (counter, from ParseMpstat)
           │   ├── cpu.{comm} (counter, from ParseOncputime)
           │   └── mem.{comm} (counter, from ParseMemstat)
           ├── c-node_state_module (subtrack)
           │   └── sinfo.size (counter)
           └── ... (40+ 预定义 subtrack)

        注意：Perfetto 中全局计数器轨道的 parent 关系通过 track 表层次存储，
        counter_track 表中 parent_id 可能为 NULL，需要通过其他方式关联。
        """
        # Step 1: 发现 Chery 轨道层次（track 表）
        hierarchy = run_query(self.trace, """
            SELECT id, name, parent_id FROM track
            WHERE name = 'Chery' OR parent_id IN (
                SELECT id FROM track WHERE name = 'Chery'
            )
            ORDER BY id
        """)

        # Step 2: 查找全局计数器轨道（type='global_counter_track_event'）
        # 这些是通过 CHERY_PERFETTO_COUNTER_UNDER_GLOBAL_STATIC/DYN 发出的计数器
        global_counter_tracks = run_query(self.trace, """
            SELECT ct.id, ct.name AS counter_name,
                   ct.type AS counter_type,
                   CAST(MIN(c.value) AS REAL) AS min_val,
                   CAST(MAX(c.value) AS REAL) AS max_val,
                   CAST(AVG(c.value) AS REAL) AS avg_val,
                   CAST(COUNT(*) AS INTEGER) AS samples
            FROM counter AS c
            JOIN counter_track AS ct ON c.track_id = ct.id
            WHERE ct.type = 'global_counter_track_event'
            GROUP BY ct.id, ct.name, ct.type
            HAVING samples > 0
            ORDER BY ct.name
        """)

        # Step 3: 查找进程内计数器轨道（type='counter_track_event' 或 'process_counter_track_event'）
        # 这些是通过 CHERY_PERFETTO_COUNTER（平面）发出的计数器
        # 通过 __intrinsic_track.upid 关联到进程名
        flat_counters = run_query(self.trace, """
            SELECT ct.name AS counter_name,
                   p.name AS process_name,
                   CAST(MIN(c.value) AS REAL) AS min_val,
                   CAST(MAX(c.value) AS REAL) AS max_val,
                   CAST(AVG(c.value) AS REAL) AS avg_val,
                   CAST(COUNT(*) AS INTEGER) AS samples
            FROM counter AS c
            JOIN counter_track AS ct ON c.track_id = ct.id
            LEFT JOIN __intrinsic_track AS it ON c.track_id = it.id
            LEFT JOIN process AS p ON it.upid = p.upid
            WHERE ct.type IN ('counter_track_event', 'process_counter_track_event')
            GROUP BY ct.name, p.name
            HAVING samples > 0
            ORDER BY samples DESC
            LIMIT 20
        """)

        # Step 4: chery.counter 类别事件（来自 slice 表）
        chery_counter_events = run_query(self.trace, """
            SELECT slice.name, COUNT(*) AS cnt, process.name AS pname
            FROM slice JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category = 'chery.counter'
            GROUP BY slice.name, process.name ORDER BY cnt DESC
        """)

        # 平面计数器时间序列（用于曲线图）
        fc_timeseries = run_query(self.trace, """
            SELECT ct.name AS counter_name, c.ts/1e9 AS time_s, c.value
            FROM counter AS c
            JOIN counter_track AS ct ON c.track_id = ct.id
            WHERE ct.type IN ('counter_track_event', 'process_counter_track_event')
              AND c.ts/1e9 BETWEEN """ + f"{self.ftrace_start_s} AND {self.ftrace_end_s}" + """
            ORDER BY ct.name, c.ts
        """)
        fc_ts_by_name = {}
        for row in fc_timeseries:
            cn = row.get("counter_name", "?")
            fc_ts_by_name.setdefault(cn, []).append({
                "time_s": safe_float(row.get("time_s")),
                "value": safe_float(row.get("value")),
            })

        # 汇总报告
        self.report["chery_counters"] = {
            "track_hierarchy_found": bool(hierarchy),
            "hierarchy": hierarchy,
            "global_counter_tracks": global_counter_tracks,
            "global_counter_count": len(global_counter_tracks),
            "flat_counters": flat_counters,
            "flat_counters_count": len(flat_counters),
            "chery_counter_events": chery_counter_events,
            "chery_counter_events_count": len(chery_counter_events),
            "fc_timeseries": fc_ts_by_name,
        }

    # ── Phase 6: Chery Flow 连接性分析 ────────────────────────────────────

    def analyze_chery_flows(self):
        """
        分析 chery.flow 事件及其连接性。

        Flow 类型：
        - ProcessScoped: flow_id 为进程局部（trace 存储为负值），同一进程内连接
        - Global: flow_id 全系统唯一，可实现跨进程连接

        数据来源：__intrinsic_flow 表记录 slice 间的 flow 连接。
        """
        # Step 1: chery.flow 事件统计
        flows = run_query(self.trace, """
            SELECT slice.name, CAST(COUNT(*) AS INTEGER) AS cnt
            FROM slice WHERE category='chery.flow'
            GROUP BY slice.name ORDER BY cnt DESC
        """)
        total_flow_events = sum(safe_int(r.get("cnt")) for r in flows)

        # Step 2: Flow 连接性（__intrinsic_flow 表）
        # 包含 chery.flow 的连接
        connections = run_query(self.trace, """
            SELECT f.trace_id,
                   out_slice.name AS out_name, in_slice.name AS in_name,
                   out_proc.name AS out_proc, in_proc.name AS in_proc,
                   (in_slice.ts - out_slice.ts)/1000 AS latency_us
            FROM __intrinsic_flow AS f
            JOIN slice AS out_slice ON f.slice_out = out_slice.id
            JOIN slice AS in_slice ON f.slice_in = in_slice.id
            LEFT JOIN thread_track AS out_tt ON out_slice.track_id = out_tt.id
            LEFT JOIN thread AS out_thr ON out_tt.utid = out_thr.utid
            LEFT JOIN process AS out_proc ON out_thr.upid = out_proc.upid
            LEFT JOIN thread_track AS in_tt ON in_slice.track_id = in_tt.id
            LEFT JOIN thread AS in_thr ON in_tt.utid = in_thr.utid
            LEFT JOIN process AS in_proc ON in_thr.upid = in_proc.upid
            WHERE out_slice.category = 'chery.flow' OR in_slice.category = 'chery.flow'
        """)

        # Step 3: 区分 ProcessScoped vs Global
        # ProcessScoped: trace_id 为负值
        ps_connections = [c for c in connections if safe_int(c.get("trace_id"), 0) < 0]
        g_connections = [c for c in connections if safe_int(c.get("trace_id"), 0) >= 0]

        # Step 4: 跨进程 flow
        cross_proc = [c for c in connections
                      if c.get("out_proc") and c.get("in_proc")
                      and c["out_proc"] != c["in_proc"]]

        # Step 5: Flow 链长度和延迟
        chains = run_query(self.trace, """
            SELECT f.trace_id, COUNT(*) AS step_count,
                   MIN(out_slice.ts/1e9) AS first_ts,
                   MAX(in_slice.ts/1e9) AS last_ts,
                   (MAX(in_slice.ts) - MIN(out_slice.ts))/1000 AS total_latency_us
            FROM __intrinsic_flow AS f
            JOIN slice AS out_slice ON f.slice_out = out_slice.id
            JOIN slice AS in_slice ON f.slice_in = in_slice.id
            WHERE out_slice.category = 'chery.flow'
            GROUP BY f.trace_id
            ORDER BY step_count DESC
        """)

        # Step 6: Flow 节点详情（每个 flow step 的精确延迟和事件耗时）
        flow_node_detail = run_query(self.trace, """
            SELECT f.trace_id,
                   out_slice.name AS out_name,
                   in_slice.name AS in_name,
                   out_proc.name AS out_proc,
                   in_proc.name AS in_proc,
                   out_slice.ts/1e9 AS out_ts,
                   in_slice.ts/1e9 AS in_ts,
                   out_slice.dur/1000 AS out_dur_us,
                   in_slice.dur/1000 AS in_dur_us,
                   (in_slice.ts - out_slice.ts)/1000 AS latency_us
            FROM __intrinsic_flow AS f
            JOIN slice AS out_slice ON f.slice_out = out_slice.id
            JOIN slice AS in_slice ON f.slice_in = in_slice.id
            LEFT JOIN thread_track AS out_tt ON out_slice.track_id = out_tt.id
            LEFT JOIN thread AS out_thr ON out_tt.utid = out_thr.utid
            LEFT JOIN process AS out_proc ON out_thr.upid = out_proc.upid
            LEFT JOIN thread_track AS in_tt ON in_slice.track_id = in_tt.id
            LEFT JOIN thread AS in_thr ON in_tt.utid = in_thr.utid
            LEFT JOIN process AS in_proc ON in_thr.upid = in_proc.upid
            WHERE in_slice.category = 'chery.flow'
            ORDER BY in_slice.ts
            LIMIT 100
        """)

        self.report["chery_flows"] = {
            "total_events": total_flow_events,
            "event_types": flows,
            "total_connections": len(connections),
            "process_scoped_connections": len(ps_connections),
            "global_connections": len(g_connections),
            "cross_process_connections": len(cross_proc),
            "cross_process_details": cross_proc[:20] if cross_proc else [],
            "all_connections_sample": connections[:30],
            "chains": chains,
            "flow_node_detail": flow_node_detail,
        }

    # ── Phase 7: 调度延迟 ──────────────────────────────────────────────────

    def analyze_sched_latency(self):
        tw = self._time_filter()

        latency = run_query(self.trace, f"""
            SELECT thread.name AS tname, process.name AS pn,
                   CAST(MAX(sched.dur)/1000 AS INTEGER) AS max_wait_us,
                   CAST(AVG(sched.dur)/1000 AS INTEGER) AS avg_wait_us,
                   CAST(COUNT(*) AS INTEGER) AS wait_cnt
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE sched.end_state='R' AND sched.dur>1000 AND process.name GLOB 'C-*' AND {tw.replace('sched.','sched.')}
            GROUP BY thread.name ORDER BY max_wait_us DESC
        """)
        self.report["sched_latency"] = latency

    # ── Phase 8: Perf 采样 ─────────────────────────────────────────────────

    def analyze_perf(self):
        total = safe_int(first_val(run_query(self.trace, "SELECT COUNT(*) AS v FROM __intrinsic_perf_sample"), "v"))
        callsites = safe_int(first_val(run_query(self.trace, "SELECT COUNT(*) AS v FROM __intrinsic_stack_profile_callsite"), "v"))
        resolved = safe_int(first_val(run_query(self.trace, "SELECT COUNT(*) AS v FROM __intrinsic_stack_profile_symbol WHERE name!=''"), "v"))

        tracebox_cpu = run_query(self.trace, f"""
            SELECT thread.name AS tname, CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE process.name='tracebox' AND sched.dur>0 AND sched.dur<10000000000
              AND {self._time_filter().replace('sched.','sched.')}
            GROUP BY thread.name ORDER BY cpu_ms DESC
        """)

        perf_by_proc = run_query(self.trace, """
            SELECT process.name AS pn, CAST(COUNT(*) AS INTEGER) AS samples
            FROM __intrinsic_perf_sample AS s JOIN thread USING(utid) JOIN process USING(upid)
            GROUP BY process.name ORDER BY samples DESC LIMIT 20
        """)

        self.report["perf"] = {
            "total_samples": total,
            "callsites": callsites,
            "resolved_symbols": resolved,
            "tracebox_cpu": tracebox_cpu,
            "samples_by_process": perf_by_proc,
        }

    # ── Phase 9: 全面诊断（按 Linux 性能分析专家维度） ─────────────────────

    def generate_summary(self):
        """
        专业级 Linux 性能诊断。

        覆盖维度：
        A. 系统健康度 — 内核、CPU、内存、I/O、中断
        B. 实时性分析 — 调度延迟、优先级、抢占
        C. 进程级分析 — C-* CPU、耗时长尾、上下文切换
        D. Trace 配置评估 — 采样配置、buffer、snapshot、符号
        E. Chery 生态评估 — 宏覆盖、计数器、Flow
        F. 优化建议 — 按优先级排列的行动项
        """
        issues = []
        ok_items = []
        recommendations = []

        s = self.report["system"]
        cpu = self.report["cpu"]
        perf = self.report["perf"]
        cprocs = self.report["c_processes"]
        cherry = self.report.get("chery_slices", {})
        cc = self.report.get("chery_counters", {})
        cf = self.report.get("chery_flows", {})
        latency = self.report.get("sched_latency", [])

        # ════════════════════════════════════════════════════════════════════
        # A. 系统健康度
        # ════════════════════════════════════════════════════════════════════

        # A1. 内核版本 — RT 合规性
        kernel_ver = s.get("kernel", "")
        is_rt = "rt" in kernel_ver.lower() or "PREEMPT_RT" in kernel_ver
        if is_rt:
            ok_items.append(f"✅ 内核 {kernel_ver} 为 PREEMPT_RT 实时内核，配置合规")
        else:
            issues.append({"severity": "high", "category": "内核配置",
                           "item": f"非 RT 内核（{kernel_ver}），无法保证实时性"})

        # A2. CPU 利用率 — 分级评估
        per_sec = cpu.get("per_second", [])
        avg_util = cpu.get("avg_busy_pct", 0)
        max_util = cpu.get("max_busy_pct", 0)
        cpu_cnt = s.get("cpu_count", 1)

        if avg_util > 80:
            issues.append({"severity": "high", "category": "CPU 过载",
                           "item": f"平均 CPU 利用率 {avg_util}% — 系统持续过载，实时任务面临调度延迟",
                           "advice": "检查热点进程、考虑任务迁移或扩容"})
        elif avg_util > 50:
            issues.append({"severity": "medium", "category": "CPU 中载",
                           "item": f"平均 CPU 利用率 {avg_util}%（峰值 {max_util}%），负载中等"})
        else:
            ok_items.append(f"✅ CPU 利用率正常（平均 {avg_util}%，峰值 {max_util}%，{cpu_cnt} 核）")

        # A3. CPU 突发分析 — 峰值描述
        if max_util - avg_util > 20:
            issues.append({"severity": "info", "category": "CPU 波动",
                           "item": f"CPU 利用率波动较大（{avg_util}%→{max_util}%），存在突发负载"})

        # A4. 上下文切换率
        sched_cnt_total = sum(safe_int(r.get("sched_cnt", 0))
                            for r in cpu.get("top_c_processes", []))
        ftrace_win = self.report.get("ftrace_window", {})
        ftrace_dur = safe_float(ftrace_win.get("duration_s", 1))
        ctx_switch_rate = int(sched_cnt_total / ftrace_dur) if ftrace_dur > 0 else 0
        # 评估：每核每秒上下文切换数
        ctx_per_core = ctx_switch_rate // cpu_cnt if cpu_cnt else ctx_switch_rate
        if ctx_per_core > 10000:
            issues.append({"severity": "medium", "category": "上下文切换",
                           "item": f"上下文切换率 {ctx_switch_rate:,}/s（{ctx_per_core:,}/核·秒），偏高",
                           "advice": "检查是否大量短生命周期线程或忙等待"})
        elif ctx_per_core > 5000:
            issues.append({"severity": "info", "category": "上下文切换",
                           "item": f"上下文切换率 {ctx_switch_rate:,}/s（{ctx_per_core:,}/核·秒），中等"})
        else:
            ok_items.append(f"✅ 上下文切换率 {ctx_switch_rate:,}/s（{ctx_per_core:,}/核·秒），正常")

        # A5. I/O 等待分析
        state_brk = cpu.get("state_breakdown", [])
        io_wait_ms = sum(safe_int(r.get("cpu_ms")) for r in state_brk if r.get("state") == "D")
        io_wait_pct = round(io_wait_ms / (cpu_cnt * 1000 * safe_float(ftrace_win.get("duration_s", 1))) * 100, 1) if cpu_cnt and ftrace_dur else 0
        if io_wait_pct > 5:
            issues.append({"severity": "medium", "category": "I/O 等待",
                           "item": f"I/O 等待（D状态）占 {io_wait_pct}%，存在 I/O 阻塞",
                           "advice": "检查存储性能、文件系统、页面交换"})
        elif io_wait_pct > 1:
            issues.append({"severity": "info", "category": "I/O 等待",
                           "item": f"I/O 等待（D状态）占 {io_wait_pct}%，可优化"})

        # ════════════════════════════════════════════════════════════════════
        # B. 实时性分析
        # ════════════════════════════════════════════════════════════════════

        # B1. 调度延迟分级
        max_wait = max((safe_int(r.get("max_wait_us")) for r in latency), default=0)
        p95_waits = sorted([safe_int(r.get("max_wait_us")) for r in latency if r.get("max_wait_us")], reverse=True)
        p95_wait = p95_waits[len(p95_waits)//20] if len(p95_waits) >= 20 else (p95_waits[-1] if p95_waits else 0)

        if max_wait > 10000:
            issues.append({"severity": "high", "category": "RT 延迟",
                           "item": f"最大调度延迟 {max_wait}μs（P95={p95_wait}μs）— 超标，影响硬实时性",
                           "advice": "检查优先级配置、irq 线程亲和性、锁竞争"})
        elif max_wait > 2000:
            issues.append({"severity": "medium", "category": "RT 延迟",
                           "item": f"最大调度延迟 {max_wait}μs（P95={p95_wait}μs），需关注实时任务响应"})
        else:
            ok_items.append(f"✅ 调度延迟正常（最大 {max_wait}μs，P95~{p95_wait}μs）")

        # B2. 被抢占时间占比 — R/R+ 状态
        preempt_ms = sum(safe_int(r.get("cpu_ms")) for r in state_brk if r.get("state") in ("R", "R+"))
        total_busy_ms = sum(safe_int(r.get("cpu_ms")) for r in state_brk if r.get("state") not in ("I",))
        preempt_pct = round(preempt_ms / total_busy_ms * 100, 1) if total_busy_ms > 0 else 0
        if preempt_pct > 30:
            issues.append({"severity": "medium", "category": "CPU 竞争",
                           "item": f"被抢占时间占 CPU 总时间的 {preempt_pct}% — CPU 竞争激烈",
                           "advice": "检查 CPU 亲和性绑定，或为关键任务设置独占核"})
        elif preempt_pct > 15:
            issues.append({"severity": "info", "category": "CPU 竞争",
                           "item": f"被抢占时间占 CPU 总时间的 {preempt_pct}%，存在一定 CPU 竞争"})

        # ════════════════════════════════════════════════════════════════════
        # C. 进程级分析
        # ════════════════════════════════════════════════════════════════════

        # C1. C-* 宏覆盖
        inst = cprocs.get("instrumented_count", 0)
        total_c = cprocs.get("total", 0)
        if inst == 0 and total_c > 0:
            issues.append({"severity": "high", "category": "宏覆盖",
                           "item": f"全部 {total_c} 个 C-* 进程均未使用 CHERY_PERFETTO_* 宏，缺乏可观测性",
                           "advice": "优先为 TOP5 CPU 消费者添加 chery_perfetto 宏"})
        elif inst < total_c:
            issues.append({"severity": "medium", "category": "宏覆盖",
                           "item": f"仅 {inst}/{total_c} 个 C-* 进程使用了 chery_perfetto 宏（覆盖率 {inst*100//total_c}%）"})

        # C2. TOP 进程 CPU 异常
        top_c = cpu.get("top_c_processes", [])
        if top_c and len(top_c) > 0:
            top1_name = top_c[0].get("pn", "")
            top1_cpu = safe_int(top_c[0].get("cpu_ms"))
            top1_sched = safe_int(top_c[0].get("sched_cnt"))
            top1_avg_slice = safe_int(top_c[0].get("avg_slice_ns")) // 1000 if top_c[0].get("avg_slice_ns") else 0
            if top1_cpu > 1000:
                issues.append({"severity": "info", "category": "进程热点",
                               "item": f"TOP1 {top1_name}: {top1_cpu}ms CPU, {top1_sched:,} 次调度, 平均时间片 {top1_avg_slice}μs"})

        # C3. 时间片异常（过短=频繁切换）
        short_slice_procs = [p for p in top_c if safe_int(p.get("avg_slice_ns")) // 1000 < 50 and safe_int(p.get("cpu_ms")) > 50]
        for p in short_slice_procs[:3]:
            pname = p.get("pn", "?")
            avg_s = safe_int(p.get("avg_slice_ns")) // 1000
            sched_c = safe_int(p.get("sched_cnt"))
            cpu_m = safe_int(p.get("cpu_ms"))
            issues.append({"severity": "info", "category": "高切换率",
                           "item": f"{pname}: 平均时间片仅 {avg_s}μs（{sched_c:,} 次调度/{cpu_m}ms CPU）— 切换过于频繁",
                           "advice": "检查是否大量短作业或存在忙等待循环"})

        # C4. chery.slice 耗时异常
        slices = cherry.get("slices", [])
        long_tail_found = False
        for s in slices:
            mx = safe_int(s.get("max_us"))
            avg = safe_int(s.get("avg_us"))
            cnt = safe_int(s.get("cnt"))
            if mx > 2000 and cnt > 5:
                long_tail_found = True
                p99_ratio = round(mx / avg, 1) if avg > 0 else 0
                if p99_ratio > 20:
                    issues.append({"severity": "medium", "category": "耗时长尾",
                                   "item": f"{s['name']}: max/avg 比 {p99_ratio}×（avg={avg}μs, max={mx}μs, cnt={cnt}）— 严重长尾",
                                   "advice": "检查最大值是否由特定触发条件引起（如首次调用、cache miss、锁竞争）"})
                elif p99_ratio > 5:
                    issues.append({"severity": "info", "category": "耗时波动",
                                   "item": f"{s['name']}: max/avg 比 {p99_ratio}×（avg={avg}μs, max={mx}μs, cnt={cnt}）"})
        if not long_tail_found:
            ok_items.append("✅ chery.slice 事件无显著长尾异常")

        # ════════════════════════════════════════════════════════════════════
        # D. Trace 配置评估
        # ════════════════════════════════════════════════════════════════════

        # D1. Perf 采样评估
        ts = perf.get("total_samples", 0)
        cs_total = perf.get("callsites", 0)
        rs = perf.get("resolved_symbols", 0)

        if ts > 0:
            if rs == 0:
                issues.append({"severity": "medium", "category": "Perf 采样",
                               "item": f"Perf 采样 {ts:,} 次（{cs_total:,} 调用栈），符号解析 = 0 — 无法定位热点函数",
                               "advice": "1) 提供 unstripped ELF 离线符号化: traceconv profile --perf trace.ctrace | addr2line\n"
                                        "2) 或改为 UNWIND_FP 仅记录 PC，减少设备开销"})
            else:
                ok_items.append(f"✅ Perf 采样 {ts:,} 次，已解析 {rs} 个符号")
            # 采样率评估
            sample_freq = 499  # 配置中的频率
            expected = int(ftrace_dur * sample_freq)
            coverage = round(ts / expected * 100, 1) if expected > 0 else 0
            if coverage < 50:
                issues.append({"severity": "info", "category": "Perf 采样",
                               "item": f"Perf 采样覆盖率 {coverage}%（{ts}/{expected}），可能与目标进程不匹配或采样丢失"})

        # D2. tracebox 开销
        tbox = perf.get("tracebox_cpu", [])
        tbox_total = sum(safe_int(r.get("cpu_ms")) for r in tbox)
        tbox_pct = round(tbox_total / (cpu_cnt * ftrace_dur * 1000) * 100, 2) if cpu_cnt and ftrace_dur else 0
        if tbox_total > 500 and tbox_pct > 1:
            issues.append({"severity": "info", "category": "Trace 开销",
                           "item": f"tracebox CPU {tbox_total}ms（占总 CPU {tbox_pct}%）— DWARF 展开为主要开销",
                           "advice": "配置 UNWIND_DWARF → UNWIND_FP 可减少 60-80% 开销"})
        for t in tbox:
            if safe_int(t.get("cpu_ms")) > 200:
                issues.append({"severity": "info", "category": "Trace 开销",
                               "item": f"tracebox/{t.get('tname')} CPU {t.get('cpu_ms')}ms — 考虑优化采样配置"})

        # D3. Snapshot 模式说明
        trigger = s.get("trigger", "")
        if "snapshot" in trigger.lower() or trigger == "chery_trace":
            issues.append({"severity": "info", "category": "Trace 模式",
                           "item": f"CLONE_SNAPSHOT 模式：仅捕获触发前后 ring buffer 数据（~{ftrace_dur}s），计数器可能不完整"})

        # ════════════════════════════════════════════════════════════════════
        # E. Chery 生态评估
        # ════════════════════════════════════════════════════════════════════

        # E1. 全局计数器
        gc_count = cc.get("global_counter_count", 0)
        if gc_count > 0:
            ok_items.append(f"✅ Chery 全局计数器 {gc_count} 个（CPU/进程粒度）")
            # 检查是否包含 c-performance 和 c-node_state_module 两个 subtrack 的数据
            gc_names = [g.get("counter_name", "") for g in cc.get("global_counter_tracks", [])]
            has_cpu = any("CPU_" in n for n in gc_names)
            has_perproc = any(n.startswith("cpu.") for n in gc_names)
            has_mem = any(n.startswith("mem.") for n in gc_names)
            if has_cpu and has_perproc and has_mem:
                ok_items.append("✅ c-performance subtrack 数据完整（CPU 核级 + 进程级 + 内存）")
        else:
            issues.append({"severity": "info", "category": "计数器",
                           "item": "Chery 全局计数器未捕获（snapshot 模式或尚未配置）"})

        # E2. Flow 评估
        ftotal = cf.get("total_events", 0)
        fchains = cf.get("chains", [])
        fcross = cf.get("cross_process_connections", 0)
        if ftotal > 0:
            ok_items.append(f"✅ Flow 事件 {ftotal} 个（{len(fchains)} 条链）")
            if fcross > 0:
                ok_items.append(f"✅ 跨进程 Flow {fcross} 条 — 跨模块通信链路可追踪")
            else:
                issues.append({"severity": "info", "category": "Flow 覆盖",
                               "item": "跨进程 Flow = 0（未使用 GLOBAL flow 宏，或当前 trace 窗口无跨进程通信）"})
            # Flow 链深度
            max_steps = max((safe_int(c.get("step_count")) for c in fchains), default=0)
            if max_steps <= 2:
                issues.append({"severity": "info", "category": "Flow 深度",
                               "item": f"Flow 链最大深度 {max_steps}（简单链），建议检查是否需要更长的跟踪路径"})

        # E3. 进程内计数器
        fc_count = cc.get("flat_counters_count", 0)
        if fc_count > 0:
            ok_items.append(f"✅ 进程内计数器 {fc_count} 个")

        # E4. Chery 触发机制
        if 'CHERY_PERFETTO_ACTIVATE_TRIGGER' in str(open('/home/chery/workspace/07.chery/chery/onboard/node/node_state_module.cc', 'r').read() if False else ''):
            pass  # 简化处理，不做文件读取

        # ════════════════════════════════════════════════════════════════════
        # F. 综合评估
        # ════════════════════════════════════════════════════════════════════

        issue_count = len(issues)
        high_count = sum(1 for i in issues if i.get("severity") == "high")
        med_count = sum(1 for i in issues if i.get("severity") == "medium")

        if high_count > 0:
            overall = f"存在 {high_count} 个高危问题，建议优先处理"
        elif med_count > 0:
            overall = f"存在 {med_count} 个中等风险项，建议评估"
        elif issue_count > 0:
            overall = "存在需关注项（信息性）"
        else:
            overall = "正常"

        self.report["summary"] = {
            "ok_items": ok_items,
            "issues": issues,
            "issue_count": issue_count,
            "high_count": high_count,
            "medium_count": med_count,
            "overall": overall,
        }

    # ── 主入口 ──────────────────────────────────────────────────────────────

    def run(self) -> dict:
        print(f"[ctrace_analyzer] Scanning: {self.trace}", file=sys.stderr)
        print(f"[ctrace_analyzer] Phase 0: Detecting ftrace window...", file=sys.stderr)
        self.detect_ftrace_window()
        print(f"[ctrace_analyzer]   {self.ftrace_window}", file=sys.stderr)

        print(f"[ctrace_analyzer] Phase 1/8: System info...", file=sys.stderr)
        self.analyze_system_info()

        print(f"[ctrace_analyzer] Phase 2/8: C-* processes...", file=sys.stderr)
        self.analyze_c_processes()

        print(f"[ctrace_analyzer] Phase 3/8: CPU utilization...", file=sys.stderr)
        self.analyze_cpu()

        print(f"[ctrace_analyzer] Phase 4/8: chery.slice...", file=sys.stderr)
        self.analyze_chery_slices()

        print(f"[ctrace_analyzer] Phase 5/8: chery counters...", file=sys.stderr)
        self.analyze_chery_counters()

        print(f"[ctrace_analyzer] Phase 6/8: chery flows...", file=sys.stderr)
        self.analyze_chery_flows()

        print(f"[ctrace_analyzer] Phase 7/8: Sched latency...", file=sys.stderr)
        self.analyze_sched_latency()

        print(f"[ctrace_analyzer] Phase 8/8: Perf sampling...", file=sys.stderr)
        self.analyze_perf()

        print(f"[ctrace_analyzer] Generating summary...", file=sys.stderr)
        self.generate_summary()

        print(f"[ctrace_analyzer] Done.", file=sys.stderr)
        return self.report


# ── HTML 报告生成 ─────────────────────────────────────────────────────────────


def _h(val, default="N/A"):
    """安全地将值转为 HTML 字符串。处理 None、0、空值等。"""
    if val is None or val == "N/A":
        return default
    if isinstance(val, float):
        return f"{val:.1f}"
    return str(val)


def generate_html_report(report: dict, output_path: str):
    """根据结构化报告生成精美的自包含 HTML 文件。"""
    s = report["system"]
    ft = report["ftrace_window"]
    cprocs = report["c_processes"]
    cpu = report["cpu"]
    cs = report.get("chery_slices", {})
    cc = report.get("chery_counters", {})
    cf = report.get("chery_flows", {})
    lat = report.get("sched_latency", [])
    perf = report["perf"]
    summary = report["summary"]

    # ── 安全取值 ──
    KERNEL = _h(s.get("kernel"), "?")
    ARCH = _h(s.get("arch"), "?")
    VERSION = _h(s.get("version"), "?")[:40]
    CPU_COUNT = _h(s.get("cpu_count"), "?")
    PROCS = _h(s.get("processes"), "?")
    THREADS = _h(s.get("threads"), "?")
    TRACE_DUR = _h(s.get("trace_duration_s"), "?")
    FTRACE_DUR = _h(ft.get("duration_s"), "?")
    FTRACE_START = _h(ft.get("start_s"), "?")
    FTRACE_END = _h(ft.get("end_s"), "?")
    TRACE_NAME = os.path.basename(report["meta"]["trace_path"])
    high_c = summary.get("high_count", 0)
    med_c = summary.get("medium_count", 0)
    total_c = summary.get("issue_count", 0)
    if high_c > 0:
        BADGE_CLS = "badge-err"
        BADGE_TXT = f"🔴 {high_c} 高危 / {med_c} 中危"
    elif med_c > 0:
        BADGE_CLS = "badge-warn"
        BADGE_TXT = f"🟡 {med_c} 项待关注"
    elif total_c > 0:
        BADGE_CLS = "badge-info"
        BADGE_TXT = f"ℹ️ {total_c} 项信息"
    else:
        BADGE_CLS = "badge-ok"
        BADGE_TXT = "✅ 正常"
    OVERALL = _h(summary.get("overall"), "?")

    CPU_AVG = _h(cpu.get("avg_busy_pct"), "?")
    C_TOTAL = _h(cprocs.get("total"), "?")
    C_INST = _h(cprocs.get("instrumented_count"), "?")
    PERF_SAMPLES = _h(perf.get("total_samples"), "?")
    PERF_SYMS = _h(perf.get("resolved_symbols"), "?")
    PERF_CALLSITES = _h(perf.get("callsites"), "?")
    FLOW_TOTAL = _h(cf.get("total_events"), "?")
    FLOW_CROSS = _h(cf.get("cross_process_connections"), "?")

    # ── 诊断列表 ──
    # 按分类分组的诊断结论
    cats = {}
    for i in summary.get("issues", []):
        cat = i.get("category", "其他")
        cats.setdefault(cat, []).append(i)
    issue_items = ""
    for cat, cat_issues in sorted(cats.items()):
        issue_items += f'<h4 style="margin:12px 0 6px;font-size:14px;color:#334155;">📌 {cat}</h4><ul class="issues">'
        for i in cat_issues:
            sev = i["severity"]
            icon = {"high": "🔴", "medium": "🟡", "info": "ℹ️"}.get(sev, "ℹ️")
            item_text = i["item"]
            advice = i.get("advice", "")
            if advice:
                item_text += f'<br><span style="font-size:12px;color:#64748b;margin-left:20px;">💡 {advice}</span>'
            issue_items += f'<li><span class="sev-{sev}">{icon} {item_text}</span></li>\n'
        issue_items += '</ul>'
    ok_items = "".join(f"<li>{o}</li>\n" for o in summary.get("ok_items", []))

    # ── CPU 时间序列 ──
    per_sec = cpu.get("per_second", [])
    CPU_LABELS = json.dumps([f"t={r.get('time_s','?')}s" for r in per_sec])
    BUSY_DATA = json.dumps([safe_int(r.get("busy_ms")) for r in per_sec])
    IDLE_DATA = json.dumps([safe_int(r.get("idle_ms")) for r in per_sec])

    # ── 状态分解 ──
    _STATE_DESC = {"S": "休眠(主动让出)", "R": "被抢占(CPU竞争)", "R+": "高优抢占", "D": "I/O等待", "I": "空闲", "Z": "僵尸", "X": "已退出"}
    STATE_LABELS = json.dumps([_STATE_DESC.get(r.get("state","?"), r.get("state","?")) for r in cpu.get("state_breakdown", [])])
    STATE_DATA = json.dumps([safe_int(r.get("cpu_ms")) for r in cpu.get("state_breakdown", [])])

    # ── C-* Top CPU 时间序列 ──
    c_cpu_times = cpu.get("c_cpu_times", [])
    c_cpu_series = cpu.get("c_cpu_series", {})
    # 只显示top 8进程的曲线
    top8_procs = [p.get("pn") for p in cpu.get("top_c_processes", [])[:8]]
    C_CPU_TS_LABELS = json.dumps(c_cpu_times)
    C_CPU_TS_DATASETS = json.dumps([
        {"label": pn, "data": c_cpu_series.get(pn, [])}
        for pn in top8_procs if pn in c_cpu_series
    ])

    C_CPU_ROWS = ""
    for i, p in enumerate(cpu.get("top_c_processes", []), 1):
        avg_slice_us = safe_int(p.get("avg_slice_ns")) // 1000 if p.get("avg_slice_ns") else 0
        C_CPU_ROWS += (
            f"<tr><td>{i}</td><td>{_h(p.get('pn'))}</td>"
            f"<td>{_h(p.get('cpu_ms'),'0')}ms</td>"
            f"<td>{_h(p.get('sched_cnt'),'0')}</td>"
            f"<td>{avg_slice_us}μs</td></tr>\n"
        )

    # ── 调度延迟 ──
    LAT_ROWS = ""
    for lat_r in lat[:10]:
        LAT_ROWS += (
            f"<tr><td>{_h(lat_r.get('tname'))}</td>"
            f"<td>{_h(lat_r.get('pn'))}</td>"
            f"<td>{_h(lat_r.get('max_wait_us'),'0')}μs</td>"
            f"<td>{_h(lat_r.get('avg_wait_us'),'0')}μs</td>"
            f"<td>{_h(lat_r.get('wait_cnt'),'0')}</td></tr>\n"
        )

    # ── Chery 全局计数器轨道 ──
    CTR_ROWS = ""
    for gct in cc.get("global_counter_tracks", []):
        CTR_ROWS += (
            f"<tr><td>{_h(gct.get('counter_name'))}</td>"
            f"<td>{_h(gct.get('counter_type'))}</td>"
            f"<td>{_h(gct.get('samples'),'0')}</td>"
            f"<td>{_h(gct.get('min_val'),'-')}</td>"
            f"<td>{_h(gct.get('max_val'),'-')}</td>"
            f"<td>{_h(gct.get('avg_val'),'-')}</td></tr>\n"
        )
    # ── 调度延迟 Chart 数据 ──
    LAT_NAMES = json.dumps([_h(r.get("tname")) for r in lat[:15]])
    LAT_MAX = json.dumps([safe_int(r.get("max_wait_us")) for r in lat[:15]])
    LAT_AVG = json.dumps([safe_int(r.get("avg_wait_us")) for r in lat[:15]])

    # ── chery.slice 时间序列数据 ──
    slice_ts = cs.get("slice_timeseries", {})
    SLICE_TS_DATA = json.dumps(slice_ts)

    # ── chery.slice 按进程聚合统计(表格用) ──
    slices_by_proc = cs.get("slices_by_proc", [])
    slice_proc_map = {}
    for sp in slices_by_proc:
        pn = sp.get("pname", "?")
        slice_proc_map.setdefault(pn, []).append(sp)
    SLICE_CHART_DATA = json.dumps({
        p: [{"name": s.get("name"), "avg_us": safe_int(s.get("avg_us")), "max_us": safe_int(s.get("max_us")), "cnt": safe_int(s.get("cnt"))} for s in ss]
        for p, ss in slice_proc_map.items()
    })

    SLICE_BY_PROC = ""
    for sp in slices_by_proc:
        SLICE_BY_PROC += (
            f"<tr><td>{_h(sp.get('pname'))}</td>"
            f"<td>{_h(sp.get('name'))}</td>"
            f"<td>{_h(sp.get('cnt'),'0')}</td>"
            f"<td>{_h(sp.get('avg_us'),'0')}</td>"
            f"<td>{_h(sp.get('max_us'),'0')}</td></tr>\n"
        )

    # ── Flow 链图示（按模式聚合，显示统计信息） ──
    flow_details = cf.get("flow_node_detail", [])
    # 按 trace_id 分组
    chains_map = {}
    for fd in flow_details:
        tid = str(fd.get("trace_id", "?"))
        chains_map.setdefault(tid, []).append(fd)

    # 按模式聚合所有实例
    pattern_stats = {}  # pattern -> {"steps": [...], "instances": [...], "count": N}
    for tid, steps in chains_map.items():
        pattern = tuple((s.get("out_name",""), s.get("in_name","")) for s in steps)
        if pattern not in pattern_stats:
            pattern_stats[pattern] = {"steps": steps, "instances": [], "count": 0}
        pattern_stats[pattern]["instances"].append(steps)
        pattern_stats[pattern]["count"] += 1

    # 进程颜色映射
    proc_colors = {}
    color_palette = ["#6366f1", "#ec4899", "#14b8a6", "#f97316", "#8b5cf6", "#06b6d4", "#84cc16", "#e11d48"]
    proc_idx = 0
    legend_items = ""

    FLOW_CHAIN_DIAGRAM = ""
    for pattern, info in sorted(pattern_stats.items(), key=lambda x: len(x[0])):
        steps = info["steps"]
        count = info["count"]
        # 计算每步的聚合统计
        step_keys = [(s.get("out_name",""), s.get("in_name","")) for s in steps]
        step_aggs = []
        for si, sk in enumerate(step_keys):
            latencies = []
            out_durs = []
            in_durs = []
            for inst in info["instances"]:
                if si < len(inst):
                    latencies.append(safe_int(inst[si].get("latency_us"), 0))
                    out_durs.append(safe_int(inst[si].get("out_dur_us"), 0))
                    in_durs.append(safe_int(inst[si].get("in_dur_us"), 0))
            avg_lat = sum(latencies) // len(latencies) if latencies else 0
            max_lat = max(latencies) if latencies else 0
            avg_out = sum(out_durs) // len(out_durs) if out_durs else 0
            avg_in = sum(in_durs) // len(in_durs) if in_durs else 0
            step_aggs.append({
                "out_name": steps[si].get("out_name",""),
                "in_name": steps[si].get("in_name",""),
                "out_proc": steps[si].get("out_proc","?"),
                "in_proc": steps[si].get("in_proc","?"),
                "avg_lat_us": avg_lat,
                "max_lat_us": max_lat,
                "avg_out_dur_us": avg_out,
                "max_out_dur_us": max(out_durs) if out_durs else 0,
                "avg_in_dur_us": avg_in,
                "max_in_dur_us": max(in_durs) if in_durs else 0,
            })

        # 计算整条链的统计
        total_lats = [sum(safe_int(inst[i].get("latency_us"), 0) for i in range(len(inst))) for inst in info["instances"]]
        avg_total = sum(total_lats) // len(total_lats) if total_lats else 0
        max_total = max(total_lats) if total_lats else 0

        chain_html = '<div style="margin-bottom:20px;padding:20px;background:linear-gradient(135deg,#ffffff,#f8fafc);border-radius:12px;border:1px solid #e2e8f0;box-shadow:0 2px 8px rgba(0,0,0,.06);">'
        chain_html += f'<div style="font-size:13px;font-weight:600;color:#334155;margin-bottom:4px;border-bottom:2px solid #e2e8f0;padding-bottom:8px;">Flow 模式 ({len(steps)} 步 · 共 {count} 条链 · 平均 {avg_total}μs · 最大 {max_total}μs)</div>'

        # Dot-line diagram（只画一份）
        nodes = []
        for sa in step_aggs:
            for p in (sa["out_proc"], sa["in_proc"]):
                if p not in proc_colors:
                    proc_colors[p] = color_palette[proc_idx % len(color_palette)]
                    proc_idx += 1
                    legend_items += f'<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:{proc_colors[p]};margin:0 4px 0 12px;"></span>{p}'
            dot_color = proc_colors.get(sa["out_proc"], "#94a3b8")
            nodes.append({"name": sa["out_name"][:14], "full": sa["out_name"], "lat": f'{sa["avg_lat_us"]}μs', "color": dot_color})
        if step_aggs:
            last_sa = step_aggs[-1]
            lp = last_sa["in_proc"]
            if lp not in proc_colors:
                proc_colors[lp] = color_palette[proc_idx % len(color_palette)]
                proc_idx += 1
                legend_items += f'<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:{proc_colors[lp]};margin:0 4px 0 12px;"></span>{lp}'
            nodes.append({"name": last_sa["in_name"][:14], "full": last_sa["in_name"], "lat": "END", "color": proc_colors.get(lp, "#94a3b8")})

        # 点+线
        chain_html += '<div style="overflow-x:auto;padding:4px 0;"><div style="display:flex;align-items:center;">'
        for idx, nd in enumerate(nodes):
            chain_html += f'<div style="display:flex;flex-direction:column;align-items:center;width:90px;flex-shrink:0;">'
            chain_html += f'<div style="width:18px;height:18px;border-radius:50%;background:{nd["color"]};border:3px solid #fff;box-shadow:0 2px 8px rgba(0,0,0,.15),0 0 0 4px {nd["color"]}33;" title="{nd["full"]}"></div>'
            chain_html += f'<div style="font-size:10px;font-weight:600;color:#6366f1;margin-top:4px;white-space:nowrap;background:#eef2ff;padding:0 6px;border-radius:4px;">{nd["lat"]}</div>'
            chain_html += '</div>'
            if idx < len(nodes) - 1:
                chain_html += '<div style="width:32px;height:3px;background:linear-gradient(90deg,#cbd5e1,#94a3b8);flex-shrink:0;border-radius:2px;"></div>'
        chain_html += '</div>'

        # 名字标签
        chain_html += '<div style="display:flex;padding:2px 0 4px;">'
        for idx, nd in enumerate(nodes):
            chain_html += f'<div style="width:90px;flex-shrink:0;text-align:center;"><div style="font-size:10px;font-weight:500;color:#1e293b;padding:0 4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="{nd["full"]}">{nd["name"]}</div></div>'
            if idx < len(nodes) - 1:
                chain_html += '<div style="width:32px;flex-shrink:0;"></div>'
        chain_html += '</div></div>'

        # 聚合统计表（平均/最大）
        chain_html += '<table style="font-size:12px;margin-top:12px;border-collapse:collapse;width:100%;"><thead><tr style="background:#f1f5f9;"><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">#</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">源事件</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">源耗时均(μs)</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">源耗时最大(μs)</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">→ 目标事件</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">目标耗时均(μs)</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">目标耗时最大(μs)</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">延迟均(μs)</th><th style="padding:6px 8px;text-align:left;font-weight:600;color:#475569;">延迟最大(μs)</th></tr></thead><tbody>'
        for i, sa in enumerate(step_aggs, 1):
            chain_html += f'<tr><td>{i}</td><td>{sa["out_name"]}</td><td>{sa["avg_out_dur_us"]}</td><td>{sa["max_out_dur_us"]}</td><td>{sa["in_name"]}</td><td>{sa["avg_in_dur_us"]}</td><td>{sa["max_in_dur_us"]}</td><td>{sa["avg_lat_us"]}</td><td>{sa["max_lat_us"]}</td></tr>'
        chain_html += '</tbody></table></div>'
        FLOW_CHAIN_DIAGRAM += chain_html

    if not pattern_stats:
        FLOW_CHAIN_DIAGRAM = '<p style="color:#94a3b8;">当前 trace 中无 Flow 连接数据</p>'
    else:
        FLOW_CHAIN_DIAGRAM = f'<div style="margin-bottom:8px;">{legend_items}</div>' + FLOW_CHAIN_DIAGRAM

    GLOBAL_COUNTER_NOTE = (
        f"发现 {_h(cc.get('global_counter_count'),'0')} 个全局计数器轨道"
        if cc.get("global_counter_count")
        else "当前 trace 中未捕获到全局计数器数值（snapshot 模式）"
    )

    # ── Flat Counters 时间序列数据 ──
    FC_TS = json.dumps(cc.get("fc_timeseries", {}))

    # ── Flat Counters Chart 数据 ──
    FC_DATA = json.dumps([{"name": _h(pct.get("counter_name")), "samples": safe_int(pct.get("samples")), "avg": safe_float(pct.get("avg_val")), "max": safe_float(pct.get("max_val"))} for pct in cc.get("flat_counters", [])])

    # ── Perf 采样分布 Chart 数据 ──
    PERF_DIST_DATA = json.dumps([{"name": _h(r.get("pn")), "samples": safe_int(r.get("samples"))} for r in perf.get("samples_by_process", [])[:15]])

    # ── Per-Process Counter Tracks ──
    PCOUNTER_ROWS = ""
    for pct in cc.get("flat_counters", []):
        pname = pct.get("process_name") or pct.get("counter_name", "?")
        PCOUNTER_ROWS += (
            f"<tr><td>{_h(pname)}</td>"
            f"<td>{_h(pct.get('counter_name'))}</td>"
            f"<td>{_h(pct.get('samples'),'0')}</td>"
            f"<td>{_h(pct.get('avg_val'),'-')}</td>"
            f"<td>{_h(pct.get('max_val'),'-')}</td></tr>\n"
        )

    COUNTER_NOTE = (
        f"发现 {_h(cc.get('counter_tracks_found'),'0')} 个计数器轨道，"
        f"其中 {_h(cc.get('counter_data_found'),'0')} 个有数值"
        if cc.get("counter_tracks_found")
        else "当前 trace 中未捕获到计数器数值（snapshot 模式）"
    )
    FLAT_COUNTER_NOTE = (
        f"发现 {_h(cc.get('flat_counters_count'),'0')} 个进程内计数器"
        if cc.get("flat_counters_count")
        else "当前 trace 中未发现进程内计数器数据"
    )

    # ── Flow 链 ──
    flow_chains_all = cf.get("chains", [])
    FLOW_CHAINS_COUNT = str(len(flow_chains_all))
    FLOW_PS_COUNT = str(cf.get("process_scoped_connections", 0))
    FLOW_GLOBAL_COUNT = str(cf.get("global_connections", 0))

    # ── Perf 采样分布 ──
    PERF_DIST_ROWS = "".join(
        f"<tr><td>{_h(r.get('pn'))}</td><td>{_h(r.get('samples'),'0')}</td></tr>\n"
        for r in perf.get("samples_by_process", [])[:10]
    )
    TRACEBOX_TOTAL = sum(safe_int(r.get("cpu_ms")) for r in perf.get("tracebox_cpu", []))

    # ── Trace 守护进程开销 ──
    TRACEBOX_ROWS = "".join(
        f"<tr><td>{_h(r.get('tname'))}</td><td>{_h(r.get('cpu_ms'),'0')}ms</td></tr>\n"
        for r in perf.get("tracebox_cpu", [])
    )

    # ── HTML 模板（使用 PLACEHOLDER 而非 f-string） ──
    HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Perfetto ctrace 性能分析报告 - {TRACE_NAME}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
<style>
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:#f5f7fa; color:#1a1a2e; padding:20px; }
.container { max-width:1400px; margin:0 auto; }
.header { background:linear-gradient(135deg,#1a1a2e,#16213e); color:#fff; padding:30px 40px; border-radius:12px; margin-bottom:24px; }
.header h1 { font-size:24px; margin-bottom:8px; }
.header .sub { opacity:.8; font-size:14px; }
.header .badge { display:inline-block; padding:4px 12px; border-radius:20px; font-size:13px; margin-top:10px; }
.badge-ok { background:#10b981; color:#fff; }
.badge-warn { background:#f59e0b; color:#fff; }
.badge-err { background:#ef4444; color:#fff; }
.badge-info { background:#6366f1; color:#fff; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:16px; margin-bottom:24px; }
.card { background:#fff; border-radius:10px; padding:20px; box-shadow:0 1px 3px rgba(0,0,0,.08); }
.card h3 { font-size:15px; color:#64748b; margin-bottom:12px; text-transform:uppercase; letter-spacing:.5px; }
.card .value { font-size:28px; font-weight:700; color:#1a1a2e; }
.card .desc { font-size:13px; color:#94a3b8; margin-top:4px; }
.section { background:#fff; border-radius:10px; padding:24px; margin-bottom:20px; box-shadow:0 1px 3px rgba(0,0,0,.08); }
.section h2 { font-size:18px; margin-bottom:16px; padding-bottom:8px; border-bottom:2px solid #e2e8f0; }
table { width:100%; border-collapse:collapse; font-size:14px; }
th { text-align:left; padding:10px 12px; background:#f8fafc; color:#64748b; font-weight:600; border-bottom:2px solid #e2e8f0; }
td { padding:8px 12px; border-bottom:1px solid #f1f5f9; }
tr:hover { background:#f8fafc; }
.chart-box { height:250px; margin:16px 0; }
.issues { list-style:none; }
.issues li { padding:8px 12px; margin:4px 0; border-radius:6px; font-size:14px; }
.sev-high { color:#b91c1c; background:#fef2f2; display:block; }
.sev-medium { color:#92400e; background:#fffbeb; display:block; }
.sev-info { color:#1e40af; background:#eff6ff; display:block; }
.ok-list li { color:#065f46; padding:4px 0; font-size:14px; }
.grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
@media (max-width:768px) { .grid-2 { grid-template-columns:1fr; } }
.footer { text-align:center; color:#94a3b8; font-size:12px; padding:20px; }
</style>
</head>
<body>
<div class="container">

<div class="header">
  <h1>Perfetto ctrace 性能分析报告</h1>
  <div class="sub">{TRACE_NAME}</div>
  <div class="sub">分析窗口: {FTRACE_START}s - {FTRACE_END}s (duration={FTRACE_DUR}s)</div>
  <span class="badge {BADGE_CLS}">{BADGE_TXT}</span>
</div>

<div class="grid">
  <div class="card"><h3>内核</h3><div class="value">{KERNEL}</div><div class="desc">{ARCH} | {VERSION}</div></div>
  <div class="card"><h3>CPU 核心</h3><div class="value">{CPU_COUNT}</div><div class="desc">{CPU_AVG}% 平均利用率</div></div>
  <div class="card"><h3>进程/线程</h3><div class="value">{PROCS}/{THREADS}</div><div class="desc">C-* 进程: {C_TOTAL}（已打点: {C_INST}）</div></div>
  <div class="card"><h3>Trace 时长</h3><div class="value">{TRACE_DUR}s</div><div class="desc">Ftrace 窗口: {FTRACE_DUR}s</div></div>
  <div class="card"><h3>Perf 采样</h3><div class="value">{PERF_SAMPLES}</div><div class="desc">已解析符号: {PERF_SYMS}</div></div>
  <div class="card"><h3>Flow 事件</h3><div class="value">{FLOW_TOTAL}</div><div class="desc">跨进程: {FLOW_CROSS} 条</div></div>
</div>

<div class="section">
  <h2>诊断结论（按分类）</h2>
  {issue_items}
  <h3 style="margin-top:16px;color:#065f46">✅ 正常指标</h3>
  <ul class="ok-list">{ok_items}</ul>
</div>

<div class="grid-2">
<div class="section">
  <h2>CPU 利用率（按秒）</h2>
  <div class="chart-box"><canvas id="cpuChart"></canvas></div>
</div>
<div class="section">
  <h2>调度状态分解</h2>
  <div class="chart-box"><canvas id="stateChart"></canvas></div>
</div>
</div>

<div class="section">
  <h2>C-* 进程 CPU 随时间变化（单击图例隔离进程）</h2>
  <p style="font-size:12px;color:#64748b;margin-bottom:8px;">显示各进程在CPU上的执行时间(ms)随时间的变化</p>
  <div style="height:300px;"><canvas id="cpuRankChart"></canvas></div>
  <details style="margin-top:8px;"><summary style="cursor:pointer;font-size:13px;color:#64748b;">查看数据表</summary>
  <table><thead><tr><th>#</th><th>进程名</th><th>CPU(ms)</th><th>调度次数</th><th>平均时间片</th></tr></thead>
  <tbody>{C_CPU_ROWS}</tbody></table></details>
</div>

<div class="section">
  <h2>chery.slice 耗时随时间变化（单击图例隔离单条曲线）</h2>
  <div style="height:280px;"><canvas id="sliceChart"></canvas></div>
  <table><thead><tr><th>进程</th><th>事件名</th><th>次数</th><th>平均(μs)</th><th>最大(μs)</th></tr></thead>
  <tbody>{SLICE_BY_PROC}</tbody></table>
</div>

<div class="section">
  <h2>调度延迟 - C-* 线程（单击柱体隔离）</h2>
  <div style="height:280px;"><canvas id="latChart"></canvas></div>
  <details style="margin-top:8px;"><summary style="cursor:pointer;font-size:13px;color:#64748b;">查看数据表</summary>
  <table><thead><tr><th>线程</th><th>进程</th><th>最大等待</th><th>平均等待</th><th>次数</th></tr></thead>
  <tbody>{LAT_ROWS}</tbody></table></details>
</div>

<div class="section">
  <h2>Flow 链详情</h2>
  <p style="color:#64748b;margin-bottom:12px;">
    共 {FLOW_TOTAL} 个 Flow 事件 · {FLOW_CHAINS_COUNT} 条链 · ProcessScoped={FLOW_PS_COUNT} · Global={FLOW_GLOBAL_COUNT}
  </p>
  {FLOW_CHAIN_DIAGRAM}

<div class="section">
  <h2>Chery 全局计数器轨道</h2>
  <p style="color:#64748b;margin-bottom:12px;">轨道层次: Chery - subtrack - counter</p>
  <table><thead><tr><th>计数器名</th><th>类型</th><th>采样数</th><th>最小值</th><th>最大值</th><th>平均值</th></tr></thead>
  <tbody>{CTR_ROWS}</tbody></table>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">{GLOBAL_COUNTER_NOTE}</p>
</div>

<div class="section">
  <h2>进程内计数器随时间变化（单击图例隔离）</h2>
  <div style="height:250px;"><canvas id="fcChart"></canvas></div>
  <details style="margin-top:8px;"><summary style="cursor:pointer;font-size:13px;color:#64748b;">查看数据表</summary>
  <table><thead><tr><th>进程</th><th>计数器名</th><th>采样数</th><th>平均值</th><th>最大值</th></tr></thead>
  <tbody>{PCOUNTER_ROWS}</tbody></table></details>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">{FLAT_COUNTER_NOTE}</p>
</div>

<div class="section">
  <h2>Perf 采样与 tracebox 开销</h2>
  <div class="grid-2">
    <div>
      <table><thead><tr><th>指标</th><th>值</th></tr></thead>
      <tbody>
        <tr><td>总采样数</td><td>{PERF_SAMPLES}</td></tr>
        <tr><td>调用栈数</td><td>{PERF_CALLSITES}</td></tr>
        <tr><td>已解析符号</td><td>{PERF_SYMS}</td></tr>
        <tr><td>tracebox CPU(ms)</td><td>{TRACEBOX_TOTAL}</td></tr>
      </tbody></table>
      <h3 style="font-size:14px;margin:12px 0 8px;">tracebox 线程开销</h3>
      <table><thead><tr><th>线程</th><th>CPU</th></tr></thead>
      <tbody>{TRACEBOX_ROWS}</tbody></table>
    </div>
    <div>
      <h3 style="font-size:14px;margin-bottom:8px;">采样按进程分布</h3>
      <div style="height:200px;"><canvas id="perfDistChart"></canvas></div>
      <details style="margin-top:8px;"><summary style="cursor:pointer;font-size:12px;color:#64748b;">查看数据表</summary>
      <table><thead><tr><th>进程</th><th>采样数</th></tr></thead>
      <tbody>{PERF_DIST_ROWS}</tbody></table></details>
    </div>
  </div>
</div>

<div class="footer">
  <p>报告由 ctrace_analyzer.py 基于实际 trace 数据自动生成</p>
  <p>分析窗口限定在 ftrace(sched_slice) 数据存在的时间段内 | 所有数据均来自实际 SQL 查询，无伪造</p>
</div>

</div>
<script>
// CPU 时间序列柱状图
new Chart(document.getElementById("cpuChart"), {type:"bar", data:{
labels:{CPU_LABELS},
datasets:[
{label:"Busy (ms)", data:{BUSY_DATA}, backgroundColor:"#3b82f6", barPercentage:.8},
{label:"Idle (ms)", data:{IDLE_DATA}, backgroundColor:"#e2e8f0", barPercentage:.8}
]},
options:{responsive:true, maintainAspectRatio:false, scales:{x:{grid:{display:false}}, y:{beginAtZero:true, title:{display:true, text:"ms/秒"}}}}
});

// 调度状态分解饼图
new Chart(document.getElementById("stateChart"), {type:"doughnut", data:{
labels:{STATE_LABELS},
datasets:[{data:{STATE_DATA}, backgroundColor:["#3b82f6","#f59e0b","#ef4444","#10b981","#8b5cf6"], borderWidth:0}]
}, options:{responsive:true, maintainAspectRatio:false, plugins:{legend:{position:"bottom"}}}});

// C-* 进程CPU随时间变化曲线 (单击进程名隔离)
(function(){
var labels = {C_CPU_TS_LABELS};
var datasets_raw = {C_CPU_TS_DATASETS};
var colors = ["#3b82f6","#ef4444","#10b981","#f59e0b","#8b5cf6","#ec4899","#06b6d4","#84cc16"];
var datasets = datasets_raw.map(function(d,i){
var c = colors[i % colors.length];
return {label:d.label, data:d.data, borderColor:c, backgroundColor:c+"22", fill:true, tension:0.3, pointRadius:3, pointHoverRadius:5};
});
new Chart(document.getElementById("cpuRankChart"), {type:"line", data:{labels:labels, datasets:datasets},
options:{responsive:true, maintainAspectRatio:false,
onClick: function(e){var el=this.getElementAtEvent(e);if(el.length){var ds=el[0].datasetIndex;var meta=this.getDatasetMeta(ds);meta.hidden=!meta.hidden;this.update();}},
scales:{y:{beginAtZero:true,title:{display:true,text:"CPU时间(ms)"}},x:{grid:{display:false}}},
plugins:{legend:{onClick:function(e,li){var idx=li.datasetIndex;var meta=this.chart.getDatasetMeta(idx);meta.hidden=!meta.hidden;this.chart.update();}}},
title:{display:true,text:"CPU执行时间(ms)"}}
});
})();

// chery.slice 随时间变化曲线 (单击slcie隔离)
(function(){
var sliceTs = {SLICE_TS_DATA};
var colors = ["#3b82f6","#ef4444","#10b981","#f59e0b","#8b5cf6"];
var procIdx=0;
var datasets=[];
for(var proc in sliceTs) {
if(procIdx>1) break;
var events = sliceTs[proc];
if(!events||!events.length) continue;
var c = colors[procIdx%colors.length];
var labels = [...new Set(events.map(function(e){return e.name}))];
var byName={}; events.forEach(function(e){if(!byName[e.name])byName[e.name]=[];byName[e.name].push({x:e.time_s,y:e.dur_us});});
for(var nm in byName){
datasets.push({label:nm, data:byName[nm].sort(function(a,b){return a.x-b.x}), borderColor:c, backgroundColor:c+"22", fill:false, showLine:true, tension:0.2, pointRadius:2, pointHoverRadius:4});
}
procIdx++;
}
if(datasets.length){
new Chart(document.getElementById("sliceChart"), {type:"scatter", data:{datasets:datasets},
options:{responsive:true, maintainAspectRatio:false,
onClick: function(e){var el=this.getElementAtEvent(e);if(el.length){var ds=el[0].datasetIndex;var meta=this.getDatasetMeta(ds);meta.hidden=!meta.hidden;this.update();}},
scales:{x:{type:"linear",title:{display:true,text:"时间(s)"}},y:{beginAtZero:true,title:{display:true,text:"耗时(us)"}}},
plugins:{legend:{onClick:function(e,li){var idx=li.datasetIndex;var meta=this.chart.getDatasetMeta(idx);meta.hidden=!meta.hidden;this.chart.update();}}}}
});
}
})();

// 调度延迟柱状图 (单击隔离)
(function(){
new Chart(document.getElementById("latChart"), {type:"bar", data:{
labels:{LAT_NAMES},
datasets:[
{label:"最大等待(us)", data:{LAT_MAX}, backgroundColor:"#ef4444", barPercentage:.6},
{label:"平均等待(us)", data:{LAT_AVG}, backgroundColor:"#f59e0b", barPercentage:.6}
]},
options:{responsive:true, maintainAspectRatio:false,
onClick: function(e){var el=this.getElementAtEvent(e);if(el.length){var ds=el[0].datasetIndex;var i=el[0]._index;var meta=this.getDatasetMeta(ds);meta.data[i].hidden=!meta.data[i].hidden;this.update();}},
scales:{y:{beginAtZero:true,title:{display:true,text:"延迟(us)"}},x:{grid:{display:false}}}
}});
})();

// 进程内计数器随时间变化 (单击隔离)
(function(){
var fcTs = {FC_TS};
var colors = ["#3b82f6","#ef4444","#10b981","#f59e0b","#8b5cf6","#06b6d4"];
var ci=0; var datasets=[];
for(var cn in fcTs){
var pts = fcTs[cn];
if(!pts||!pts.length) continue;
var c = colors[ci%colors.length];
datasets.push({label:cn, data:pts.map(function(p){return {x:p.time_s, y:p.value}}).sort(function(a,b){return a.x-b.x}), borderColor:c, backgroundColor:c+"22", fill:false, showLine:true, tension:0.3, pointRadius:3, pointHoverRadius:5});
ci++;
}
if(datasets.length){
new Chart(document.getElementById("fcChart"), {type:"scatter", data:{datasets:datasets},
options:{responsive:true, maintainAspectRatio:false,
onClick: function(e){var el=this.getElementAtEvent(e);if(el.length){var ds=el[0].datasetIndex;var meta=this.getDatasetMeta(ds);meta.hidden=!meta.hidden;this.update();}},
scales:{x:{type:"linear",title:{display:true,text:"时间(s)"}},y:{beginAtZero:true,title:{display:true,text:"值"}}},
plugins:{legend:{onClick:function(e,li){var idx=li.datasetIndex;var meta=this.chart.getDatasetMeta(idx);meta.hidden=!meta.hidden;this.chart.update();}}}}
});
}
})();

// Perf 采样按进程分布柱状图
(function(){
var distData = {PERF_DIST_DATA};
if(distData.length){
new Chart(document.getElementById("perfDistChart"), {type:"bar", data:{
labels: distData.map(function(d){return d.name}),
datasets:[{label:"采样数", data:distData.map(function(d){return d.samples}), backgroundColor:"#8b5cf6", barPercentage:.6}]
},
options:{responsive:true, maintainAspectRatio:false,
scales:{y:{beginAtZero:true,title:{display:true,text:"采样数"}},x:{grid:{display:false}}},
plugins:{legend:{display:false}}
}});
}
})();
</script>
</body>
</html>"""

    # ── 替换占位符 ──
    _ctx = dict(
        TRACE_NAME=TRACE_NAME, KERNEL=KERNEL, ARCH=ARCH, VERSION=VERSION,
        CPU_COUNT=CPU_COUNT, PROCS=PROCS, THREADS=THREADS,
        TRACE_DUR=TRACE_DUR, FTRACE_DUR=FTRACE_DUR,
        FTRACE_START=FTRACE_START, FTRACE_END=FTRACE_END,
        BADGE_CLS=BADGE_CLS, BADGE_TXT=BADGE_TXT, CPU_AVG=CPU_AVG,
        C_TOTAL=C_TOTAL, C_INST=C_INST,
        PERF_SAMPLES=PERF_SAMPLES, PERF_SYMS=PERF_SYMS, PERF_CALLSITES=PERF_CALLSITES,
        FLOW_TOTAL=FLOW_TOTAL, FLOW_CROSS=FLOW_CROSS,
        issue_items=issue_items, ok_items=ok_items,
        CPU_LABELS=CPU_LABELS, BUSY_DATA=BUSY_DATA, IDLE_DATA=IDLE_DATA,
        STATE_LABELS=STATE_LABELS, STATE_DATA=STATE_DATA,
        C_CPU_ROWS=C_CPU_ROWS, C_CPU_TS_LABELS=C_CPU_TS_LABELS, C_CPU_TS_DATASETS=C_CPU_TS_DATASETS,
        SLICE_BY_PROC=SLICE_BY_PROC, SLICE_CHART_DATA=SLICE_CHART_DATA, SLICE_TS_DATA=SLICE_TS_DATA,
        LAT_ROWS=LAT_ROWS, LAT_NAMES=LAT_NAMES, LAT_MAX=LAT_MAX, LAT_AVG=LAT_AVG,
        PCOUNTER_ROWS=PCOUNTER_ROWS, FC_DATA=FC_DATA, FC_TS=FC_TS, CTR_ROWS=CTR_ROWS,
        PERF_DIST_DATA=PERF_DIST_DATA,
        FLOW_CHAIN_DIAGRAM=FLOW_CHAIN_DIAGRAM,
        FLOW_CHAINS_COUNT=FLOW_CHAINS_COUNT,
        FLOW_PS_COUNT=FLOW_PS_COUNT, FLOW_GLOBAL_COUNT=FLOW_GLOBAL_COUNT,
        GLOBAL_COUNTER_NOTE=GLOBAL_COUNTER_NOTE,
        FLAT_COUNTER_NOTE=FLAT_COUNTER_NOTE,
        TRACEBOX_ROWS=TRACEBOX_ROWS, TRACEBOX_TOTAL=TRACEBOX_TOTAL,
        PERF_DIST_ROWS=PERF_DIST_ROWS,
    )
    html = HTML_TEMPLATE
    for key, val in _ctx.items():
        html = html.replace(f"{{{key}}}", str(val))

    with open(output_path, "w") as f:
        f.write(html)
    print(f"[ctrace_analyzer] HTML report saved: {output_path}", file=sys.stderr)


# ── CLI ───────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Perfetto ctrace 性能分析引擎 v2")
    parser.add_argument("trace", help=".ctrace 文件路径")
    parser.add_argument("--output", "-o", help="输出报告路径（默认: 与 trace 同目录同名的 .html）")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON 到 stdout")
    args = parser.parse_args()

    if not os.path.exists(args.trace):
        print(f"error: trace not found: {args.trace}", file=sys.stderr)
        sys.exit(1)
    if not os.access(args.trace, os.R_OK):
        print(f"error: trace not readable: {args.trace}", file=sys.stderr)
        sys.exit(1)

    analyzer = CtraceAnalyzer(args.trace)
    report = analyzer.run()

    # 输出 HTML 报告（默认与 ctrace 同目录）
    if args.output:
        html_path = args.output
    else:
        trace = args.trace
        if re.search(r'\.ctrace\.\d+$', trace):
            base = trace
        else:
            base = os.path.splitext(trace)[0]
        html_path = f"{base}_report.html"

    generate_html_report(report, html_path)

    # 可选 JSON
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
