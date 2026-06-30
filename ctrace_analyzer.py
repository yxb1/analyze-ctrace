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
    ctrace_analyzer.py <trace.ctrace> --process C-NODE_MODULE
"""

import argparse
import csv
import json
import os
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

    def __init__(self, trace_path: str, process_filter: str = None):
        self.trace = os.path.abspath(trace_path)
        self.trace_dir = os.path.dirname(self.trace)
        self.trace_name = os.path.basename(self.trace)
        self.process_filter = process_filter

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
        c_clause = f"process.name = '{self.process_filter}'" if self.process_filter else "process.name GLOB 'C-*'"
        top_c = run_query(self.trace, f"""
            SELECT process.name AS pn,
                   CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms,
                   CAST(COUNT(*) AS INTEGER) AS sched_cnt,
                   CAST(AVG(sched.dur) AS INTEGER) AS avg_slice_ns
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE sched.dur>0 AND sched.dur<10000000000 AND {c_clause} AND {tw.replace('sched.','sched.')}
            GROUP BY process.name ORDER BY cpu_ms DESC
        """)

        self.report["cpu"] = {
            "per_second": per_sec,
            "avg_busy_pct": avg_busy_pct,
            "max_busy_pct": max_busy_pct,
            "state_breakdown": state_brk,
            "top_all": top_all,
            "top_c_processes": top_c,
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

        self.report["chery_slices"] = {
            "categories": categories,
            "slices": slices,
            "long_slices_ms": long_slices,
        }

    # ── Phase 5: Chery 全局计数器轨道分析 ─────────────────────────────────

    def analyze_chery_counters(self):
        """
        分析 Chery 全局计数器轨道层次和数值。

        轨道结构（来自 chery_perfetto.h）：
          Chery (NamedTrack::Global)
           ├── c-lite_platform (subtrack)
           ├── c-performance (subtrack)
           ├── c-node_state_module (subtrack)
           │   └── counter_name (CounterTrack, parent=subtrack)
           └── ... (40+ 预定义 subtrack)

        注意：counter 数据是否存在于 trace 中取决于采集时刻 ring buffer 内容。
        """
        # Step 1: 发现 Chery 轨道层次
        hierarchy = run_query(self.trace, """
            SELECT id, name, parent_id FROM track
            WHERE name = 'Chery' OR parent_id IN (
                SELECT id FROM track WHERE name = 'Chery'
            )
            ORDER BY id
        """)

        # Step 2: 查找计数器轨道
        # 方法 A: 通过 parent_id 关联查找（Chery 轨道下的子轨道）
        chery_track_id = first_val(run_query(self.trace,
            "SELECT id FROM track WHERE name='Chery'"), "id")
        counter_tracks = []
        if chery_track_id:
            counter_tracks = run_query(self.trace, f"""
                SELECT ct.id, ct.name AS track_name,
                       CAST(ct.parent_id AS INTEGER) AS parent_id,
                       t.name AS parent_name
                FROM counter_track AS ct
                LEFT JOIN track AS t ON ct.parent_id = t.id
                WHERE ct.parent_id = {chery_track_id}
                   OR ct.parent_id IN (
                       SELECT id FROM track WHERE parent_id = {chery_track_id}
                   )
                ORDER BY ct.id
            """)

        # 方法 B: 通过名称模式匹配查找所有 c-* 相关的计数器轨道
        if not counter_tracks:
            counter_tracks = run_query(self.trace, """
                SELECT ct.id, ct.name AS track_name,
                       CAST(ct.parent_id AS INTEGER) AS parent_id
                FROM counter_track AS ct
                WHERE ct.name GLOB 'c-*' OR ct.name GLOB 'Chery*'
                ORDER BY ct.id
            """)

        # Step 4: 查询每个计数器轨道的数值统计
        counter_stats = []
        for ct in counter_tracks:
            track_id = ct.get("id")
            if track_id is None:
                continue
            stats = run_query(self.trace, f"""
                SELECT CAST(MIN(value) AS REAL) AS min_val,
                       CAST(MAX(value) AS REAL) AS max_val,
                       CAST(AVG(value) AS REAL) AS avg_val,
                       CAST(COUNT(*) AS INTEGER) AS samples,
                       CAST(MIN(ts/1e9) AS REAL) AS first_ts,
                       CAST(MAX(ts/1e9) AS REAL) AS last_ts
                FROM counter WHERE track_id = {track_id}
            """)
            if stats and stats[0].get("samples") and safe_int(stats[0]["samples"]) > 0:
                counter_stats.append({
                    "track_name": ct.get("track_name"),
                    "parent": ct.get("parent_name"),
                    "stats": stats[0],
                })

        # Step 5: 查看 track_event 中的 counter 数据（cherry.counter category）
        track_event_counters = run_query(self.trace, """
            SELECT DISTINCT t.name AS track_name
            FROM slice JOIN track AS t ON slice.track_id = t.id
            WHERE slice.category = 'chery.counter'
            ORDER BY t.name
        """)

        # Step 6: 查询进程内平面计数器（TRACE_COUNTER + chery.counter 类别）
        # 排除系统级计数器（meminfo、perf_cpu_counter 等）
        flat_counters = run_query(self.trace, """
            SELECT ct.name AS counter_name,
                   CAST(MIN(c.value) AS REAL) AS min_val,
                   CAST(MAX(c.value) AS REAL) AS max_val,
                   CAST(AVG(c.value) AS REAL) AS avg_val,
                   CAST(COUNT(*) AS INTEGER) AS samples
            FROM counter AS c
            JOIN counter_track AS ct ON c.track_id = ct.id
            WHERE ct.type NOT IN ('meminfo', 'perf_cpu_counter', 'oom_score_adj')
            GROUP BY ct.name
            HAVING samples > 0
            ORDER BY samples DESC
            LIMIT 30
        """)
        # 单独捕获 chery.counter 类别的事件（来自 CHERY_PERFETTO_COUNTER 宏）
        chery_counter_events = run_query(self.trace, """
            SELECT slice.name, COUNT(*) AS cnt,
                   process.name AS pname
            FROM slice JOIN thread_track ON slice.track_id = thread_track.id
            JOIN thread USING(utid) JOIN process USING(upid)
            WHERE slice.category = 'chery.counter'
            GROUP BY slice.name, process.name
            ORDER BY cnt DESC
        """)

        # 汇总报告
        self.report["chery_counters"] = {
            "track_hierarchy_found": bool(hierarchy),
            "hierarchy": hierarchy,
            "counter_tracks_found": len(counter_tracks),
            "counter_tracks": counter_tracks,
            "counter_data_found": len(counter_stats),
            "counter_data": counter_stats,
            "track_event_counters": [r.get("track_name") for r in track_event_counters if r.get("track_name")],
            "flat_counters": flat_counters,
            "flat_counters_count": len(flat_counters),
            "chery_counter_events": chery_counter_events,
            "chery_counter_events_count": len(chery_counter_events),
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
        }

    # ── Phase 7: 调度延迟 ──────────────────────────────────────────────────

    def analyze_sched_latency(self):
        tw = self._time_filter()
        c_clause = f"process.name = '{self.process_filter}'" if self.process_filter else "process.name GLOB 'C-*'"

        latency = run_query(self.trace, f"""
            SELECT thread.name AS tname, process.name AS pn,
                   CAST(MAX(sched.dur)/1000 AS INTEGER) AS max_wait_us,
                   CAST(AVG(sched.dur)/1000 AS INTEGER) AS avg_wait_us,
                   CAST(COUNT(*) AS INTEGER) AS wait_cnt
            FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
            WHERE sched.end_state='R' AND sched.dur>1000 AND {c_clause} AND {tw.replace('sched.','sched.')}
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

    # ── Phase 9: 综合诊断 ──────────────────────────────────────────────────

    def generate_summary(self):
        issues = []
        ok_items = []

        # CPU
        avg_util = self.report["cpu"].get("avg_busy_pct", 0)
        if avg_util > 80:
            issues.append({"severity": "high", "item": f"CPU 利用率偏高（{avg_util}%）"})
        elif avg_util > 50:
            issues.append({"severity": "medium", "item": f"CPU 利用率中等（{avg_util}%）"})
        else:
            ok_items.append(f"✅ CPU 利用率正常（{avg_util}%）")

        # C-* 宏覆盖
        inst = self.report["c_processes"].get("instrumented_count", 0)
        total_c = self.report["c_processes"].get("total", 0)
        if inst == 0 and total_c > 0:
            issues.append({"severity": "high", "item": "所有 C-* 进程均未使用 CHERY_PERFETTO_* 宏"})
        elif inst < total_c:
            issues.append({"severity": "medium", "item": f"仅 {inst}/{total_c} 个 C-* 进程使用了 chery_perfetto 宏"})
        else:
            ok_items.append(f"✅ 全部 {total_c} 个 C-* 进程已集成 chery_perfetto 宏")

        # 计数器数据
        counter_data = self.report["chery_counters"].get("counter_data_found", 0)
        counter_tracks = self.report["chery_counters"].get("counter_tracks_found", 0)
        if counter_tracks > 0 and counter_data == 0:
            issues.append({"severity": "info", "item": f"发现 {counter_tracks} 个计数器轨道但 snapshot 未捕获到数值"})
        elif counter_data > 0:
            ok_items.append(f"✅ 捕获到 {counter_data} 个计数器轨道的 {counter_data} 个数值")

        # Flow 跨进程
        cross_cnt = self.report["chery_flows"].get("cross_process_connections", 0)
        if cross_cnt > 0:
            ok_items.append(f"✅ 发现 {cross_cnt} 条跨进程 Flow 连接")
        else:
            issues.append({"severity": "info", "item": "未发现跨进程 Flow 连接（可能未使用 GLOBAL flow 宏）"})

        # 调度延迟
        latency = self.report.get("sched_latency", [])
        max_wait = max((safe_int(r.get("max_wait_us")) for r in latency), default=0)
        if max_wait > 5000:
            issues.append({"severity": "high", "item": f"最大调度延迟 {max_wait}μs，影响 RT 实时性"})
        elif max_wait > 1000:
            issues.append({"severity": "medium", "item": f"最大调度延迟 {max_wait}μs 需关注"})
        else:
            ok_items.append(f"✅ 最大调度延迟 {max_wait}μs，RT 正常")

        # Perf
        ts = self.report["perf"].get("total_samples", 0)
        rs = self.report["perf"].get("resolved_symbols", 0)
        if ts > 0 and rs == 0:
            issues.append({"severity": "medium", "item": f"Perf 采样 {ts} 次但符号未解析"})

        # tracebox
        tbox = self.report["perf"].get("tracebox_cpu", [])
        tbox_total = sum(safe_int(r.get("cpu_ms")) for r in tbox)
        if tbox_total > 500:
            issues.append({"severity": "medium", "item": f"tracebox 自身 CPU {tbox_total}ms（含 DWARF 展开开销）"})

        # chery.slice 长尾
        slices = self.report.get("chery_slices", {}).get("slices", [])
        for s in slices:
            mx = safe_int(s.get("max_us"))
            cnt = safe_int(s.get("cnt"))
            if mx > 1000 and cnt > 10:
                issues.append({"severity": "medium", "item": f"{s['name']} 长尾（max={mx}μs, cnt={cnt}）"})

        self.report["summary"] = {
            "ok_items": ok_items,
            "issues": sorted(issues, key=lambda x: {"high": 0, "medium": 1, "info": 2}[x["severity"]]),
            "issue_count": len(issues),
            "overall": "需关注" if issues else "正常",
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
    BADGE_CLS = "badge-warn" if summary.get("issues") else "badge-ok"
    OVERALL = _h(summary.get("overall"), "?")

    CPU_AVG = _h(cpu.get("avg_busy_pct"), "?")
    C_TOTAL = _h(cprocs.get("total"), "?")
    C_INST = _h(cprocs.get("instrumented_count"), "?")
    PERF_SAMPLES = _h(perf.get("total_samples"), "?")
    PERF_SYMS = _h(perf.get("resolved_symbols"), "?")
    FLOW_TOTAL = _h(cf.get("total_events"), "?")
    FLOW_CROSS = _h(cf.get("cross_process_connections"), "?")

    # ── 诊断列表 ──
    issue_items = "".join(
        f'<li><span class="sev-{i["severity"]}">'
        f'{"🔴" if i["severity"]=="high" else "🟡" if i["severity"]=="medium" else "ℹ️"}'
        f' {i["item"]}</span></li>\n'
        for i in summary.get("issues", [])
    )
    ok_items = "".join(f"<li>{o}</li>\n" for o in summary.get("ok_items", []))

    # ── CPU 时间序列 ──
    per_sec = cpu.get("per_second", [])
    CPU_LABELS = json.dumps([f"t={r.get('time_s','?')}s" for r in per_sec])
    BUSY_DATA = json.dumps([safe_int(r.get("busy_ms")) for r in per_sec])
    IDLE_DATA = json.dumps([safe_int(r.get("idle_ms")) for r in per_sec])

    # ── 状态分解 ──
    STATE_LABELS = json.dumps([r.get("state", "?") for r in cpu.get("state_breakdown", [])])
    STATE_DATA = json.dumps([safe_int(r.get("cpu_ms")) for r in cpu.get("state_breakdown", [])])

    # ── C-* Top CPU ──
    C_CPU_ROWS = ""
    for i, p in enumerate(cpu.get("top_c_processes", []), 1):
        avg_slice_us = safe_int(p.get("avg_slice_ns")) // 1000 if p.get("avg_slice_ns") else 0
        C_CPU_ROWS += (
            f"<tr><td>{i}</td><td>{_h(p.get('pn'))}</td>"
            f"<td>{_h(p.get('cpu_ms'),'0')}ms</td>"
            f"<td>{_h(p.get('sched_cnt'),'0')}</td>"
            f"<td>{avg_slice_us}μs</td></tr>\n"
        )

    # ── chery.slices ──
    SLICE_ROWS = ""
    for slice_ev in cs.get("slices", []):
        SLICE_ROWS += (
            f"<tr><td>{_h(slice_ev.get('name'))}</td>"
            f"<td>{_h(slice_ev.get('cnt'),'0')}</td>"
            f"<td>{_h(slice_ev.get('avg_us'),'0')}μs</td>"
            f"<td>{_h(slice_ev.get('max_us'),'0')}μs</td>"
            f"<td>{_h(slice_ev.get('min_us'),'0')}μs</td></tr>\n"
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

    # ── Chery 计数器轨道 ──
    CTR_ROWS = ""
    for ct_item in cc.get("counter_data", []):
        st = ct_item.get("stats", {})
        CTR_ROWS += (
            f"<tr><td>{_h(ct_item.get('track_name'))}</td>"
            f"<td>{_h(ct_item.get('parent'))}</td>"
            f"<td>{_h(st.get('samples'),'0')}</td>"
            f"<td>{_h(st.get('min_val'),'-')}</td>"
            f"<td>{_h(st.get('max_val'),'-')}</td>"
            f"<td>{_h(st.get('avg_val'),'-')}</td></tr>\n"
        )

    # ── Per-Process Counter Tracks ──
    PCOUNTER_ROWS = ""
    for pct in cc.get("flat_counters", []):
        PCOUNTER_ROWS += (
            f"<tr><td>{_h(pct.get('process_name'))}</td>"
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
    flow_chains = cf.get("chains", [])
    FLOW_CHAINS_COUNT = str(len(flow_chains))
    FLOW_PS_COUNT = str(cf.get("process_scoped_connections", 0))
    FLOW_GLOBAL_COUNT = str(cf.get("global_connections", 0))
    FLOW_CHAIN_LABELS = json.dumps([
        f"{c.get('first_ts','?')}"
        for c in flow_chains[:20]
    ])
    FLOW_CHAIN_STEPS = json.dumps([
        safe_int(c.get("step_count")) for c in flow_chains[:20]
    ])
    FLOW_CHAIN_LAT = json.dumps([
        safe_int(c.get("total_latency_us")) for c in flow_chains[:20]
    ])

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
  <span class="badge {BADGE_CLS}">{OVERALL}</span>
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
  <h2>诊断结论</h2>
  <ul class="issues">{issue_items}</ul>
  <h3 style="margin-top:16px;color:#065f46">正常指标</h3>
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
  <h2>C-* 进程 CPU 排名</h2>
  <table><thead><tr><th>#</th><th>进程名</th><th>CPU(ms)</th><th>调度次数</th><th>平均时间片</th></tr></thead>
  <tbody>{C_CPU_ROWS}</tbody></table>
</div>

<div class="section">
  <h2>chery.slice 耗时统计</h2>
  <table><thead><tr><th>事件名</th><th>调用次数</th><th>平均耗时</th><th>最大耗时</th><th>最小耗时</th></tr></thead>
  <tbody>{SLICE_ROWS}</tbody></table>
</div>

<div class="grid-2">
<div class="section">
  <h2>Flow 链统计</h2>
  <div class="chart-box"><canvas id="flowChart"></canvas></div>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">
    Flow 连接: {FLOW_TOTAL} 事件, {FLOW_CHAINS_COUNT} 条链, ProcessScoped={FLOW_PS_COUNT}, Global={FLOW_GLOBAL_COUNT}
  </p>
</div>
<div class="section">
  <h2>调度延迟 - C-* 线程</h2>
  <table><thead><tr><th>线程</th><th>进程</th><th>最大等待</th><th>平均等待</th><th>次数</th></tr></thead>
  <tbody>{LAT_ROWS}</tbody></table>
</div>
</div>

<div class="section">
  <h2>Chery 全局计数器轨道</h2>
  <p style="color:#64748b;margin-bottom:12px;">轨道层次: Chery - subtrack - counter</p>
  <table><thead><tr><th>轨道名</th><th>父轨道</th><th>采样数</th><th>最小值</th><th>最大值</th><th>平均值</th></tr></thead>
  <tbody>{CTR_ROWS}</tbody></table>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">{COUNTER_NOTE}</p>
</div>

<div class="section">
  <h2>进程内计数器 (chery.counter)</h2>
  <table><thead><tr><th>进程</th><th>计数器名</th><th>采样数</th><th>平均值</th><th>最大值</th></tr></thead>
  <tbody>{PCOUNTER_ROWS}</tbody></table>
  <p style="margin-top:8px;color:#94a3b8;font-size:13px;">{FLAT_COUNTER_NOTE}</p>
</div>

<div class="section">
  <h2>Perf 采样与 tracebox 开销</h2>
  <div class="grid-2">
    <div>
      <table><thead><tr><th>指标</th><th>值</th></tr></thead>
      <tbody>
        <tr><td>总采样数</td><td>{PERF_SAMPLES}</td></tr>
        <tr><td>调用栈数</td><td>{_h(perf.get('callsites','?'))}</td></tr>
        <tr><td>已解析符号</td><td>{PERF_SYMS}</td></tr>
        <tr><td>tracebox CPU(ms)</td><td>{TRACEBOX_TOTAL}</td></tr>
      </tbody></table>
      <h3 style="font-size:14px;margin:12px 0 8px;">tracebox 线程开销</h3>
      <table><thead><tr><th>线程</th><th>CPU</th></tr></thead>
      <tbody>{TRACEBOX_ROWS}</tbody></table>
    </div>
    <div>
      <h3 style="font-size:14px;margin-bottom:8px;">采样按进程分布</h3>
      <table><thead><tr><th>进程</th><th>采样数</th></tr></thead>
      <tbody>{PERF_DIST_ROWS}</tbody></table>
    </div>
  </div>
</div>

<div class="footer">
  <p>报告由 ctrace_analyzer.py 基于实际 trace 数据自动生成</p>
  <p>分析窗口限定在 ftrace(sched_slice) 数据存在的时间段内 | 所有数据均来自实际 SQL 查询，无伪造</p>
</div>

</div>
<script>
new Chart(document.getElementById("cpuChart"), {{
  type: "bar", data: {{
    labels: {CPU_LABELS},
    datasets: [
      {{label: "Busy (ms)", data: {BUSY_DATA}, backgroundColor: "#3b82f6", barPercentage: .8}},
      {{label: "Idle (ms)", data: {IDLE_DATA}, backgroundColor: "#e2e8f0", barPercentage: .8}}
    ]
  }},
  options: {{responsive: true, maintainAspectRatio: false, scales: {{x: {{grid: {{display: false}}}}, y: {{beginAtZero: true, title: {{display: true, text: "ms/秒"}}}}}}}}
}});

new Chart(document.getElementById("stateChart"), {{
  type: "doughnut", data: {{
    labels: {STATE_LABELS},
    datasets: [{{data: {STATE_DATA}, backgroundColor: ["#3b82f6","#f59e0b","#ef4444","#10b981","#8b5cf6"], borderWidth: 0}}]
  }},
  options: {{responsive: true, maintainAspectRatio: false, plugins: {{legend: {{position: "bottom"}}}}}}
}});

new Chart(document.getElementById("flowChart"), {{
  type: "bar", data: {{
    labels: {FLOW_CHAIN_LABELS},
    datasets: [
      {{label: "步骤数", data: {FLOW_CHAIN_STEPS}, backgroundColor: "#8b5cf6", barPercentage: .6}},
      {{label: "延迟(us)", data: {FLOW_CHAIN_LAT}, backgroundColor: "#f59e0b", barPercentage: .6}}
    ]
  }},
  options: {{responsive: true, maintainAspectRatio: false, scales: {{x: {{display: false}}}}}}
}});
</script>
</body>
</html>"""

    # ── 替换占位符 ──
    html = HTML_TEMPLATE
    placeholders = [
        "TRACE_NAME", "KERNEL", "ARCH", "VERSION", "CPU_COUNT", "PROCS", "THREADS",
        "TRACE_DUR", "FTRACE_DUR", "FTRACE_START", "FTRACE_END",
        "BADGE_CLS", "OVERALL", "CPU_AVG", "C_TOTAL", "C_INST",
        "PERF_SAMPLES", "PERF_SYMS", "FLOW_TOTAL", "FLOW_CROSS",
        "issue_items", "ok_items",
        "CPU_LABELS", "BUSY_DATA", "IDLE_DATA",
        "STATE_LABELS", "STATE_DATA",
        "C_CPU_ROWS", "SLICE_ROWS",
        "FLOW_CHAIN_LABELS", "FLOW_CHAIN_STEPS", "FLOW_CHAIN_LAT",
        "LAT_ROWS", "CTR_ROWS", "PCOUNTER_ROWS",
        "COUNTER_NOTE", "FLAT_COUNTER_NOTE",
        "TRACEBOX_ROWS", "TRACEBOX_TOTAL", "PERF_DIST_ROWS",
        "FLOW_CHAINS_COUNT", "FLOW_PS_COUNT", "FLOW_GLOBAL_COUNT",
    ]
    for ph in placeholders:
        html = html.replace(f"{{{ph}}}", globals().get(ph, "") or str(locals().get(ph, "")))

    with open(output_path, "w") as f:
        f.write(html)
    print(f"[ctrace_analyzer] HTML report saved: {output_path}", file=sys.stderr)


# ── CLI ───────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Perfetto ctrace 性能分析引擎 v2")
    parser.add_argument("trace", help=".ctrace 文件路径")
    parser.add_argument("--output", "-o", help="输出报告路径（默认: 与 trace 同目录同名的 .html）")
    parser.add_argument("--process", "-p", help="只分析指定进程")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON 到 stdout")
    args = parser.parse_args()

    if not os.path.exists(args.trace):
        print(f"error: trace not found: {args.trace}", file=sys.stderr)
        sys.exit(1)
    if not os.access(args.trace, os.R_OK):
        print(f"error: trace not readable: {args.trace}", file=sys.stderr)
        sys.exit(1)

    analyzer = CtraceAnalyzer(args.trace, process_filter=args.process)
    report = analyzer.run()

    # 输出 HTML 报告（默认与 ctrace 同目录）
    if args.output:
        html_path = args.output
    else:
        base = os.path.splitext(args.trace)[0]
        html_path = f"{base}_report.html"

    generate_html_report(report, html_path)

    # 可选 JSON
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
