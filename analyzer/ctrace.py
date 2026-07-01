#!/usr/bin/env python3
"""
ctrace.py — Perfetto ctrace 分析工具（统一入口）

支持单个文件分析和批量分析（目录或文件列表）。

Usage:
    ctrace.py trace.ctrace                 # 分析单个文件
    ctrace.py trace.ctrace -o report.html  # 指定输出路径
    ctrace.py /path/to/traces/             # 批量分析目录
    ctrace.py t1.ctrace t2.ctrace          # 批量分析文件列表
    ctrace.py /path/ --parallel            # 并行批量分析
"""

import argparse
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYZER = os.path.join(HERE, "ctrace_analyzer.py")


def find_traces(paths):
    """从路径列表中发现 ctrace 文件"""
    traces = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in files:
                    if f.endswith(".ctrace") or ".ctrace." in f:
                        traces.append(os.path.join(root, f))
        elif os.path.isfile(p):
            traces.append(p)
        else:
            print(f"warning: 跳过（不存在）: {p}", file=sys.stderr)
    return sorted(set(traces))


def analyze_one(trace, output=None, json_mode=False):
    """分析单个 trace 文件"""
    cmd = [sys.executable, ANALYZER, trace]
    if output:
        cmd += ["-o", output]
    if json_mode:
        cmd += ["--json"]
    print(f"[{os.path.basename(trace)}]", file=sys.stderr)
    result = subprocess.run(cmd)
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(
        description="Perfetto ctrace 分析工具 — 单个/批量分析",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("paths", nargs="+", help="trace 文件路径或目录")
    parser.add_argument("-o", "--output", help="输出目录（批量模式）或文件路径（单文件模式）")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON")
    parser.add_argument("--parallel", action="store_true", help="并行批量分析")
    parser.add_argument("-j", type=int, default=None, help="并行任务数")
    args = parser.parse_args()

    traces = find_traces(args.paths)
    if not traces:
        print("error: 未找到 .ctrace 文件", file=sys.stderr)
        sys.exit(1)

    print(f"发现 {len(traces)} 个 trace 文件", file=sys.stderr)

    if len(traces) == 1:
        # 单文件模式
        trace = traces[0]
        out = args.output
        if not out:
            base = os.path.splitext(trace)[0]
            out = f"{base}_report.html"
        ok = analyze_one(trace, out, args.json)
        sys.exit(0 if ok else 1)
    else:
        # 批量模式
        out_dir = args.output or os.path.dirname(traces[0])
        if args.output:
            os.makedirs(args.output, exist_ok=True)

        if args.parallel:
            from concurrent.futures import ThreadPoolExecutor, as_completed

            max_workers = args.j or os.cpu_count() or 4
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = {}
                for t in traces:
                    base = os.path.splitext(os.path.basename(t))[0]
                    out = os.path.join(out_dir, f"{base}_report.html")
                    futures[pool.submit(analyze_one, t, out, args.json)] = t

                for f in as_completed(futures):
                    name = os.path.basename(futures[f])
                    status = "✅" if f.result() else "❌"
                    print(f"  {status} {name}", file=sys.stderr)
        else:
            success = fail = 0
            for t in traces:
                base = os.path.splitext(os.path.basename(t))[0]
                out = os.path.join(out_dir, f"{base}_report.html")
                if analyze_one(t, out, args.json):
                    success += 1
                else:
                    fail += 1
            print(f"完成: ✅ {success} 成功, ❌ {fail} 失败", file=sys.stderr)


if __name__ == "__main__":
    main()
