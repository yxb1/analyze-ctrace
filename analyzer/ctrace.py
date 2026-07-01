#!/usr/bin/env python3
"""
ctrace.py — Perfetto ctrace 分析工具（统一入口）

支持单个文件分析和批量并行分析。

Usage:
    ctrace.py trace.ctrace                  # 分析单个文件
    ctrace.py trace.ctrace -o report.html   # 指定输出路径
    ctrace.py /path/to/traces/              # 批量分析（自动并行）
    ctrace.py t1.ctrace t2.ctrace           # 批量分析文件列表
    ctrace.py /path/ -j 8                   # 指定并行任务数
"""

import argparse
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYZER = os.path.join(HERE, "ctrace_analyzer.py")


def find_traces(paths):
    """从路径列表中发现 ctrace 文件"""
    traces = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in files:
                    if f.endswith("_report.html"):
                        continue  # 跳过旧报告文件
                    if f.endswith(".ctrace") or re.search(r'\.ctrace\.\d+$', f):
                        fpath = os.path.join(root, f)
                        if os.path.getsize(fpath) == 0:
                            continue  # 跳过 0 字节的元数据占位文件
                        traces.append(fpath)
        elif os.path.isfile(p):
            traces.append(p)
        else:
            print(f"warning: 跳过（不存在）: {p}", file=sys.stderr)
    return sorted(set(traces))


def analyze_one(trace, output=None, json_mode=False, clean=False):
    """分析单个 trace 文件（子进程执行）"""
    cmd = [sys.executable, ANALYZER, trace]
    if output:
        cmd += ["-o", output]
    if json_mode:
        cmd += ["--json"]
    if clean:
        cmd += ["--clean"]
    # 捕获 stderr 用于调试
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        err = result.stderr.strip()[:200]
        if err:
            print(f"  ⚠️  {os.path.basename(trace)}: {err}", file=sys.stderr)
    return result.returncode == 0, os.path.basename(trace)


def main():
    parser = argparse.ArgumentParser(
        description="Perfetto ctrace 分析工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("paths", nargs="+", help="trace 文件路径或目录")
    parser.add_argument("-o", "--output", help="输出目录（批量模式）或文件路径（单文件模式）")
    parser.add_argument("--json", action="store_true", help="同时输出 JSON")
    parser.add_argument("--clean", "-c", action="store_true", help="生成前清理同级目录下已有的 HTML 报告")
    parser.add_argument("-j", type=int, default=0, help="并行任务数（默认: 4，批量时自动并行）")
    args = parser.parse_args()

    traces = find_traces(args.paths)
    if not traces:
        print("error: 未找到 .ctrace 文件", file=sys.stderr)
        sys.exit(1)

    if len(traces) == 1:
        # ── 单文件模式 ──
        trace = traces[0]
        out = args.output
        if not out:
            if re.search(r'\.ctrace\.\d+$', trace):
                base = trace
            else:
                base = os.path.splitext(trace)[0]
            out = f"{base}_report.html"
        print(f"[ctrace] 分析: {os.path.basename(trace)}", file=sys.stderr)
        ok, _ = analyze_one(trace, out, args.json, args.clean)
        print(f"[ctrace] {'✅' if ok else '❌'} 完成: {out}", file=sys.stderr)
        sys.exit(0 if ok else 1)

    # ── 批量模式（自动并行） ──
    max_workers = args.j or 4
    out_dir = args.output or os.path.dirname(traces[0])
    if args.output:
        os.makedirs(args.output, exist_ok=True)

    print(f"[ctrace] 批量分析 {len(traces)} 个文件, 并行 {max_workers} 进程", file=sys.stderr)
    print(file=sys.stderr)

    # 使用 subprocess.Popen 真·子进程并行
    procs = {}  # Popen 对象 -> (trace, out_path)
    pending = iter(traces)
    running = 0
    success = fail = 0
    started = time.time()

    # 启动初始批次
    for _ in range(min(max_workers, len(traces))):
        t = next(pending)
        trace_name = os.path.basename(t)
        if re.search(r'\.ctrace\.\d+$', trace_name):
            base = trace_name
        else:
            base = os.path.splitext(trace_name)[0]
        out = os.path.join(out_dir, f"{base}_report.html")
        cmd = [sys.executable, ANALYZER, t, "-o", out]
        if args.json:
            cmd.append("--json")
        if args.clean:
            cmd.append("--clean")
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs[p] = (t, out)
        running += 1

    # 轮询等待 + 补充新进程
    while procs:
        for p in list(procs.keys()):
            if p.poll() is not None:
                t, out = procs.pop(p)
                if p.returncode == 0:
                    success += 1
                    status = "✅"
                else:
                    fail += 1
                    status = "❌"
                elapsed = time.time() - started
                print(f"  [{elapsed:4.0f}s] {status} {os.path.basename(t)}", file=sys.stderr)

                # 补充新进程
                try:
                    t2 = next(pending)
                    t2_name = os.path.basename(t2)
                    if re.search(r'\.ctrace\.\d+$', t2_name):
                        base2 = t2_name
                    else:
                        base2 = os.path.splitext(t2_name)[0]
                    out2 = os.path.join(out_dir, f"{base2}_report.html")
                    cmd2 = [sys.executable, ANALYZER, t2, "-o", out2]
                    if args.json:
                        cmd2.append("--json")
                    if args.clean:
                        cmd2.append("--clean")
                    p2 = subprocess.Popen(cmd2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    procs[p2] = (t2, out2)
                except StopIteration:
                    pass
                running -= 1
        if procs:
            time.sleep(0.5)  # 避免忙等待

    elapsed = time.time() - started
    print(file=sys.stderr)
    print(f"[ctrace] 批量分析完成 ({elapsed:.0f}s): ✅ {success} 成功, ❌ {fail} 失败", file=sys.stderr)
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
