---
name: analyze-ctrace
description: 分析 Perfetto .ctrace 性能追踪文件，自动诊断系统及 C-* 进程性能问题
license: MIT
allowed-tools: Read, Bash, Agent
---

# ctrace 性能分析

分析 Perfetto 产生的 .ctrace 性能追踪文件，输出系统及 C-* 进程的性能分析报告。
自动在 ctrace 同级目录生成 HTML 格式的可视化报告。

## ⚠️ 核心原则：绝不伪造数据

**所有分析结论必须基于 ctrace 实际数据，不伪造、不推断、不编造任何指标。**

- 每个指标都有对应的 SQL 查询结果支撑
- 如果数据不存在（如 snapshot 未捕获到计数器值），明确报告"未捕获"而非假设默认值
- 分析窗口自动限定在 ftrace(sched_slice) 数据实际存在的时间段内
- 不在分析报告中添加任何未经 SQL 查询验证的断言

## 用法

```
/analyze-ctrace <trace.ctrace>                           # 标准分析（生成 HTML 报告）
/analyze-ctrace <trace.ctrace> --deep                     # 深度分析（Workflow 并行）
/analyze-ctrace <trace.ctrace> --process C-NODE_MODULE     # 只分析指定进程
/analyze-ctrace <trace.ctrace> -o /tmp/my_report.html      # 自定义输出路径
```

## 前置依赖

- `trace_processor_shell` 已安装（`/usr/local/bin/trace_processor_shell`）
- `.ctrace` 文件存在且可读

## 分析流程

当用户调用 `/analyze-ctrace <path>` 时，执行以下步骤：

### Step 0：检测 Ftrace 窗口

首先自动检测 `sched_slice` 表中的数据起止时间。所有后续分析严格限定在此窗口内。
这是因为 trace 总时长可能很长（分钟级），但 ftrace 数据仅存在于最后几秒（trigger snapshot）。

### Step 1：运行分析引擎

```bash
python3 ctrace_analyzer.py <trace.ctrace>
```

分析引擎自动执行以下阶段：

| Phase | 分析维度 | 数据来源 | 说明 |
|-------|---------|---------|------|
| 0 | Ftrace 窗口检测 | sched_slice | 检测实际数据时间段 |
| 1 | 系统元数据 | metadata, process, thread | 内核版本、CPU、进程/线程 |
| 2 | C-* 进程发现 | process, slice | 识别所有 C-* 进程和宏覆盖 |
| 3 | CPU 利用率 | sched_slice | 每秒 busy/idle、状态分解 |
| 4 | chery.slice 耗时 | slice WHERE category=chery.slice | 耗时统计（avg/max/min/cnt） |
| 5 | Chery 计数器 | counter_track + counter | 全局轨道层次 Chery subtrack counter |
| 6 | Chery Flow | intrinsic_flow + slice | ProcessScoped vs Global，跨进程连接 |
| 7 | 调度延迟 | sched_slice R state | C-* 线程等待 CPU 时间 |
| 8 | Perf 采样 | perf_sample + symbol | 采样数、符号解析、tracebox 开销 |

### Step 2：展示报告

输出的 HTML 报告包含：
- 系统概览卡片（内核、CPU、进程/线程、trace 窗口）
- 诊断结论（按严重程度排序的问题列表 + 正常指标）
- CPU 利用率时间序列图（Chart.js）
- 调度状态分解饼图
- C-* 进程 CPU 排名表
- chery.slice 耗时统计表
- Chery 全局计数器轨道层次与数值
- Flow 连接性分析（ProcessScoped / Global / 跨进程）
- 调度延迟表
- Perf 采样与 tracebox 开销
- Flow 链统计图
- 底部声明：所有数据来自实际 SQL 查询，无伪造

### Step 3：等待用户追问

分析完成后，用户可以追问深入信息，例如：
- "C-IMAGE_FORWARDING_MODULE 的哪个线程最耗 CPU？"
- "查看 HandleExecutionIssue 的完整时间分布"
- "Chery 计数器轨道有哪些有数据？"
- "展示跨进程 flow 的完整路径"

## 输出文件

- HTML 报告：与 ctrace 文件同级目录，命名为 trace_name_report.html
- 也可以通过 -o path 指定自定义路径

## 设计原则

- 分析 Agent 在隔离的子上下文中执行，SQL 查询和中间数据不污染主对话
- 每个 SQL 查询用 -Q 模式执行
- 绝不伪造数据：所有数据点均来自 trace 的实际 SQL 查询结果
- 分析窗口自动限定在 ftrace 数据所在的时间段
