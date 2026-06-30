#!/usr/bin/env node
/**
 * ctrace_workflow.js — Perfetto ctrace 深度分析 Workflow
 *
 * 多 Agent 并行分析引擎，基于 Claude Code Workflow 系统。
 * 将分析拆分为 3 个独立维度并行执行，最后合成为完整报告。
 *
 * Usage (via Skill):
 *   /analyze-ctrace <trace.ctrace> --deep
 *
 * Usage (direct):
 *   通过 Claude Code Workflow 工具调用
 */

export const meta = {
  name: "ctrace-deep-analysis",
  description:
    "深度分析 Perfetto ctrace 文件：并行执行 CPU、C-* 进程、Perf 采样三维度分析并合成报告",
  phases: [
    { title: "CPU 分析", detail: "系统级 CPU 利用率、调度状态、Top 进程" },
    { title: "C-* 进程分析", detail: "chery.slice 耗时、调度延迟、模块热点" },
    { title: "Perf 采样分析", detail: "采样统计、tracebox 开销、符号状态" },
    { title: "报告合成", detail: "合并三维分析结果生成完整报告" },
  ],
};

// Schema for each analysis dimension
const CPU_SCHEMA = {
  type: "object",
  properties: {
    avg_cpu_pct: { type: "number" },
    max_cpu_pct: { type: "number" },
    top_processes: {
      type: "array",
      items: {
        type: "object",
        properties: {
          name: { type: "string" },
          cpu_ms: { type: "number" },
        },
      },
    },
    state_breakdown: { type: "object" },
    contention_seconds: {
      type: "array",
      items: {
        type: "object",
        properties: {
          time_s: { type: "number" },
          runnable_ms: { type: "number" },
          busy_ms: { type: "number" },
        },
      },
    },
    observations: { type: "array", items: { type: "string" } },
  },
};

const CPROC_SCHEMA = {
  type: "object",
  properties: {
    total_c_processes: { type: "number" },
    instrumented_count: { type: "number" },
    slice_stats: {
      type: "array",
      items: {
        type: "object",
        properties: {
          name: { type: "string" },
          count: { type: "number" },
          avg_us: { type: "number" },
          max_us: { type: "number" },
        },
      },
    },
    top_cpu_processes: {
      type: "array",
      items: {
        type: "object",
        properties: {
          name: { type: "string" },
          cpu_ms: { type: "number" },
          sched_count: { type: "number" },
        },
      },
    },
    sched_latency: {
      type: "array",
      items: {
        type: "object",
        properties: {
          thread: { type: "string" },
          max_wait_us: { type: "number" },
          avg_wait_us: { type: "number" },
        },
      },
    },
    observations: { type: "array", items: { type: "string" } },
  },
};

const PERF_SCHEMA = {
  type: "object",
  properties: {
    total_samples: { type: "number" },
    resolved_symbols: { type: "number" },
    samples_by_process: {
      type: "array",
      items: {
        type: "object",
        properties: {
          name: { type: "string" },
          samples: { type: "number" },
        },
      },
    },
    tracebox_cpu_ms: { type: "number" },
    stack_unwind_cpu_ms: { type: "number" },
    observations: { type: "array", items: { type: "string" } },
    recommendations: { type: "array", items: { type: "string" } },
  },
};

const SYNTHESIS_SCHEMA = {
  type: "object",
  properties: {
    system_overview: { type: "string" },
    critical_issues: {
      type: "array",
      items: {
        type: "object",
        properties: {
          severity: { type: "string" },
          title: { type: "string" },
          detail: { type: "string" },
        },
      },
    },
    recommendations: {
      type: "array",
      items: {
        type: "object",
        properties: {
          priority: { type: "string" },
          action: { type: "string" },
          expected_impact: { type: "string" },
        },
      },
    },
    report_markdown: { type: "string" },
  },
};

// ── Workflow phases ──────────────────────────────────────────────────────────

phase("CPU 分析");
const cpuResult = await agent(
  `你是 Perfetto trace 性能分析专家。
对 trace 文件 "${args.trace}" 进行 CPU 维度的深度分析。

请执行以下查询并分析结果：

1. 整体 CPU 利用率（按秒统计 busy/idle）
2. 各进程 CPU 排名（排除 swapper）
3. 调度状态分解（S/R/D/I 状态的占比）
4. CPU 竞争（end_state='R' 的时间分布和 Top 进程）
5. 网络中断处理开销（irq/172-eth0, napi/eth0-262 等）

用以下 SQL 查询：
\`\`\`sql
-- 每秒 busy/idle
SELECT CAST(ts/1e9 AS INTEGER) AS time_s,
  CAST(SUM(CASE WHEN thread.name != 'swapper' THEN dur ELSE 0 END)/1e6 AS INTEGER) AS busy_ms,
  CAST(SUM(CASE WHEN thread.name = 'swapper' THEN dur ELSE 0 END)/1e6 AS INTEGER) AS idle_ms
FROM sched_slice JOIN thread USING(utid)
WHERE dur>0 AND dur<10000000000
GROUP BY time_s HAVING busy_ms>0 ORDER BY time_s;

-- Top 进程 CPU
SELECT process.name, CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
WHERE sched.dur>0 AND sched.dur<10000000000 AND process.name IS NOT NULL
GROUP BY process.name ORDER BY cpu_ms DESC LIMIT 15;

-- 调度状态
SELECT sched.end_state, CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
FROM sched_slice AS sched JOIN thread USING(utid)
WHERE sched.dur>0 AND sched.dur<10000000000 AND thread.name != 'swapper'
GROUP BY sched.end_state ORDER BY cpu_ms DESC;

-- CPU 竞争：被抢占的 Top 线程
SELECT thread.name, process.name, CAST(SUM(sched.dur)/1000 AS INTEGER) AS preempted_us
FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
WHERE sched.end_state='R' AND sched.dur>0 AND process.name IS NOT NULL
GROUP BY thread.name ORDER BY preempted_us DESC LIMIT 10;
\`\`\`

分析结果以 JSON 格式输出，包含观察结论和建议。`,
  {
    label: "CPU 分析",
    phase: "CPU 分析",
    schema: CPU_SCHEMA,
  }
);

phase("C-* 进程分析");
const cprocResult = await agent(
  `你是 Perfetto trace 性能分析专家。
对 trace 文件 "${args.trace}" 进行 C-* 进程维度的深度分析。

请执行以下查询并分析：

1. chery.slice 事件统计（count, avg_us, max_us）
2. C-* 进程 CPU 排名（按进程分组）
3. 调度延迟（end_state='R' 等待时间）
4. 长耗时 slice（>50μs 的事件）
5. chery.flow 事件统计

用以下 SQL：
\`\`\`sql
-- chery.slice 统计
SELECT slice.name, COUNT(*) AS cnt,
  CAST(AVG(slice.dur)/1000 AS INTEGER) AS avg_us,
  CAST(MAX(slice.dur)/1000 AS INTEGER) AS max_us
FROM slice WHERE category='chery.slice' AND slice.dur>0
GROUP BY slice.name ORDER BY avg_us DESC;

-- C-* 进程 CPU
SELECT process.name, CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms,
  CAST(COUNT(*) AS INTEGER) AS sched_count
FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
WHERE sched.dur>0 AND sched.dur<10000000000 AND process.name GLOB 'C-*'
GROUP BY process.name ORDER BY cpu_ms DESC;

-- 调度延迟
SELECT thread.name, process.name,
  CAST(MAX(sched.dur)/1000 AS INTEGER) AS max_wait_us,
  CAST(AVG(sched.dur)/1000 AS INTEGER) AS avg_wait_us
FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
WHERE sched.end_state='R' AND sched.dur>1000 AND process.name GLOB 'C-*'
GROUP BY thread.name ORDER BY max_wait_us DESC;

-- chery.flow 统计
SELECT slice.name, COUNT(*) AS cnt
FROM slice WHERE category='chery.flow'
GROUP BY slice.name ORDER BY cnt DESC;
\`\`\`

分析结果以 JSON 格式输出，包含观察结论。特别注意：
- HandleExecutionIssue 的长尾问题
- C-IMAGE_FORWARDING_MODULE 的高切换率
- 宏覆盖不足的问题`,
  {
    label: "C-* 进程分析",
    phase: "C-* 进程分析",
    schema: CPROC_SCHEMA,
  }
);

phase("Perf 采样分析");
const perfResult = await agent(
  `你是 Perfetto trace 性能分析专家。
对 trace 文件 "${args.trace}" 进行 Perf 采样维度的分析。

请执行以下查询并分析：

1. 总采样数、调用栈数、已解析符号数
2. 采样按进程分布
3. tracebox 自身 CPU 消耗（按线程分组）
4. 系统元信息（内核、架构等）

用以下 SQL：
\`\`\`sql
-- 采样统计
SELECT COUNT(*) AS total_samples FROM __intrinsic_perf_sample;
SELECT COUNT(*) AS callsites FROM __intrinsic_stack_profile_callsite;
SELECT COUNT(*) AS resolved FROM __intrinsic_stack_profile_symbol WHERE name!='';

-- 采样分布
SELECT process.name, COUNT(*) AS samples
FROM __intrinsic_perf_sample AS s JOIN thread USING(utid) JOIN process USING(upid)
GROUP BY process.name ORDER BY samples DESC LIMIT 20;

-- tracebox 开销
SELECT thread.name, CAST(SUM(sched.dur)/1e6 AS INTEGER) AS cpu_ms
FROM sched_slice AS sched JOIN thread USING(utid) JOIN process USING(upid)
WHERE process.name='tracebox' AND sched.dur>0 AND sched.dur<10000000000
GROUP BY thread.name ORDER BY cpu_ms DESC;

-- 系统信息
SELECT name, str_value FROM __intrinsic_metadata
WHERE name IN ('system_release','system_machine','system_version','trace_trigger');
\`\`\`

分析结果以 JSON 格式输出，包含：
- 采样数据完整性和可解析性评估
- tracebox 自身开销评估
- 优化建议（DWARF 展开配置、符号解析方法）`,
  {
    label: "Perf 采样分析",
    phase: "Perf 采样分析",
    schema: PERF_SCHEMA,
  }
);

// ── 合成阶段 ──────────────────────────────────────────────────────────────────

phase("报告合成");
const synthesis = await agent(
  `你是 Perfetto trace 性能分析报告编写专家。
请将以下三个维度的分析结果合成为一份完整的性能分析报告。

## CPU 分析结果
${JSON.stringify(cpuResult, null, 2)}

## C-* 进程分析结果
${JSON.stringify(cprocResult, null, 2)}

## Perf 采样分析结果
${JSON.stringify(perfResult, null, 2)}

## 要求

1. 从三个维度提取关键矛盾点
2. 按严重程度排序问题
3. 给出具体可操作的优化建议（配置修改、代码改动、工具使用）
4. 生成一份可直接展示的 Markdown 报告

分组要求：
- 系统层面（CPU 利用率、调度延迟）：✅/🟡/🔴 标记
- C-* 应用层面（各模块 CPU、耗时）：每个模块一个评分
- Trace 配置层面（perf 采样、buffer 大小）：` 代码块引用当前配置，标出问题行
- 优化建议按优先级排序：P0 紧急 / P1 重要 / P2 建议

Markdown 报告放在 report_markdown 字段中。`,
  {
    label: "报告合成",
    phase: "报告合成",
    schema: SYNTHESIS_SCHEMA,
  }
);

return synthesis;
