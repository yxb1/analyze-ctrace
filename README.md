# analyze-ctrace

Perfetto ctrace 性能分析工具集 — 一键诊断系统及 C-* 进程性能问题。

基于 [Perfetto](https://perfetto.dev/) 的 `trace_processor_shell`，通过 SQL 查询直接分析 `.ctrace` 文件，输出结构化的性能报告。适用于嵌入式 Linux / PREEMPT_RT 系统的性能分析场景。

## ✨ 功能

- **8 维度分析**: 系统元数据 / CPU 利用率 / C-* 进程 / chery.slice 耗时 / Chery 全局计数器 / Flow 连接性 / 调度延迟 / Perf 采样
- **Ftrace 窗口自动检测**: 分析限定在 ftrace 实际数据所在的时间段（通常为最后 1–15 秒）
- **HTML 可视化报告**: Chart.js 图表 + 诊断结论，自动生成在 ctrace 同级目录
- **Claude Code Skill**: 一键 `/analyze-ctrace <trace.ctrace>` 即可分析
- **Workflow 深度分析**: 多 Agent 并行分析的 `--deep` 模式
- **绝不伪造数据**: 所有指标均来自实际 SQL 查询

## ⚡ 一键安装

```bash
git clone https://github.com/yxb1/analyze-ctrace.git ~/.claude/skills/analyze-ctrace
```

或在 Claude Code 中直接使用后自动识别。

如果是独立使用（不依赖 Claude Code），将工具加入 PATH：

```bash
echo 'export PATH="$PATH:$HOME/.claude/skills/analyze-ctrace/bin"' >> ~/.bashrc
source ~/.bashrc
```

### 前置依赖

- `trace_processor_shell`（Perfetto 分析工具）
  ```bash
  curl -LO https://get.perfetto.dev/trace_processor_shell
  chmod +x trace_processor_shell
  sudo mv trace_processor_shell /usr/local/bin/
  ```
- Python 3.8+

## 🚀 使用方法

### 方式一：在 Claude Code 中使用（推荐）

```bash
/analyze-ctrace /path/to/trace.ctrace
/analyze-ctrace /path/to/trace.ctrace --deep
```

### 方式二：独立命令行使用（不依赖 Claude）

```bash
# 使用包装脚本（自动查找 trace_processor_shell）
ctrace-analyze /path/to/trace.ctrace

# 指定输出路径
ctrace-analyze /path/to/trace.ctrace -o /tmp/report.html

# 输出 JSON
ctrace-analyze /path/to/trace.ctrace --json

# 直接调用分析引擎
python3 ctrace_analyzer.py /path/to/trace.ctrace
```

### 方式三：批量分析

```bash
# 分析目录下所有 .ctrace 文件
ctrace-batch /path/to/traces/

# 输出到指定目录
ctrace-batch /path/to/traces/ -o ~/reports/

# 指定文件列表
ctrace-batch trace1.ctrace trace2.ctrace trace3.ctrace

# 并行分析（需要 GNU parallel）
ctrace-batch /path/to/traces/ --parallel -j 8
```

## 📊 报告内容

HTML 报告包含以下部分：

| 模块 | 内容 |
|------|------|
| 系统概览 | 内核版本、CPU 核数、进程/线程数、Trace 时长 |
| 诊断结论 | 按严重程度排列的问题列表（🔴 🟡 ℹ️）+ 正常指标 |
| CPU 利用率 | 每秒 busy/idle 柱状图、调度状态饼图 |
| C-* 进程排名 | 各 C-* 模块 CPU 消耗、调度次数、平均时间片 |
| chery.slice 耗时 | 每个 slice 事件的调用次数/平均/最大/最小耗时 |
| Chery 全局计数器 | 轨道层次（Chery → subtrack → counter）及数值 |
| Flow 连接性 | ProcessScoped vs Global，跨进程 flow 路径 |
| 调度延迟 | C-* 线程等待 CPU 时间（max/avg） |
| Perf 采样 | 采样数、符号解析状态、tracebox 自身开销 |

## 🔧 架构

```
用户调用: /analyze-ctrace <trace.ctrace>
                │
                ▼
     ┌─────────────────────┐
     │  SKILL.md (入口)     │  Claude Code 技能
     └────────┬────────────┘
              │ 启动 Agent
              ▼
     ┌─────────────────────┐
     │  ctrace_analyzer.py  │  Python 分析引擎（8 阶段）
     │                      │  子上下文隔离运行
     │  Phase 0: ftrace窗口  │
     │  Phase 1-8: 各维度    │
     └────────┬────────────┘
              │ 输出 JSON / HTML
              ▼
     HTML 报告（ctrace 同级目录）
     
     --deep 模式:
     ┌─────────────────────┐
     │  ctrace_workflow.js  │  Workflow 多 Agent 并行
     │  ┌───┐ ┌───┐ ┌───┐ │
     │  │CPU│ │C-*│ │Perf│ │
     │  └───┘ └───┘ └───┘ │
     │         ┼ 合成报告   │
     └─────────────────────┘
```

## 📁 项目结构

```
~/.claude/skills/analyze-ctrace/
├── SKILL.md                  # Claude Code Skill 定义
├── ctrace_analyzer.py        # 核心分析引擎
├── ctrace_workflow.js        # Workflow 深度分析
├── install.sh                # 一键安装脚本
├── README.md                 # 本文件
└── .claude/
    └── settings.local.json   # 推荐权限配置
```

## 🤝 贡献

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/xxx`)
3. 提交更改 (`git commit -m 'Add xxx'`)
4. 推送到分支 (`git push origin feature/xxx`)
5. 创建 Pull Request

## 📄 许可

MIT License
