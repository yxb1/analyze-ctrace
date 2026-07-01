# analyze-ctrace

Perfetto ctrace 性能分析工具集 — 一键诊断系统及 C-* 进程性能问题。

## 项目结构

```
analyze-ctrace/
├── SKILL/SKILL.md           # Claude Code Skill（Linux 性能分析专家）
├── analyzer/                # 独立使用工具（不依赖 Claude）
│   ├── ctrace.py            # 统一入口（单文件/批量自动识别）
│   └── ctrace_analyzer.py   # 分析引擎（生成 HTML 报告）
├── skill_install.sh          # 一键安装 Skill + CLI 工具
├── README.md
└── CHANGELOG.md
```

## 两种使用方式

### 方式一：Claude Code Skill（推荐）

安装：
```bash
git clone https://github.com/yxb1/analyze-ctrace.git ~/.claude/skills/analyze-ctrace
```

在 Claude Code 中使用：
```bash
/analyze-ctrace <trace.ctrace>
```

Skill 扮演 Linux 性能分析专家，先检测 trace 数据范围，再按需深度分析，结论直接输出到 CLI。

### 方式二：独立 CLI（不依赖 Claude）

```bash
# 安装
bash skill_install.sh

# 分析单个文件
ctrace trace.ctrace
ctrace trace.ctrace -o report.html

# 批量分析（传入目录自动识别）
ctrace /path/to/traces/
ctrace /path/to/traces/ --parallel

# 批量分析（文件列表）
ctrace trace1.ctrace trace2.ctrace
```

## 前置依赖

- `trace_processor_shell`（Perfetto 分析工具）
  ```bash
  curl -LO https://get.perfetto.dev/trace_processor_shell
  chmod +x trace_processor_shell && sudo mv trace_processor_shell /usr/local/bin/
  ```
- Python 3.8+

## 分析能力

| 维度 | 数据来源 |
|------|---------|
| 系统元数据 | kernel, CPU, process/thread |
| C-* 进程发现 | 43 个预定义 subtrack 匹配 |
| CPU 利用率 | sched_slice 按秒统计 |
| chery.slice 耗时 | slice 事件 avg/max/min |
| 全局计数器 | Chery → subtrack → counter 层次 |
| Flow 连接性 | ProcessScoped vs Global |
| 调度延迟 | R 状态等待时间 |
| Perf 采样 | 110K+ 采样，符号解析，tracebox 开销 |

## 许可

MIT
