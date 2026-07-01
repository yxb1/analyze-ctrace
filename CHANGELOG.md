# 变更日志

## v1.1.0 (2026-06-30)

- 修复: HTML 报告系统信息显示为 `?` 的问题（改用 template replace 替代 f-string）
- 修复: CPU 图表和 Flow 链数据为空的问题
- 新增: 进程内计数器分析（flat counter / chery.counter 类别）
- 新增: Chery 轨道层次可视化
- 新增: Flow 链统计（3059 条链，ProcessScoped vs Global）
- 优化: 所有分析限定在 ftrace 时间窗口，不分析无关时间段

## v1.2.0 (2026-07-01)

- 新增: `bin/ctrace-analyze` — 独立 CLI 包装，自动查找 trace_processor_shell
- 新增: `bin/ctrace-batch` — 批量分析脚本，支持串行/并行模式
- 新增: README 独立使用文档（不依赖 Claude Code 的方式）
- 移除: `--process` CLI 参数

## v1.0.0 (2026-06-30)

- 初始发布
- 8 维度 ctrace 分析引擎
- Ftrace 窗口自动检测
- HTML 可视化报告（Chart.js）
- Claude Code Skill 集成
- Workflow 深度分析（--deep 模式）
- Chery 全局计数器轨道分析
- Chery Flow 连接性分析（ProcessScoped/Global）
- 绝不伪造数据原则
