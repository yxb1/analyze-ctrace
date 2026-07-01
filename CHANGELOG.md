# 变更日志

## v2.0.0 (2026-07-01)

- 【重构】仓库结构调整: SKILL/ + analyzer/ + skill_install.sh
- 【重构】CLI 统一入口: bin/ctrace-analyze + bin/ctrace-batch → analyzer/ctrace.py
- 【重写】SKILL.md 自适应专家模式: 基线→按需深度→综合诊断
- 【新增】skill_install.sh: 一键安装 Skill + CLI 到 PATH
- 【删除】bin/ 目录、ctrace_workflow.js、install.sh、.claude/

## v1.2.0 (2026-07-01)
- 新增 bin/ctrace-analyze、bin/ctrace-batch
- 独立使用文档

## v1.1.0 (2026-06-30)
- 修复 HTML 报告显示问题
- 增强 Counter/Flow 分析

## v1.0.0 (2026-06-30)
- 初始发布
