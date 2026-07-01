#!/bin/bash
set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════════════
# skill_install.sh — 安装 analyze-ctrace Skill 到 Claude Code
# ═══════════════════════════════════════════════════════════════════════════════

REPO="https://github.com/yxb1/analyze-ctrace.git"
SKILL_DIR="${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills/analyze-ctrace}"

GREEN='\033[0;32m'
NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC} $1"; }

echo ""
echo "════════════════════════════════════════════════"
echo "  analyze-ctrace Skill 安装"
echo "════════════════════════════════════════════════"
echo ""

# 前置检查
command -v git >/dev/null 2>&1 || { echo "需要 git"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "需要 python3"; exit 1; }

if ! command -v trace_processor_shell >/dev/null 2>&1; then
    echo "⚠️  trace_processor_shell 未安装"
    echo "   下载: curl -LO https://get.perfetto.dev/trace_processor_shell"
    echo "   安装: chmod +x trace_processor_shell && sudo mv trace_processor_shell /usr/local/bin/"
    echo ""
fi

# 安装 Skill
if [ -d "$SKILL_DIR" ]; then
    info "更新已有 Skill..."
    cd "$SKILL_DIR" && git pull
else
    info "安装 Skill 到 $SKILL_DIR"
    git clone --depth 1 "$REPO" "$SKILL_DIR"
fi

# 安装分析工具到 PATH
BIN_DIR="${HOME}/.local/bin"
mkdir -p "$BIN_DIR"

if [ -f "$SKILL_DIR/analyzer/ctrace.py" ]; then
    ln -sf "$SKILL_DIR/analyzer/ctrace.py" "$BIN_DIR/ctrace"
    chmod +x "$SKILL_DIR/analyzer/ctrace.py"
    info "✅ CLI 工具: ctrace -> $BIN_DIR/ctrace"
fi

# PATH 检查
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "⚠️  请将 $BIN_DIR 加入 PATH:"
    echo "   export PATH=\"\$PATH:$BIN_DIR\""
fi

echo ""
info "════════════════════════════════════════════════"
info "安装完成!"
info ""
info "在 Claude Code 中使用:"
info "  /analyze-ctrace <trace.ctrace>"
info ""
info "独立使用（不依赖 Claude）:"
info "  ctrace trace.ctrace"
info "  ctrace /path/to/traces/"
info "════════════════════════════════════════════════"
