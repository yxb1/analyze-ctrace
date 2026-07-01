#!/bin/bash
set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════════════
# analyze-ctrace — 一键安装脚本
# Perfetto ctrace 性能分析工具集
# ═══════════════════════════════════════════════════════════════════════════════

REPO_URL="https://github.com/yxb1/analyze-ctrace.git"
INSTALL_DIR="${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills/analyze-ctrace}"
BIN_DIR="${HOME}/.local/bin"
TPS="/usr/local/bin/trace_processor_shell"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; }

echo ""
echo "════════════════════════════════════════════════"
echo "  analyze-ctrace — 一键安装"
echo "  Perfetto ctrace 性能分析工具集"
echo "════════════════════════════════════════════════"
echo ""

# ── Step 1: 检查前置依赖 ──────────────────────────────────────────────────────

info "检查前置依赖..."

# trace_processor_shell
if command -v trace_processor_shell &>/dev/null; then
    info "  ✅ trace_processor_shell: $(command -v trace_processor_shell)"
elif [ -f "$TPS" ]; then
    info "  ✅ trace_processor_shell: $TPS"
else
    warn "  ⚠️  trace_processor_shell 未安装"
    warn "  安装方式:"
    warn "    curl -LO https://get.perfetto.dev/trace_processor_shell"
    warn "    chmod +x trace_processor_shell && sudo mv trace_processor_shell /usr/local/bin/"
    warn "  或参考: https://perfetto.dev/docs/quickstart/linux-tracing"
fi

# git
if ! command -v git &>/dev/null; then
    error "git 未安装，请先安装 git"
    exit 1
fi
info "  ✅ git: $(git --version)"

# python3
if ! command -v python3 &>/dev/null; then
    error "python3 未安装"
    exit 1
fi
info "  ✅ python3: $(python3 --version)"

# ── Step 2: 克隆/更新仓库 ─────────────────────────────────────────────────────

if [ -d "$INSTALL_DIR/.git" ]; then
    info "更新已有安装..."
    cd "$INSTALL_DIR" && git pull
else
    info "克隆仓库到 $INSTALL_DIR ..."
    mkdir -p "$(dirname "$INSTALL_DIR")"
    git clone "$REPO_URL" "$INSTALL_DIR"
fi

# ── Step 3: 安装分析工具到 PATH ──────────────────────────────────

mkdir -p "$BIN_DIR"

# 分析引擎
if [ -L "$BIN_DIR/ctrace_analyzer" ] || [ -f "$BIN_DIR/ctrace_analyzer" ]; then
    rm -f "$BIN_DIR/ctrace_analyzer"
fi
ln -s "$INSTALL_DIR/ctrace_analyzer.py" "$BIN_DIR/ctrace_analyzer"
chmod +x "$INSTALL_DIR/ctrace_analyzer.py"
info "  ✅ ctrace_analyzer -> $BIN_DIR/ctrace_analyzer"

# CLI 包装
for script in ctrace-analyze ctrace-batch; do
    if [ -L "$BIN_DIR/$script" ] || [ -f "$BIN_DIR/$script" ]; then
        rm -f "$BIN_DIR/$script"
    fi
    ln -s "$INSTALL_DIR/bin/$script" "$BIN_DIR/$script"
    chmod +x "$INSTALL_DIR/bin/$script"
    info "  ✅ $script -> $BIN_DIR/$script"
done

# ── Step 4: 检查 PATH ─────────────────────────────────────────────────────────

if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    warn "  ⚠️  $BIN_DIR 不在 PATH 中"
    warn "  请将以下内容添加到 ~/.bashrc 或 ~/.zshrc:"
    warn "    export PATH=\"\$PATH:$BIN_DIR\""
    SHELL_RC="${HOME}/.bashrc"
    if [ -f "$HOME/.zshrc" ]; then
        SHELL_RC="$HOME/.zshrc"
    fi
    if ! grep -q "$BIN_DIR" "$SHELL_RC" 2>/dev/null; then
        echo "" >> "$SHELL_RC"
        echo "# analyze-ctrace" >> "$SHELL_RC"
        echo "export PATH=\"\$PATH:$BIN_DIR\"" >> "$SHELL_RC"
        info "  已自动添加到 $SHELL_RC"
    fi
fi

# ── Step 5: 权限配置提示 ─────────────────────────────────────────────────────

echo ""
info "════════════════════════════════════════════"
info "安装完成!"
info ""
info "使用方法:"
info "  在 Claude Code 中直接运行:"
info "    /analyze-ctrace <trace.ctrace>"
info ""
info "  或直接在命令行运行:"
info "    ctrace_analyzer <trace.ctrace>"
info ""
info "权限配置:"
info "  将以下内容添加到项目 .claude/settings.local.json:"
echo ""
echo '    {'
echo '      "permissions": {'
echo '        "allow": ['
echo '          "Bash(/usr/local/bin/trace_processor_shell *)",'
echo '          "Bash(python3 */ctrace_analyzer.py *)",'
echo '          "Read(//home/chery/Downloads/**)"'
echo '        ]'
echo '      }'
echo '    }'
echo ""
info "更多信息: $REPO_URL"
echo "════════════════════════════════════════════"
