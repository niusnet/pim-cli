#!/usr/bin/env bash
# Installs or updates pim-cli for the current user on Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash -s -- --uninstall
#
# - Downloads pim-cli to ${XDG_DATA_HOME:-~/.local/share}/pim-cli/app (or uses the clone this script sits in).
# - Writes the `pim` command to ~/.local/bin.
# - Installs the agent skill to ~/.claude/skills/pim when Claude Code is present.
# Profiles and sign-ins in ${XDG_CONFIG_HOME:-~/.config}/pim-cli are kept on uninstall.
set -euo pipefail

REPO="niusnet/pim-cli"
REF="${PIM_CLI_REF:-main}"
BIN_DIR="$HOME/.local/bin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pim-cli/app"
SKILL_DIR="$HOME/.claude/skills/pim"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/pim-cli"

step() { printf 'pim-cli: %s\n' "$*"; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN_DIR/pim"
  rm -rf "$APP_DIR"
  [ -f "$SKILL_DIR/SKILL.md" ] && rm -rf "$SKILL_DIR"
  step "removed the command, the downloaded app and the skill."
  step "profiles and sign-ins are kept in $CONFIG_DIR; delete that folder to remove them."
  exit 0
fi

# 1. Source: the clone next to this script, else a fresh download.
script_dir=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [ -n "$script_dir" ] && [ -f "$script_dir/pim.ps1" ]; then
  source_dir="$script_dir"
  step "using local copy $source_dir"
else
  command -v curl >/dev/null || { echo "pim-cli: curl is required." >&2; exit 1; }
  command -v tar >/dev/null || { echo "pim-cli: tar is required." >&2; exit 1; }
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  step "downloading $REPO ($REF)"
  curl -fsSL "https://github.com/$REPO/archive/refs/heads/$REF.tar.gz" | tar -xz -C "$work"
  extracted="$(find "$work" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  [ -f "$extracted/pim.ps1" ] || { echo "pim-cli: the download does not contain pim.ps1." >&2; exit 1; }
  mkdir -p "$(dirname "$APP_DIR")"
  rm -rf "$APP_DIR"
  mv "$extracted" "$APP_DIR"
  source_dir="$APP_DIR"
  step "installed to $APP_DIR"
fi

# 2. Command.
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/pim" <<EOF
#!/usr/bin/env bash
exec pwsh -NoProfile -File "$source_dir/pim.ps1" "\$@"
EOF
chmod 755 "$BIN_DIR/pim"
step "command 'pim' written to $BIN_DIR"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) step "add $BIN_DIR to your PATH, for example: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc (or ~/.zshrc)" ;;
esac

# 3. Agent skill for Claude Code.
if [ -d "$HOME/.claude" ] && [ -f "$source_dir/skills/pim/SKILL.md" ]; then
  mkdir -p "$SKILL_DIR"
  cp "$source_dir/skills/pim/SKILL.md" "$SKILL_DIR/SKILL.md"
  step "agent skill installed to $SKILL_DIR"
fi

# 4. Dependencies.
if ! command -v pwsh >/dev/null; then
  case "$(uname -s)" in
    Darwin) hint="brew install --cask powershell" ;;
    *) hint="see https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux" ;;
  esac
  echo "pim-cli: PowerShell 7.2+ (pwsh) is required to run pim. Install it: $hint" >&2
fi
if ! command -v az >/dev/null; then
  step "Azure CLI not found: fine for Entra roles and PIM groups; needed only for Azure resource roles."
fi

echo
step "done. Next: run 'pim setup' to configure your tenant."
