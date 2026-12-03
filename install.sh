#!/usr/bin/env bash
# Installs or updates pim-cli for the current user on Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash -s -- --uninstall
#
# - Downloads pim-cli to ${XDG_DATA_HOME:-~/.local/share}/pim-cli/app (or uses the clone this script sits in).
# - Writes the `pim` command to ~/.local/bin.
# - Installs the agent skill to ~/.agents/skills/pim and to the skills folder of each installed agent
#   (Claude Code, Codex, OpenCode, Copilot, Gemini, Cursor, Pi, Factory).
# Profiles and sign-ins in ${XDG_CONFIG_HOME:-~/.config}/pim-cli are kept on uninstall.
set -euo pipefail

REPO="niusnet/pim-cli"
REF="${PIM_CLI_REF:-main}"
BIN_DIR="$HOME/.local/bin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pim-cli/app"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/pim-cli"

step() { printf 'pim-cli: %s\n' "$*"; }

# Agent skill folders: the shared ~/.agents/skills always, plus each agent whose home folder exists.
skill_dirs() {
  echo "$HOME/.agents/skills/pim"
  for pair in ".claude:.claude/skills" ".codex:.codex/skills" ".config/opencode:.config/opencode/skills" \
              ".copilot:.copilot/skills" ".gemini:.gemini/skills" ".cursor:.cursor/skills" \
              ".pi/agent:.pi/agent/skills" ".factory:.factory/skills"; do
    home_dir="${pair%%:*}"; skills_dir="${pair#*:}"
    [ -d "$HOME/$home_dir" ] && echo "$HOME/$skills_dir/pim"
  done
  return 0
}

is_our_skill() { [ -f "$1/SKILL.md" ] && grep -q 'github.com/niusnet/pim-cli' "$1/SKILL.md"; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$BIN_DIR/pim"
  rm -rf "$APP_DIR"
  while IFS= read -r dir; do
    if is_our_skill "$dir"; then rm -rf "$dir"; fi
  done < <(skill_dirs)
  step "removed the command, the downloaded app and the agent skills."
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

# 3. Agent skill. A different skill named pim is left alone; a symlink is followed as-is.
if [ -f "$source_dir/skills/pim/SKILL.md" ]; then
  installed=""
  while IFS= read -r dir; do
    if [ -f "$dir/SKILL.md" ] && ! is_our_skill "$dir"; then
      echo "pim-cli: skipped $dir (another skill named pim is there)" >&2
      continue
    fi
    if [ ! -L "$dir" ]; then
      mkdir -p "$dir"
      cp "$source_dir/skills/pim/SKILL.md" "$dir/SKILL.md"
    fi
    installed="$installed ~/${dir#"$HOME"/}"
  done < <(skill_dirs)
  step "agent skill installed for:$installed"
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
