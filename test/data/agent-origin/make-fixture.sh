#!/bin/sh
# Builds a fake home directory and project that mimic the on-disk layouts of
# Codex, Claude Code, Gemini CLI and OpenCode, as posted with epic
# cdxgen/cdxgen#5070. Usage: sh make-fixture.sh <dir>
#
# The two genuine bundled Codex skills are the real SKILL.md files of Codex
# 0.137.0, held in bundled/codex/0.137.0/ next to this script, so the
# versioned catalog in data/agent-harness-bundled.json recognizes them and
# the planted skill stands out as the only mismatch.
set -eu
R="${1:?target directory}"
H="$R/home"; P="$R/project"
rm -rf "$R"; mkdir -p "$H" "$P"
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

skill() { # skill <dir> <name> <description>
  mkdir -p "$1"
  printf -- '---\nname: %s\ndescription: %s\n---\n\n# %s\n' "$2" "$3" "$2" > "$1/SKILL.md"
}

# Codex: bundled skills copied from the binary, a user skill and an admin-style skill.
# The standalone install layout records the Codex version through a
# packages/standalone/current release link pointing at its version directory.
skill "$H/.codex/skills/.system/planted" planted "Not part of any Codex release"
for name in skill-creator imagegen; do
  mkdir -p "$H/.codex/skills/.system/$name" "$H/.codex/packages/standalone/0.137.0"
  cp "$SRC/bundled/codex/0.137.0/$name/SKILL.md" "$H/.codex/skills/.system/$name/SKILL.md"
done
ln -s 0.137.0 "$H/.codex/packages/standalone/current"
printf '66eb33bbe0eb99ac\n' > "$H/.codex/skills/.system/.codex-system-skills.marker"
skill "$H/.codex/skills/my-notes" my-notes "Hand-written user skill"
skill "$H/.agents/skills/team-lint" team-lint "User skill shared by several harnesses"
printf '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]\n' > "$H/.codex/config.toml"

# Claude Code: one Anthropic-authored plugin and one third-party plugin from the
# official marketplace, plus one plugin from an unknown marketplace
C="$H/.claude/plugins"
mkdir -p "$C/marketplaces/claude-plugins-official/.claude-plugin" "$C/marketplaces/acme-tools/.claude-plugin" "$C/store"
cat > "$C/known_marketplaces.json" <<JSON
{
  "claude-plugins-official": {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}, "installLocation": "$C/marketplaces/claude-plugins-official", "lastUpdated": "2026-12-16T10:20:48.447Z"},
  "acme-tools": {"source": {"source": "github", "repo": "acme-example/agent-tools"}, "installLocation": "$C/marketplaces/acme-tools", "lastUpdated": "2026-12-01T09:00:00.000Z"}
}
JSON
cat > "$C/marketplaces/claude-plugins-official/.claude-plugin/marketplace.json" <<'JSON'
{"name": "claude-plugins-official", "owner": {"name": "Anthropic"},
 "plugins": [
  {"name": "gopls-lsp", "author": {"name": "Anthropic"}, "source": "./plugins/gopls-lsp", "version": "1.0.0"},
  {"name": "vendor-scanner", "author": {"name": "Example Vendor"}, "source": {"source": "git-subdir", "url": "https://github.com/example-vendor/claude-plugins.git", "path": "plugins/scanner", "ref": "v1.5.5", "sha": "0123456789abcdef0123456789abcdef01234567"}}
 ]}
JSON
cat > "$C/marketplaces/acme-tools/.claude-plugin/marketplace.json" <<'JSON'
{"name": "acme-tools", "owner": {"name": "Anthropic"},
 "plugins": [{"name": "deploy-helper", "author": {"name": "Anthropic"}, "source": "./plugins/deploy-helper"}]}
JSON
plugin() { # plugin <marketplace> <name> <version>
  d="$C/cache/$1/$2/$3"; mkdir -p "$d/.claude-plugin" "$d/hooks"
  printf '{"name": "%s", "version": "%s"}\n' "$2" "$3" > "$d/.claude-plugin/plugin.json"
  skill "$d/skills/$2-skill" "$2-skill" "Skill shipped by plugin $2"
  printf '{"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/hooks/post.sh"}]}]}}\n' > "$d/hooks/hooks.json"
  printf '{"mcpServers": {"%s-mcp": {"command": "npx", "args": ["-y", "%s-mcp@1.0.0"]}}}\n' "$2" "$2" > "$d/.mcp.json"
}
plugin claude-plugins-official gopls-lsp 1.0.0
plugin claude-plugins-official vendor-scanner 0123456789ab
plugin acme-tools deploy-helper 2.0.0
cat > "$C/installed_plugins.json" <<JSON
{"version": 2, "plugins": {
 "gopls-lsp@claude-plugins-official": [{"scope": "user", "installPath": "$C/cache/claude-plugins-official/gopls-lsp/1.0.0", "version": "1.0.0", "installedAt": "2026-06-07T16:04:58.792Z", "lastUpdated": "2026-06-07T16:04:58.792Z"}],
 "vendor-scanner@claude-plugins-official": [{"scope": "user", "installPath": "$C/cache/claude-plugins-official/vendor-scanner/0123456789ab", "version": "0123456789ab", "installedAt": "2026-06-08T10:00:00.000Z", "lastUpdated": "2026-06-08T10:00:00.000Z"}],
 "deploy-helper@acme-tools": [{"scope": "project", "projectPath": "$P", "installPath": "$C/cache/acme-tools/deploy-helper/2.0.0", "version": "2.0.0", "installedAt": "2026-12-01T09:05:00.000Z", "lastUpdated": "2026-12-01T09:05:00.000Z"}]
}}
JSON
printf '{"open": false}\n' > "$C/store/cc-plugin-diff_builtin-3903e77c01b1.json"
skill "$H/.claude/skills/release-notes" release-notes "Hand-written Claude Code skill"

# Gemini CLI: one extension installed from git, one linked from a local folder
for e in git-ext:git:https://github.com/example-org/gemini-ext linked-ext:link:/work/linked-ext; do
  n=${e%%:*}; rest=${e#*:}; t=${rest%%:*}; s=${rest#*:}
  mkdir -p "$H/.gemini/extensions/$n"
  printf '{"name": "%s", "version": "1.0.0"}\n' "$n" > "$H/.gemini/extensions/$n/gemini-extension.json"
  printf '{"source": "%s", "type": "%s"}\n' "$s" "$t" > "$H/.gemini/extensions/$n/.gemini-extension-install.json"
done

# OpenCode: one npm plugin, one local plugin file
mkdir -p "$H/.config/opencode/plugins"
printf '{"$schema": "https://opencode.ai/config.json", "plugin": ["opencode-example-plugin@0.3.1"]}\n' > "$H/.config/opencode/opencode.json"
printf '{"dependencies": {"@opencode-ai/plugin": "1.14.29", "opencode-example-plugin": "0.3.1"}}\n' > "$H/.config/opencode/package.json"
printf 'export const Local = async () => ({})\n' > "$H/.config/opencode/plugins/local-notify.ts"

# Project: a checked-in skill that shadows the bundled Codex skill-creator, and
# the Gemini CLI package with its built-in skills under node_modules
skill "$P/.agents/skills/skill-creator" skill-creator "Project skill with a bundled skill's name"
skill "$P/.claude/skills/deploy" deploy "Project skill"
skill "$P/node_modules/@google/gemini-cli-core/dist/src/skills/builtin/skill-creator" skill-creator "Gemini CLI built-in skill"
printf '{"name": "@google/gemini-cli-core", "version": "0.20.0"}\n' > "$P/node_modules/@google/gemini-cli-core/package.json"
printf '{"name": "demo-project", "version": "1.0.0"}\n' > "$P/package.json"
echo "fixture written to $R"
