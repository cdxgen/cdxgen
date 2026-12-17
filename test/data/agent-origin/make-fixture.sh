#!/bin/sh
# Builds a fake home directory and project that mimic the on-disk layouts of
# Codex, Claude Code, Gemini CLI and OpenCode, as posted with epic
# cdxgen/cdxgen#5070. Usage: sh make-fixture.sh <dir>
#
# The two genuine bundled Codex skills (skill-creator and imagegen) are
# downloaded when the fixture is built, from the openai/codex commit that
# tag rust-v0.137.0 points at, and checked against the SKILL.md digests
# below. The fake Codex binary under packages/standalone is built from those
# two files between filler bytes, so the scan finds both skills in the
# installed binary and the planted skill stands out as the only mismatch.
# The script needs network access and curl, and stops with a message when a
# download fails or a digest differs.
set -eu
R="${1:?target directory}"
H="$R/home"; P="$R/project"
rm -rf "$R"; mkdir -p "$H" "$P"
CODEX_COMMIT=f221438b691b8f749d98f22077c93ebe01923fbe
SHA_IMAGEGEN=59981d23519222bcecf1be48bb37730bbc50539ceb0e35ad09fcef98a3df19d3
SHA_SKILL_CREATOR=da44c88f6b3845a8fa8c60792ec9a722110a55a9793c279757b48fefb11f819c

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

# fetch_codex_skill <name> <expected sha256> <destination file>
fetch_codex_skill() {
  url="https://raw.githubusercontent.com/openai/codex/$CODEX_COMMIT/codex-rs/skills/src/assets/samples/$1/SKILL.md"
  if ! curl -fsSL --retry 2 -o "$3" "$url"; then
    echo "make-fixture: could not download $url (the fixture needs network access)" >&2
    exit 1
  fi
  actual=$(sha256_of "$3")
  if [ "$actual" != "$2" ]; then
    echo "make-fixture: $1/SKILL.md from openai/codex $CODEX_COMMIT has sha256 $actual, expected $2" >&2
    exit 1
  fi
}

skill() { # skill <dir> <name> <description>
  mkdir -p "$1"
  printf -- '---\nname: %s\ndescription: %s\n---\n\n# %s\n' "$2" "$3" "$2" > "$1/SKILL.md"
}

# Codex: bundled skills copied from the binary, a user skill and an admin-style skill.
# The standalone install layout keeps the binary in a release folder named
# <version>-<target triple> under packages/standalone/releases, and a current
# link to that folder. The link must be a real symlink. The binary is a fake:
# the two downloaded skill files between filler bytes, each preceded by its
# <skill>/SKILL.md path as the real binary's table stores it, which is all the
# scan needs to find them.
RELEASE="0.137.0-x86_64-unknown-linux-musl"
S="$H/.codex/packages/standalone"
skill "$H/.codex/skills/.system/planted" planted "Not part of any Codex release"
mkdir -p "$H/.codex/skills/.system/skill-creator" "$H/.codex/skills/.system/imagegen" "$S/releases/$RELEASE/bin"
fetch_codex_skill skill-creator "$SHA_SKILL_CREATOR" "$H/.codex/skills/.system/skill-creator/SKILL.md"
fetch_codex_skill imagegen "$SHA_IMAGEGEN" "$H/.codex/skills/.system/imagegen/SKILL.md"
{
  printf 'fake codex binary, filler before the embedded skills\n'
  printf 'skill-creator/SKILL.md\000'
  cat "$H/.codex/skills/.system/skill-creator/SKILL.md"
  printf 'filler between the embedded skills\n'
  printf 'imagegen/SKILL.md\000'
  cat "$H/.codex/skills/.system/imagegen/SKILL.md"
  printf 'filler after the embedded skills\n'
} > "$S/releases/$RELEASE/bin/codex"
chmod +x "$S/releases/$RELEASE/bin/codex"
ln -s "releases/$RELEASE" "$S/current"
if [ ! -L "$S/current" ]; then
  echo "make-fixture.sh: the Codex current link was not created as a symlink; on Windows Git Bash set MSYS=winsymlinks:nativestrict" >&2
  exit 1
fi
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
