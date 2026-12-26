#!/bin/sh
set -eu

# nvm's own install.sh fetches its files in parallel and does not retry, so a
# single refused request to raw.githubusercontent.com fails the whole build.
# Without --retry-delay curl waits longer after each attempt and follows the
# server's Retry-After header.
version="${1:?Usage: setup-nvm.sh <version> [install-dir]}"
install_dir="${2:-${NVM_DIR:-$HOME/.nvm}}"

mkdir -p "$install_dir"
for file in nvm.sh nvm-exec; do
  download_url="https://raw.githubusercontent.com/nvm-sh/nvm/$version/$file"
  echo "Downloading $download_url"
  curl -fsSL --retry 6 --retry-all-errors -o "$install_dir/$file" "$download_url"
done
chmod 0755 "$install_dir/nvm-exec"
