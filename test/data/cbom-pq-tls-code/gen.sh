#!/usr/bin/env bash
# Regenerates the TLS group-in-code fixtures of issue 4930: the six
# post-quantum key-exchange groups the issue names, each written in each of
# the five call shapes plus the module-level default and http2, and the
# classical controls. One folder per file; a scan must give each folder one
# protocol component whose configuredGroups list names the group.
set -eu
out=$(cd "$(dirname "$0")" && pwd)

rm -rf "$out"/tls-cases
mkdir -p "$out/tls-cases"

write_case() { # <name> <body...>
  local name="$1"; shift
  mkdir -p "$out/tls-cases/$name"
  printf '%s\n' "$@" > "$out/tls-cases/$name/server.js"
}

PQ_TLS_GROUPS="X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM512 MLKEM768 MLKEM1024"

for tls_group in $PQ_TLS_GROUPS; do
  write_case "$tls_group-tls-createserver" \
    "const tls = require('node:tls');" \
    "const server = tls.createServer({ ecdhCurve: '$tls_group' }, (socket) => {});"
  write_case "$tls_group-tls-connect" \
    "const tls = require('node:tls');" \
    "const socket = tls.connect({ ecdhCurve: '$tls_group', host: 'pq.test' });"
  write_case "$tls_group-tls-securecontext" \
    "const tls = require('node:tls');" \
    "const ctx = tls.createSecureContext({ ecdhCurve: '$tls_group' });"
  write_case "$tls_group-https-createserver" \
    "const https = require('node:https');" \
    "const server = https.createServer({ ecdhCurve: '$tls_group' }, (req, res) => {});"
  write_case "$tls_group-https-agent" \
    "const https = require('node:https');" \
    "const agent = new https.Agent({ ecdhCurve: '$tls_group' });"
  write_case "$tls_group-http2-secureserver" \
    "const http2 = require('node:http2');" \
    "const server = http2.createSecureServer({ ecdhCurve: '$tls_group' });"
  write_case "$tls_group-http2-connect" \
    "const http2 = require('node:http2');" \
    "const client = http2.connect('https://pq.test', { ecdhCurve: '$tls_group' });"
  write_case "$tls_group-default-curve" \
    "const tls = require('node:tls');" \
    "tls.DEFAULT_ECDH_CURVE = '$tls_group';"
  write_case "$tls_group-colon-list" \
    "const tls = require('node:tls');" \
    "const server = tls.createServer({ ecdhCurve: '$tls_group:X25519' }, (socket) => {});"
done

# Classical controls: an explicit classical list, the library default, and
# a value the environment decides.
write_case "control-classical-list" \
  "const tls = require('node:tls');" \
  "const server = tls.createServer({ ecdhCurve: 'X25519:P-256' }, (socket) => {});"
write_case "control-auto" \
  "const tls = require('node:tls');" \
  "const server = tls.createServer({ ecdhCurve: 'auto' }, (socket) => {});"
write_case "control-env" \
  "const tls = require('node:tls');" \
  "const server = tls.createServer({ ecdhCurve: process.env.TLS_GROUPS || 'MLKEM768' }, (socket) => {});"

echo "cases written to $out/tls-cases"
ls "$out/tls-cases" | wc -l
