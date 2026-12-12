#!/usr/bin/env bash
# Generate ZeroStore.xcodeproj from project.yml.
#
# Set ZEROSTORE_INCLUDE_TUNNEL=0 to build without TunnelExtension.appex. Free
# Apple IDs cannot receive the Network Extension entitlement, so such builds
# only need a single App ID; the app then uses External VPN (LocalDevVPN /
# StosVPN) for loopback.
set -euo pipefail

cd "$(dirname "$0")"

if [[ "${ZEROSTORE_INCLUDE_TUNNEL:-1}" == "0" ]]; then
  echo "==> Generating project without TunnelExtension.appex (free-ID build)"
  python3 tools/strip_tunnel.py project.yml .project.free.yml
  trap 'rm -f .project.free.yml' EXIT
  xcodegen generate --spec .project.free.yml
  rm -f .project.free.yml
  trap - EXIT
else
  xcodegen generate
fi
