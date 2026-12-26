#!/usr/bin/env bash
# Write CycloneDX SBOMs of the shipped components to <out-dir>:
#   scripts/sbom.sh [out-dir]     (default: dist)
# Needs cargo-cyclonedx and npm.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-dist}; mkdir -p "$out"
# cargo-cyclonedx writes one file next to every workspace member; keep the binaries, drop the rest.
trap 'rm -f crates/*/hygeia-sbom.json' EXIT
cargo cyclonedx --format json --all --override-filename hygeia-sbom
cp crates/hygeia/hygeia-sbom.json "$out/hygeia-server.cdx.json"
cp crates/hygeia-proxy/hygeia-sbom.json "$out/hygeia-proxy.cdx.json"
(cd web && npm sbom --package-lock-only --omit=dev --sbom-format cyclonedx) > "$out/hygeia-web.cdx.json"
ls -l "$out"/*.cdx.json
