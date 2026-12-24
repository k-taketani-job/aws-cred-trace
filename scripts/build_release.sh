#!/usr/bin/env bash
set -euo pipefail

export CGO_ENABLED=0
mkdir -p dist build-release
archives=()
for platform in windows darwin linux; do
  for architecture in amd64 arm64; do
    export GOOS="$platform" GOARCH="$architecture"
    name="aws-cred-trace_${platform}_${architecture}"
    binary="$name"
    if [[ "$platform" == windows ]]; then binary+=".exe"; fi
    go build -mod=readonly -trimpath -ldflags="-s -w" -o "build-release/$binary" .
    python3 scripts/package_release.py "build-release/$binary" "dist/$name.zip"
    archives+=("$name.zip")
  done
done
(
  cd dist
  sha256sum "${archives[@]}" > checksums.txt
  sha256sum --strict -c checksums.txt
)
test "$(wc -l < dist/checksums.txt)" -eq 6
test "$(find dist -maxdepth 1 -type f | wc -l)" -eq 7
