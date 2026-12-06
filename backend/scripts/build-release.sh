#!/usr/bin/env bash
set -euo pipefail

# MCQUEENLINK TUNNEL — Phase 10 Reproducible Cross-Platform Release Builder
# Builds:
#   - mcqueenlink-agent  (./cmd/connector)
#   - mcqueenlink-relay  (./cmd/relay)
#   - mcqueenlink-server (./cmd/server)
# Targets:
#   - linux/amd64, linux/arm64, windows/amd64, windows/arm64
# Embeds Version, GitCommit, and BuildTime via -ldflags, generates SHA256SUMS + BUILD_MANIFEST.json,
# and verifies checksums with sha256sum -c.

if ! command -v go >/dev/null 2>&1; then
  echo "ERROR: Go compiler ('go') is not installed in this environment." >&2
  echo "Refusing to generate fake or placeholder binaries. Run this script on a Go 1.22+ host." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist/release"
VERSION="${VERSION:-1.0.0}"
GIT_COMMIT="${GIT_COMMIT:-$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "release-1.0.0")}"
BUILD_TIME="${BUILD_TIME:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"

LDFLAGS="-s -w \
  -X github.com/mcqueenlink/tunnel/backend/internal/version.Version=${VERSION} \
  -X github.com/mcqueenlink/tunnel/backend/internal/version.GitCommit=${GIT_COMMIT} \
  -X github.com/mcqueenlink/tunnel/backend/internal/version.BuildTime=${BUILD_TIME}"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
  "windows/arm64"
)

echo "Building MCQUEENLINK Tunnel v${VERSION} (commit=${GIT_COMMIT}, built=${BUILD_TIME}) into ${DIST_DIR}..."

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  EXT=""
  if [[ "${GOOS}" == "windows" ]]; then
    EXT=".exe"
  fi

  AGENT_OUT="${DIST_DIR}/mcqueenlink-agent-${GOOS}-${GOARCH}${EXT}"
  RELAY_OUT="${DIST_DIR}/mcqueenlink-relay-${GOOS}-${GOARCH}${EXT}"
  SERVER_OUT="${DIST_DIR}/mcqueenlink-server-${GOOS}-${GOARCH}${EXT}"

  echo "  -> Compiling ${GOOS}/${GOARCH} (agent, relay, server)..."
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" go build -trimpath -ldflags="${LDFLAGS}" -o "${AGENT_OUT}" "${ROOT_DIR}/cmd/connector"
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" go build -trimpath -ldflags="${LDFLAGS}" -o "${RELAY_OUT}" "${ROOT_DIR}/cmd/relay"
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" go build -trimpath -ldflags="${LDFLAGS}" -o "${SERVER_OUT}" "${ROOT_DIR}/cmd/server"

  # Verify non-zero binary output
  for bin in "${AGENT_OUT}" "${RELAY_OUT}" "${SERVER_OUT}"; do
    if [[ ! -s "${bin}" ]]; then
      echo "ERROR: Expected non-empty binary at ${bin}" >&2
      exit 1
    fi
  done
done

(
  cd "${DIST_DIR}"
  sha256sum mcqueenlink-* > SHA256SUMS
  sha256sum -c SHA256SUMS
)

cat > "${DIST_DIR}/BUILD_MANIFEST.json" <<EOF
{
  "version": "${VERSION}",
  "gitCommit": "${GIT_COMMIT}",
  "buildTime": "${BUILD_TIME}",
  "goVersion": "$(go version | awk '{print $3}')",
  "components": ["mcqueenlink-agent", "mcqueenlink-relay", "mcqueenlink-server"],
  "targets": ["linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"],
  "checksumFile": "SHA256SUMS"
}
EOF

echo "Release build & SHA-256 verification succeeded. Artifacts written to ${DIST_DIR}"
