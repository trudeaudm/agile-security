#!/usr/bin/env bash
# Build the sandbox image. Passes HTTPS_PROXY and an extra CA bundle through when set
# (EXTRA_CA_CERT=/path/to/ca.crt), for build machines behind a TLS-intercepting proxy.
# BASE_IMAGE=<image> replaces the python:3.12-slim-bookworm base, e.g. when Docker Hub
# rate-limits the pull.
set -euo pipefail
cd "$(dirname "$0")"
TAG="${AGILE_SANDBOX_IMAGE:-agile-sandbox:latest}"
args=(--tag "$TAG")
if [[ -n "${HTTPS_PROXY:-}" ]]; then
  args+=(--network host --build-arg "HTTPS_PROXY=$HTTPS_PROXY" --build-arg "https_proxy=$HTTPS_PROXY")
fi
if [[ -n "${BASE_IMAGE:-}" ]]; then
  args+=(--build-arg "BASE_IMAGE=$BASE_IMAGE")
fi
if [[ -n "${EXTRA_CA_CERT:-}" ]]; then
  args+=(--secret "id=extra_ca,src=$EXTRA_CA_CERT")
fi
DOCKER_BUILDKIT=1 docker build "${args[@]}" .
echo "built $TAG"
