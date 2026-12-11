# Sandbox image for running untrusted client code: compiling, static analysis, exploit tests.
#
# Containers from this image run with networking disabled, no capabilities, and
# CPU/memory/pid limits (see src/agile_audit/sandbox/docker.py). Nothing in the image is
# secret: model calls happen in the orchestrator, outside the sandbox.
#
# Build with docker/sandbox/build.sh, which passes a proxy and an extra CA certificate
# through when the build machine needs them.
# BASE_IMAGE can point at any Debian/Ubuntu image with python3 and venv, for build machines
# that cannot pull from Docker Hub (see build.sh).
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

ARG FOUNDRY_VERSION=v1.5.1
ARG SLITHER_VERSION=0.11.6
# solc versions pre-installed so the sandbox never needs to download a compiler.
ARG SOLC_VERSIONS="0.4.26 0.5.17 0.6.12 0.7.6 0.8.0 0.8.1 0.8.2 0.8.3 0.8.4 0.8.5 0.8.6 0.8.7 0.8.8 0.8.9 0.8.10 0.8.11 0.8.12 0.8.13 0.8.14 0.8.15 0.8.16 0.8.17 0.8.18 0.8.19 0.8.20 0.8.21 0.8.22 0.8.23 0.8.24 0.8.25 0.8.26 0.8.27 0.8.28 0.8.29 0.8.30 0.8.31 0.8.32 0.8.33 0.8.34 0.8.35 0.8.36 0.8.37 0.8.38 0.8.39"

COPY fetch.py /usr/local/lib/agile/fetch.py

# Foundry (forge, cast, anvil)
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    python /usr/local/lib/agile/fetch.py foundry "$FOUNDRY_VERSION" /usr/local/bin

# Slither, in its own virtualenv; solc-select is not used (versions come from svm below).
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    python -m venv /opt/slither && /opt/slither/bin/pip install --no-cache-dir "slither-analyzer==$SLITHER_VERSION" \
    && ln -s /opt/slither/bin/slither /usr/local/bin/slither

RUN useradd --create-home --uid 1000 sandbox
ENV HOME=/home/sandbox

# solc binaries in Foundry's svm layout (~/.svm/<v>/solc-<v>), from the official GitHub releases.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -f /run/secrets/extra_ca ]; then export SSL_CERT_FILE=/run/secrets/extra_ca; fi; \
    python /usr/local/lib/agile/fetch.py solc "$SOLC_VERSIONS" /home/sandbox/.svm \
    && chown -R sandbox:sandbox /home/sandbox && chmod -R a+rwX /home/sandbox

# Never reach for the network at run time, and never run arbitrary commands from tests.
ENV FOUNDRY_OFFLINE=true \
    FOUNDRY_FFI=false \
    SOLC_SELECT_DISABLE=1

USER sandbox
WORKDIR /work
