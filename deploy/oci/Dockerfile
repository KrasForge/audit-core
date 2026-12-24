# syntax=docker/dockerfile:1
# audit-core with its analysers, its compilers and Logos inside. It needs no network to run.
#   docker build -f deploy/oci/Dockerfile -t audit-core --build-arg LOGOS_IMAGE=logos:dev .
#
# Logos comes from its own signed image, so this build needs no access to its source. The image is private: its
# package lists this repository for the workflow, and elsewhere `docker login ghcr.io` comes first.
ARG LOGOS_IMAGE=ghcr.io/krasforge/logos@sha256:2d6cf0eb53ac833bfa896917f8d8fc49c2d04123b2c294f8f8fe69d96b91e854
FROM ${LOGOS_IMAGE} AS logos
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS base
RUN apt-get update \
 && apt-get install -y --no-install-recommends bubblewrap git libffi8 libgmp10 libgomp1 libncurses6 libsqlite3-0 libssl3t64 libstdc++6 \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1

FROM base AS fetched
COPY deploy/oci/fetch.py deploy/oci/tools.json deploy/oci/solc.json /build/
RUN python /build/fetch.py tools /out/bin
RUN python /build/fetch.py solc /out/svm

# Aderyn's releases since 0.6.6 have no Linux binary, and crates.io stops at 0.1.9. So: the source of release 0.6.8, by
# commit, with its own lock file.
FROM rust:1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS aderyn
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ git libssl-dev make pkg-config
# Its crates name a language feature that this compiler has as stable, which only a nightly may do.
ENV RUSTC_BOOTSTRAP=aderyn,aderyn_core,aderyn_driver
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/target \
    cargo install --git https://github.com/Cyfrin/aderyn --rev a288420403cb1ae5f38ce606c3a6d4e605b9c81d --locked --target-dir /target --root /out aderyn

FROM base AS python
COPY --from=ghcr.io/astral-sh/uv:0.11.30 /uv /usr/local/bin/uv
COPY deploy/oci/requirements.txt /build/
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
RUN uv venv /opt/audit-core/venv \
 && uv pip install --python /opt/audit-core/venv --require-hashes --no-cache -r /build/requirements.txt
COPY pyproject.toml README.md LICENSE /build/src/
COPY src /build/src/src
COPY semgrep-rules /build/src/semgrep-rules
# --no-deps: everything it needs is in the locked file above.
RUN uv pip install --python /opt/audit-core/venv --no-deps --no-cache /build/src

FROM base
COPY --from=fetched /out/bin /opt/audit-core/bin
COPY --from=aderyn /out/bin/aderyn /opt/audit-core/bin/
COPY --from=python /opt/audit-core/venv /opt/audit-core/venv
# Its own environment, and of its solvers the one that audit-core's questions need beside clingo and z3.
COPY --from=logos /opt/logos/.venv /opt/logos/.venv
COPY --from=logos /opt/logos/toolchain/souffle-2.5 /opt/logos/toolchain/souffle-2.5
RUN ln -s /opt/logos/.venv/bin/logos /usr/local/bin/logos
# The home is read-only: a build must not replace the compiler of the next audit.
COPY --from=fetched /out/svm /opt/audit-core/home/.svm
RUN useradd --uid 1000 --home-dir /opt/audit-core/home --no-create-home audit \
 && install -d -o 1000 -g 1000 /workspace
ENV PATH=/opt/audit-core/venv/bin:/opt/audit-core/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/opt/audit-core/home \
    AUDIT_CORE_WORKSPACE=/workspace \
    AUDIT_CORE_SANDBOX=require \
    LOGOS_ROOT=/opt/logos LOGOS_TOOLCHAIN=/opt/logos/toolchain \
    FOUNDRY_OFFLINE=true FOUNDRY_FFI=false FOUNDRY_DISABLE_NIGHTLY_WARNING=1 \
    GIT_CONFIG_COUNT=2 \
    GIT_CONFIG_KEY_0=safe.bareRepository GIT_CONFIG_VALUE_0=explicit \
    GIT_CONFIG_KEY_1=protocol.allow GIT_CONFIG_VALUE_1=never
USER 1000:1000
WORKDIR /workspace
VOLUME /workspace
EXPOSE 8350
CMD ["audit-core-mcp", "--http"]
