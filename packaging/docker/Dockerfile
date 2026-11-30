# syntax=docker/dockerfile:1.7
# OwnMesh v2 device agent (ownmeshd) container image.
#
# Template: static musl build on a distroless/static base, running as the
# non-root uid/gid 10001 with no shell and no package manager. Run with a
# read-only root filesystem (see compose.yml / k8s-daemonset.yaml); only the
# state and runtime directories are writable.
#
#   docker build -f packaging/docker/Dockerfile -t ownmesh/ownmeshd:dev .
#
# Containers cannot reach an OS keychain: the agent uses its file keystore
# under OWNMESH_STATE_DIR, so mount that path on a private, persistent volume.

ARG RUST_VERSION=1.92.0

FROM rust:${RUST_VERSION}-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN ARCH="$(uname -m)" \
    && rustup target add "${ARCH}-unknown-linux-musl" \
    && cargo build --locked --release --target "${ARCH}-unknown-linux-musl" \
        -p ownmeshd -p ownmesh-session-host \
    && install -D -m 0755 "target/${ARCH}-unknown-linux-musl/release/ownmeshd" /out/ownmeshd \
    && install -D -m 0755 "target/${ARCH}-unknown-linux-musl/release/ownmesh-session-host" /out/ownmesh-session-host \
    && install -d -m 0700 /state/var/lib/ownmesh

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=0:0 /out/ /usr/local/bin/
# Owned by 10001 so a fresh named volume mounted here inherits that owner.
COPY --from=build --chown=10001:10001 /state/var/lib/ownmesh /var/lib/ownmesh
ENV OWNMESH_CONFIG_DIR=/etc/ownmesh \
    OWNMESH_STATE_DIR=/var/lib/ownmesh \
    OWNMESH_RUNTIME_DIR=/run/ownmesh
USER 10001:10001
VOLUME ["/var/lib/ownmesh"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/ownmeshd", "status"]
ENTRYPOINT ["/usr/local/bin/ownmeshd"]
CMD ["run"]
