# am-node container image for linux/amd64 and linux/arm64 (including Azure Cobalt 100).
#
# Build from the repository root:
#   docker build -f crates/am-node/packaging/docker/Dockerfile -t am-node .
#
# Each architecture is built on a machine of that architecture; see
# .github/workflows/packages.yml. The Rust image comes from Google's mirror of Docker
# Hub, because anonymous Docker Hub pulls fail on the CI runners.

FROM mirror.gcr.io/library/rust:1-slim-trixie AS build
WORKDIR /src
COPY . .
# The cache mounts speed up repeated local builds. They are not part of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p am-node \
    && install -D target/release/am-node /out/usr/bin/am-node \
    && install -d /out/var/lib/aegismanet

# Debian 13 like the build stage, so the glibc versions match. No shell or package
# manager; runs as the unprivileged user "nonroot" (65532).
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /out/usr/bin/am-node /usr/bin/am-node
COPY LICENSE-APACHE LICENSE-MIT THIRD-PARTY-LICENSES.md /usr/share/doc/am-node/
COPY crates/am-node/packaging/docker/am-node.toml /etc/aegismanet/template.toml
# A new named volume takes its owner from this folder.
COPY --from=build --chown=65532:65532 /out/var/lib/aegismanet /var/lib/aegismanet

# State folder: /var/lib/aegismanet. `am-node init` starts from the container template.
ENV XDG_STATE_HOME=/var/lib \
    AM_NODE_TEMPLATE=/etc/aegismanet/template.toml
VOLUME /var/lib/aegismanet
# Backbone (QUIC) and its ticket responder; management UI and REST API.
EXPOSE 7400/udp 7401/udp 8470/tcp
ENTRYPOINT ["/usr/bin/am-node"]
CMD ["run"]
