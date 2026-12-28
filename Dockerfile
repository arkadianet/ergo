# Builds the node, wallet CLI and wallet daemon from this source tree.
# In a release archive this file is replaced by deploy/Dockerfile.release, which
# packages the archive's own binaries without compiling. Keep the runtime stages
# of both files equal (scripts/test_release_packaging.py compares them).
FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --profile dist --bin ergo-node --bin ergo-wallet --bin ergo-walletd \
        --features ergo-wallet/cli \
    && install -D -t /out target/dist/ergo-node target/dist/ergo-wallet target/dist/ergo-walletd

# --- runtime ---
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# The node itself needs no package. curl is for the health check and for probes
# that run inside the container.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ergo \
    && useradd --uid 10001 --gid ergo --no-create-home --home-dir /var/lib/ergo ergo \
    && install -d -o ergo -g ergo -m 0700 /var/lib/ergo \
    && install -d -o root -g root -m 0755 /etc/ergo
# Fixed modes, so the files stay readable when the source has a strict umask.
COPY --chmod=0444 deploy/ergo-node.container.toml /etc/ergo/node.toml
COPY --chmod=0755 --from=build /out/ /usr/local/bin/
# Fail the build, not the first start, when the binaries are for another platform.
RUN ergo-node --version && ergo-wallet --version && ergo-walletd --version
USER 10001:10001
WORKDIR /var/lib/ergo
VOLUME ["/var/lib/ergo"]
EXPOSE 9030 9099
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=300s --retries=4 \
    CMD curl --fail --silent --show-error http://127.0.0.1:9099/api/v1/node/liveness || exit 1
ENTRYPOINT ["ergo-node"]
CMD ["--config", "/etc/ergo/node.toml", "--data-dir", "/var/lib/ergo"]
