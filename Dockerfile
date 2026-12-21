# Multi-arch build example:
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -t ghcr.io/cupeler/cupeler:v0.1.0 --push .
#
# Notes:
# - Uses Debian bookworm builder + distroless cc-debian12:nonroot runtime so
#   native C/asm dependencies (`rusqlite` bundled SQLite and `ring`) link cleanly
#   on both amd64 and arm64.
# - Runtime UID/GID 65532:65532 matches `deploy/deployment.yaml` and ships
#   `/etc/ssl/certs/ca-certificates.crt` for rustls TLS verification.

FROM rust:1.100.1-bookworm AS builder

WORKDIR /usr/src/cupeler

COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates

ENV CARGO_PROFILE_RELEASE_STRIP=symbols

RUN cargo build --release --locked --bin cupeler

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/src/cupeler/target/release/cupeler /cupeler

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/cupeler"]
CMD ["run"]
