# syntax=docker/dockerfile:1

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY rules rules
COPY packaging/awas.yaml packaging/awas.yaml
# Intel and ARM are built at the same time, so each needs its own folder.
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=awas-target-$TARGETARCH,target=/src/target \
    cargo build --release --locked && cp target/release/awas /awas
RUN mkdir /data

# Static binary and an unprivileged user. No shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /awas /usr/local/bin/awas
COPY LICENSE /LICENSE
COPY --from=build --chown=nonroot:nonroot /data /data
VOLUME /data
HEALTHCHECK --interval=1m --start-period=30s CMD ["/usr/local/bin/awas", "status", "--json"]
ENTRYPOINT ["/usr/local/bin/awas"]
CMD ["watch"]
