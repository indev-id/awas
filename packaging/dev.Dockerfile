# Development image: the Rust toolchain plus clippy and rustfmt.
FROM rust:1-slim
RUN rustup component add clippy rustfmt
WORKDIR /src
ENV CARGO_TARGET_DIR=/target
