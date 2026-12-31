# syntax=docker/dockerfile:1
# Static musl build on a distroless base with no shell, running as a non-root user.

ARG RUST_VERSION=1.100.1
FROM rust:${RUST_VERSION}-alpine AS builder
ARG PROGRAM=rust-program
# build.rs embeds this; there is no git checkout in the build context.
ARG VERSION=development

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/${PROGRAM} /program

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /program /program
ENTRYPOINT ["/program"]
