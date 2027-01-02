# syntax=docker/dockerfile:1
# Static musl build on a distroless base with no shell, running as a non-root user.

ARG RUST_VERSION=1.100.1
FROM rust:${RUST_VERSION}-alpine AS builder
ARG PROGRAM=skeep
# build.rs embeds this; there is no git checkout in the build context.
ARG VERSION=development
# The cargo profile: `release`, or `quick` for an image that builds fast and is not released.
ARG PROFILE=release

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --profile "${PROFILE}" --locked && cp "target/${PROFILE}/${PROGRAM}" /program

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /program /program
ENTRYPOINT ["/program"]
