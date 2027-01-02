# Thin wrapper around cargo with the same targets as the Go template.

BASENAME := $(notdir $(CURDIR))
ifeq ($(OS),Windows_NT)
EXE := .exe
endif

# Cross-compilation target triple, e.g. x86_64-unknown-linux-musl. Empty builds for this host.
TARGET ?=
TARGET_DIR := target/$(if $(TARGET),$(TARGET)/)release
PROGRAM := $(TARGET_DIR)/$(BASENAME)$(EXE)
CARGO_TARGET := $(if $(TARGET),--target $(TARGET))

# Package names use Go's OS and architecture names, as golang-program's do.
TRIPLE := $(or $(TARGET),$(shell rustc -vV 2>/dev/null | sed -n 's/^host: //p'))
PKG_ARCH := $(patsubst x86_64,amd64,$(patsubst aarch64,arm64,$(firstword $(subst -, ,$(TRIPLE)))))
PKG_OS := $(if $(findstring windows,$(TRIPLE)),windows,$(if $(findstring darwin,$(TRIPLE)),darwin,$(if $(findstring linux,$(TRIPLE)),linux,unknown)))

DIST := dist
PACKAGE ?= $(DIST)/$(BASENAME)-$(PKG_OS)-$(PKG_ARCH).zip
IMAGE ?= $(BASENAME)
DOCKER ?= docker
# The cargo profile `make image` builds with. `quick` is for trying an image, not for a release.
IMAGE_PROFILE ?= release
# The host's toolchain, for the image to be built with the same one. Empty where there is no
# rustc: the image is then built with the Dockerfile's own default.
RUST_VERSION ?= $(shell rustc --version 2>/dev/null | awk '{print $$2}')
LAST_RELEASE ?=

# build.rs embeds this; computed here so every build agrees with `make image`.
VERSION ?= $(shell ./utils/version.sh)

# Values that can come from the environment or a CI ref name reach recipes as quoted
# shell variables ("$$IMAGE"), never as text expanded into the command line.
export VERSION IMAGE RUST_VERSION BASENAME LAST_RELEASE PACKAGE PROGRAM IMAGE_PROFILE

.PHONY: all compile test vet deny install package image changelog hooks tools update-repo info clean

all: compile

compile:
	cargo build --release --locked $(CARGO_TARGET)

test:
	cargo test --locked

vet:
	cargo fmt --all --check
	cargo clippy --locked --all-targets -- -D warnings

deny:
	cargo deny check

install:
	cargo install --locked --path .

package: compile
	mkdir -p "$$(dirname "$$PACKAGE")"
	rm -f "$$PACKAGE"
	zip -j "$$PACKAGE" "$$PROGRAM"

image:
	$(DOCKER) build $${RUST_VERSION:+--build-arg RUST_VERSION="$$RUST_VERSION"} --build-arg PROGRAM="$$BASENAME" --build-arg VERSION="$$VERSION" --build-arg PROFILE="$$IMAGE_PROFILE" -t "$$IMAGE" .

changelog: CHANGELOG.md

CHANGELOG.md: .chglog/config.yml
	git chglog $${LAST_RELEASE:+"$$LAST_RELEASE"} > $@

hooks:
	pre-commit install --hook-type pre-commit --hook-type commit-msg

tools:
	cargo install --locked cargo-deny

update-repo:
	./utils/update-repo.sh $(NEWREPO)

info:
	@printf 'BASENAME=%s\nPROGRAM=%s\nVERSION=%s\nIMAGE=%s\n' "$$BASENAME" "$$PROGRAM" "$$VERSION" "$$IMAGE"

clean:
	cargo clean
	rm -rf $(DIST) CHANGELOG.md
