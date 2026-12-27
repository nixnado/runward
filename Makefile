CARGO ?= cargo

.PHONY: help check fmt format lint test tests security native docs build release bench clean package

help:
	@echo "Targets:"
	@echo "  make build     Build debug library and examples"
	@echo "  make release   Build optimized release library"
	@echo "  make test      Run unit and integration tests (default and all features)"
	@echo "  make tests     Alias for make test"
	@echo "  make security  Run portable security and launch contract tests"
	@echo "  make native    Run native sandbox verification on this host"
	@echo "  make bench     Run release microbenchmarks"
	@echo "  make fmt       Check formatting"
	@echo "  make format    Format all Rust files"
	@echo "  make lint      Run strict Clippy checks"
	@echo "  make docs      Build API documentation"
	@echo "  make check     Run fmt, lint, test, docs, and release build"
	@echo "  make package   Verify crate packaging"
	@echo "  make clean     Remove build artifacts"

check: fmt lint test docs release

fmt:
	$(CARGO) fmt --all -- --check

format:
	$(CARGO) fmt --all

lint:
	$(CARGO) clippy --locked --all-targets --all-features -- -D warnings

test:
	$(CARGO) test --locked
	$(CARGO) test --locked --all-features

tests: test

security:
	$(CARGO) test --locked --test security --test launch

native:
	$(CARGO) build --locked --example worker
	$(CARGO) run --locked --example native
	RUNWARD_REQUIRE_NATIVE=1 $(CARGO) test --locked --test isolated

docs:
	$(CARGO) doc --locked --no-deps --all-features

build:
	$(CARGO) build --locked

release:
	$(CARGO) build --locked --release

bench:
	$(CARGO) run --locked --release --example measure

clean:
	$(CARGO) clean

package:
	$(CARGO) package --locked

