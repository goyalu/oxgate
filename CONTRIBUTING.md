# Contributing to oxgate

Thank you for contributing to `oxgate`!

## Development Prerequisites

- Rust 1.97+ (`rustup update stable`)

## Running Checks Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Architecture Guidelines

- Keep `unsafe_code = "forbid"` across the entire workspace.
- Prefer pure-Rust, zero-C-dependency implementations so release binaries stay small, portable, and trivial to cross-compile.
- Every new JS/TS rule in `oxgate-js` must include its Sonar rule ID mapping (when applicable) in `crates/oxgate-js/src/rules.rs` plus unit tests covering both positive detections and clean negative cases.
- All contributions are dual-licensed under `MIT OR Apache-2.0`.
