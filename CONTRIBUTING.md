# Contributing to ScreenShare

Thanks for your interest! ScreenShare is GPL-3.0 and permanently free — contributions keep it that way.

## Getting started

1. Fork and clone the repo
2. Install Rust (stable) — on Windows you also need MSVC Build Tools
3. `cargo build --workspace` and `cargo test --workspace`

## Ground rules

- **Conventional commits** — `feat:`, `fix:`, `docs:`, `refactor:`, `perf:`, `test:`, `chore:`, with an optional scope, e.g. `feat(capture): add PipeWire backend`
- **Latency is king.** Changes on the streaming path (capture → encode → network → decode → present) must not add per-frame allocations, copies, or blocking calls without strong justification. Say in your PR what the latency impact is.
- **No feature gates.** Nothing gets locked behind editions, accounts, or licenses. Ever.
- **Keep crates focused.** Platform-specific code lives behind traits defined in `screenshare-core` or the owning crate; other crates program against the trait.
- **Tests** — add unit tests for protocol/parsing logic; run `cargo test --workspace` before pushing.
- **Formatting/lints** — `cargo fmt --all` and `cargo clippy --workspace` must be clean.

## Where help is wanted

- Linux capture (PipeWire / XDG Desktop Portal) and input (uinput) backends
- macOS capture (ScreenCaptureKit) and input backends
- Hardware encoder integrations (NVENC, AMF, Quick Sync, VideoToolbox, VA-API)
- NAT traversal testing across real-world router configurations
- UI/UX design for the Tauri app (Phase 2+)
- Translations (once the UI stabilizes)

## Security issues

Please do **not** open public issues for vulnerabilities. Report privately via GitHub security advisories.
