# ScreenShare

**Free, open-source remote desktop management — permanently.**

No trials. No time limits. No "commercial use detected" popups. ScreenShare is the tool you switch to when you're tired of all that.

ScreenShare combines the full IT-management feature set of tools like Aspia (address books, NAT traversal, file transfer, system info, task manager, self-hosted router/relay) with the low-latency session experience of Parsec (hardware encoding, adaptive bitrate, multi-monitor, privacy mode) — plus **first-class Wake-on-LAN** built directly into device management.

## Status

🚧 **Early development — Phase 1: The Wire.**

Current focus: proving the streaming pipeline — screen capture → encode → UDP → decode → display, with keyboard/mouse forwarding over LAN.

| Phase | Scope | Status |
|-------|-------|--------|
| 1 — The Wire | LAN streaming pipeline, input forwarding | 🔨 In progress |
| 2 — The Wrap | Tauri desktop app, session viewer UI | Planned |
| 3 — The Infra | Router (ID-based connect), Relay (NAT fallback), auth | Planned |
| 4 — The Tools | File transfer, system info, task manager, chat, WoL panel, address book | Planned |
| 5 — The Polish | Recording, gamepad, audio, privacy mode, cross-platform | Planned |

## Architecture

Five deployable components:

- **Host** — background service on machines you want to access: capture, input injection, file serving, system info
- **Client** — the viewer/controller: renders the remote screen, forwards input
- **Console** — the management hub: address books, bulk operations, Wake-on-LAN panel
- **Router** — self-hostable rendezvous/signaling server: host IDs, NAT traversal brokering, auth
- **Relay** — self-hostable traffic relay for when P2P fails

### Repository layout

```
crates/
  core/           Shared types, protocol definitions, crypto
  capture/        Screen capture (DXGI on Windows; PipeWire/SCK later)
  encoder/        Video encoding pipeline (trait-based; HW encoders slot in)
  decoder/        Video decoding pipeline
  input/          Input injection (keyboard, mouse; gamepad later)
  network/        UDP streaming protocol, TCP control channel
  wol/            Wake-on-LAN (magic packets, subnet-directed broadcast)
  host-service/   Host daemon binary
  client-viewer/  Phase-1 native viewer binary
apps/
  desktop/        Tauri app (Client + Console) — Phase 2
docker/           Self-hosted Router + Relay deployment — Phase 3
docs/             Documentation
```

## Building

Requires Rust (stable) and, on Windows, MSVC Build Tools.

```bash
cargo build --workspace
cargo test --workspace
```

### Running the Phase-1 pipeline (LAN)

On the machine to be controlled:

```bash
cargo run --release -p screenshare-host-service
```

On the viewing machine:

```bash
cargo run --release -p screenshare-client-viewer -- --connect <host-ip>
```

## Design principles

- **Permanently free.** The entire feature set is available to everyone, forever.
- **Self-hostable.** You own your infrastructure. Router and Relay are lightweight and easy to deploy.
- **Secure by default.** Encryption is not optional. Hosts always know who's connecting.
- **Low latency first.** If a design choice adds 5 ms, it needs a very good reason.
- **Beautiful but functional.** Every pixel serves a purpose.

## License

[GPL-3.0](LICENSE)
