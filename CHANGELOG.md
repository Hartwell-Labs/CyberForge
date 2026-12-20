# Changelog

All notable changes to CyberForge are documented in this file.

## [2.2.0] - 2026-12-20

### Added
- **TUI (`cyberforge`)**: ratatui + crossterm console with dark theme, Overview
  cards, tool tabs, editable forms, background jobs, spinner, colored results,
  scrolling and F1 help. Supports NetRecon, ShadowScan, HashSleuth
  (identify/dictionary/mask) and PacketEye (file/live).
- **Public Rust API**: each tool crate now exposes a library
  (`netrecon::scan`, `shadowscan::scan`, `hashsleuth::{crack_dict,crack_brute,crack_mask}`,
  `packeteye::{analyze_file,analyze_live,analyze_packet,Summary}`).
- New `cyberforge` crate: API facade re-exporting all four crates + TUI binary.

### Changed
- Tool CLIs now call the library API; behavior kept compatible.
- Workspace version 2.2.0; docs, Docker image and product page updated.

## [2.1.0] - 2026-12-20

### Added
- **netrecon**: IPv6 CIDR scanning (`/112`–`/128`), `--exclude-ports`, JSON
  report via `--json` / `--output FILE`, HTTP `HEAD` probe on HTTP and unknown
  ports, product extraction from HTTP `Server:` banners.
- **shadowscan**: custom `--header` / `--cookie`, extra paths via `--paths FILE`,
  structured JSON report with category and severity (`--json` / `--output`).
- **hashsleuth**: SHA-224, SHA-384, SHA-512 cracking; `mask` mode with
  `?l ?u ?d ?s ?a ?h ??` tokens; configurable `--threads`; worker-pool
  dictionary mode.
- **packeteye**: IPv6 packet parsing (TCP/UDP/ICMPv6), tcpdump-style BPF
  `--filter`, JSON report (`--json`), `--top N`, ICMPv6 counted as ICMP.

### Changed
- JSON output uses `serde_json`; netrecon `--json` is now one valid JSON
  document (progress line goes to stderr).

## [2.0.0] - 2026-12-20

### Changed
- Workspace version 2.0.0, Rust edition 2024, resolver 3, shared package metadata.
- `--version` / `-V` in all four binaries; version read from `CARGO_PKG_VERSION`.
- Dependency refresh (`ureq` 3.6, `rustls` 0.23.49, `openssl`, `pcap`, crypto).
- Accurate README / README.pl, Dockerfile on `rust:1.99-bookworm`, updated
  citation and test report. Removed false Tokio/async claims.

## [1.0.0] - 2025-01-01

### Added
- Initial **hashsleuth**, **netrecon**, **packeteye**, **shadowscan** v1.0.0.
- CI/CD with cross-platform releases, CodeQL, OpenSSF Scorecard.

## [0.1.0] - 2024-12-01

### Added
- Initial tool implementations.
