# CyberForge — Test Report & QA

> Generated: 2026-12-20 · Rust `cargo 1.99.1` · Linux
> Re-run: `cargo test --workspace`

## Whole project

**✅ 47 tests · 0 failed** across the 5 crates (+ 1 doctest).

## Per-crate

| Crate | Tests | Status |
|---|---|---|
| `hashsleuth` | 12 — hash identification, known-answer vectors MD5/SHA-1/SHA-2 (224/256/384/512), mask parsing | ✅ |
| `netrecon` | 16 — service names, ports/ranges, IPv4 + IPv6 CIDR, product fingerprinting | ✅ |
| `packeteye` | 9 — IPv4/IPv6 TCP SYN/SYNACK/FIN, UDP ports, ICMP, ARP, truncated frames | ✅ |
| `shadowscan` | 7 — target normalization, finding categories/severity, JSON shape | ✅ |
| `cyberforge` | 3 — facade mask crack, identify, port helpers, web/packet types | ✅ |

## Checks

- `cargo test --workspace` → 47 passed, 1 doctest.
- `cargo clippy --workspace --all-targets -- -D warnings` → clean.
- CLI smoke checks: netrecon JSON + `--exclude-ports` + HTTP banner against a
  local server; shadowscan JSON; hashsleuth mask/dict (SHA-256/SHA-512);
  packeteye JSON + BPF filter on an offline pcap.
- TUI smoke test in tmux: render Overview, switch to NetRecon, run scan,
  switch to HashSleuth, quit with Ctrl+C; rendered cleanly at 140x32.
