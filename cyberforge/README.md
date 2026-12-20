# cyberforge

Terminal UI and Rust API facade for the CyberForge offensive-security toolkit:
port scanner, web scanner, hash cracker and pcap analyzer.

```bash
cargo install cyberforge
cyberforge
```

Build the TUI with ratatui. The library re-exports `netrecon`, `shadowscan`,
`hashsleuth` and `packeteye` plus convenience functions (`scan_ports`,
`scan_web`, `crack_mask`, `analyze_file`, ...).
