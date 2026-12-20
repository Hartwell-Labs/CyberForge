# CyberForge

![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-2024-DEA584?style=flat-square&logo=rust)
![Version](https://img.shields.io/badge/version-2.2.0-blue?style=flat-square)

A Rust workspace of four focused security tools, a polished terminal UI
(`cyberforge`) and a public Rust API for every tool:

```
CyberForge/
├── netrecon/      TCP port scanner, banner / service probe, IPv4 + IPv6 CIDR
├── shadowscan/    Web scanner: headers, TLS, XSS/SQLi probes, path discovery
├── hashsleuth/    Hash identifier, dict / brute / mask cracker, SHA-2 family
├── packeteye/     pcap traffic analyzer: live capture + offline files, IPv4/IPv6
└── cyberforge/    TUI console + API facade re-exporting the four tool crates
```

Rust edition 2024, resolver 3, std threads (no async runtime). Every binary
supports `--help` and `--version`.

## TUI

```bash
cargo install cyberforge --version 2.2.0
cyberforge
```

Dark ratatui console with Overview cards, NetRecon / ShadowScan / HashSleuth /
PacketEye tabs, editable forms, background jobs, spinner, colored results and
help overlay (`F1`). Keys: `Tab` switch tool, `↑↓` fields, `←→` mode/algo,
`Enter` run, `PgUp/PgDn` scroll, `Ctrl+U` clear field, `Ctrl+C` quit.

## Rust API

```rust
use cyberforge::{netrecon, shadowscan, hashsleuth, packeteye};

// Port scan
let report = netrecon::scan(
    "127.0.0.1",
    "22,80,443",
    &netrecon::ScanOptions::default(),
)?;
for f in report.results { println!("{}:{} {}", f.addr, f.port, f.service); }

// Hash mask crack
let hit = hashsleuth::crack_mask(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "?l?l?l",
    "sha256",
    4,
)?;

// Offline pcap analysis with a BPF filter
let summary = packeteye::analyze_file("capture.pcap", Some("tcp"))?;

// Web scan
let web = shadowscan::scan("https://example.com", &shadowscan::ScanOptions::default());
```

Each tool crate is also usable directly: `netrecon::scan`, `shadowscan::scan`,
`hashsleuth::{identify, crack_dict, crack_brute, crack_mask}`,
`packeteye::{analyze_file, analyze_live, analyze_packet, Summary}`.

## Quick start

```bash
git clone https://github.com/Hartwell-Labs/CyberForge.git
cd CyberForge
cargo build --release
# binaries: target/release/{netrecon,shadowscan,hashsleuth,packeteye}
```

System build dependencies on Debian/Ubuntu: `libpcap-dev libssl-dev pkg-config`.

## Tools

### netrecon — port scanner

```bash
netrecon <target> [ports] [--threads N] [--timeout MS]
netrecon 10.0.0.0/24 22,80,443 --json
netrecon 10.0.0.1 1-1024 --exclude-ports 53,135,139 --output report.json
netrecon 2001:db8::/126 443 --top 20
```

- Concurrent TCP connect scan with worker pool.
- Banner grabbing and product fingerprinting (`Server:` header, SSH, SMTP/FTP).
- HTTP `HEAD` probe on HTTP and unknown ports.
- IPv4 CIDR (`/8`–`/32`) and IPv6 CIDR (`/112`–`/128`).
- `--top N`, `--exclude-ports`, pretty JSON report (`--json` / `--output FILE`).

### shadowscan — web scanner

```bash
shadowscan <url> [--timeout SECS]
shadowscan https://example.com --cookie 'session=abc' --json
shadowscan https://example.com --header 'X-API-Key: …' --paths extra.txt --output out.json
```

- Security header audit (HSTS, CSP, XFO, nosniff, COOP, …).
- TLS certificate / negotiated version and cipher inspection.
- Reflected XSS and SQLi error-signature probes on `/?q=` and `/?id=`.
- Common path discovery plus extra paths from `--paths FILE`.
- Custom `--header` / `--cookie`, structured JSON report with category and severity.

### hashsleuth — hash analysis

```bash
hashsleuth identify <hash>
hashsleuth dict <hash> <wordlist> [--algo ALGO] [--threads N]
hashsleuth brute <hash> <charset> <maxlen> [--algo ALGO] [--threads N]
hashsleuth mask <hash> <mask> [--algo ALGO] [--threads N]
```

- Identification: MD5/SHA family lengths, bcrypt, crypt, phpass, Django, LDAP.
- Algorithms: `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`.
- Parallel dictionary, brute-force and mask attacks with configurable `--threads`.
- Mask tokens: `?l` lower, `?u` upper, `?d` digits, `?s` symbols, `?a` alnum,
  `?h` hex, `??` literal `?`. Search space capped at 100M candidates.

### packeteye — packet analysis

```bash
packeteye live <iface> [count] [--filter 'BPF'] [--json] [--top N]
packeteye file <dump.pcap> [--filter 'BPF'] [--json] [--top N]
```

- Live capture (promiscuous) and offline pcap parsing.
- Ethernet + IPv4 + IPv6 parsing for TCP, UDP, ICMP/ICMPv6.
- Per-IP and per-port counters, TCP SYN/SYNACK counters.
- tcpdump-style BPF `--filter`, human report or JSON (`--json`), `--top N`.

## Docker

```bash
docker build -t cyberforge .
docker run --rm cyberforge scanme.nmap.org
docker run --rm --entrypoint shadowscan cyberforge https://example.com
docker run --rm --entrypoint hashsleuth cyberforge identify 5f4dcc3b5aa765d61d8327deb882cf99
docker run --rm -it --entrypoint cyberforge cyberforge
```

## Security note

These are security tools by design. Use them only on systems and networks you
own or are explicitly authorized to test. Unauthorized scanning or probing may
be illegal in your jurisdiction.

## License

MIT
