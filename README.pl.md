# CyberForge

Workspace Rust z czterema narzędziami bezpieczeństwa:

```
CyberForge/
├── netrecon/      Skaner portów TCP, banery i fingerprinting, CIDR IPv4 + IPv6
├── shadowscan/    Skaner web: nagłówki, TLS, próbniki XSS/SQLi, ścieżki
├── hashsleuth/    Identyfikacja hashów, słownik / brute / maska, rodzina SHA-2
└── packeteye/     Analiza pcap na żywo i offline, IPv4 + IPv6
```

Rust edition 2024, resolver 3, wątki std (bez runtime async). Każda binarka
ma `--help` i `--version`.

## TUI

```bash
cargo install cyberforge --version 2.2.0
cyberforge
```

Ciemny interfejs ratatui: karty przeglądu, zakładki NetRecon / ShadowScan /
HashSleuth / PacketEye, edytowalne formularze, zadania w tle, spinner, kolorowe
wyniki i pomoc (`F1`). Klawisze: `Tab` zmiana narzędzia, `↑↓` pola, `←→`
tryb/algorytm, `Enter` uruchom, `PgUp/PgDn` przewijanie, `Ctrl+U` czyść pole,
`Ctrl+C` wyjście.

## API Rust

Każdy crate ma bibliotekę:
- `netrecon::scan(target, ports, &ScanOptions)` → `ScanReport`
- `shadowscan::scan(url, &ScanOptions)` → `ScanReport` z `Finding`
- `hashsleuth::{identify, hash_with, crack_dict, crack_brute, crack_mask}`
- `packeteye::{analyze_file, analyze_live, analyze_packet, Summary}`

Facade: `cyberforge::{netrecon, shadowscan, hashsleuth, packeteye}` oraz
`scan_ports`, `scan_web`, `crack_mask`, `analyze_file`.

## Budowanie

```bash
cargo build --release
# binarki: target/release/{netrecon,shadowscan,hashsleuth,packeteye}
```

Zależności systemowe (Debian/Ubuntu): `libpcap-dev libssl-dev pkg-config`.

## Narzędzia

### netrecon — skaner portów

```bash
netrecon <cel> [porty] [--threads N] [--timeout MS]
netrecon 10.0.0.0/24 22,80,443 --json
netrecon 10.0.0.1 1-1024 --exclude-ports 53,135,139 --output report.json
```

- Współbieżne skanowanie TCP connect (pula wątków).
- Zbieranie banerów i rozpoznawanie produktów (nagłówek `Server:`, SSH, SMTP/FTP).
- Próba HTTP `HEAD` na portach HTTP i nieznanych.
- CIDR IPv4 (`/8`–`/32`) i IPv6 (`/112`–`/128`).
- `--top N`, `--exclude-ports`, raport JSON (`--json` / `--output FILE`).

### shadowscan — skaner web

```bash
shadowscan <url> [--timeout SECS]
shadowscan https://example.com --cookie 'session=abc' --json
shadowscan https://example.com --header 'X-API-Key: …' --paths extra.txt --output out.json
```

- Audyt nagłówków bezpieczeństwa (HSTS, CSP, XFO, nosniff, COOP, …).
- Inspekcja certyfikatu TLS, wersji i szyfru.
- Próbniki reflected XSS i SQLi (sygnatury błędów) na `/?q=` i `/?id=`.
- Popularne ścieżki + własne z `--paths FILE`.
- Własne `--header` / `--cookie`, raport JSON z kategorią i ważnością.

### hashsleuth — analiza hashów

```bash
hashsleuth identify <hash>
hashsleuth dict <hash> <wordlist> [--algo ALGO] [--threads N]
hashsleuth brute <hash> <charset> <maxlen> [--algo ALGO] [--threads N]
hashsleuth mask <hash> <mask> [--algo ALGO] [--threads N]
```

- Identyfikacja: długości MD5/SHA, bcrypt, crypt, phpass, Django, LDAP.
- Algorytmy: `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`.
- Równoległy słownik, brute-force i maska z `--threads`.
- Tokeny maski: `?l` małe, `?u` duże, `?d` cyfry, `?s` symbole, `?a` alnum,
  `?h` hex, `??` dosłowne `?`. Limit przestrzeni: 100 mln kandydatów.

### packeteye — analiza pakietów

```bash
packeteye live <interfejs> [count] [--filter 'BPF'] [--json] [--top N]
packeteye file <dump.pcap> [--filter 'BPF'] [--json] [--top N]
```

- Podgląd na żywo (promisc) i parsowanie pcap offline.
- Ethernet + IPv4 + IPv6 dla TCP, UDP, ICMP/ICMPv6.
- Liczniki per IP i per port, SYN/SYNACK TCP.
- Filtr BPF `--filter`, raport tekstowy lub JSON (`--json`), `--top N`.

## Uwaga o bezpieczeństwie

To narzędzia bezpieczeństwa z założenia. Używaj ich wyłącznie na systemach
i sieciach, które posiadasz lub do testowania których masz wyraźne
upoważnienie. Nieautoryzowane skanowanie może być nielegalne w Twojej
jurysdykcji.
