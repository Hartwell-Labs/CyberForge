//! HashSleuth — hash identification + password cracking toolkit.
//!
//! Modes:
//!   identify  <hash>          — fingerprint the hash type
//!   dict      <hash> <file>   — parallel dictionary attack (MD5/SHA-1/SHA-2 family)
//!   brute     <hash> <charset> <maxlen> — brute force
//!   mask      <hash> <mask>   — mask attack (?l ?u ?d ?s ?a ?h ??)

use std::env;
use std::fs;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Identify the hash algorithm from its encoding and length.
fn identify(hash: &str) -> Vec<String> {
    let h = hash.trim();
    let lower = h.to_lowercase();
    let mut out = Vec::new();

    if lower.starts_with("$2a$") || lower.starts_with("$2b$") || lower.starts_with("$2y$") {
        out.push("bcrypt ($2a/$2b/$2y$)".into());
    }
    if lower.starts_with("$5$") {
        out.push("sha256-crypt ($5$)".into());
    }
    if lower.starts_with("$6$") {
        out.push("sha512-crypt ($6$)".into());
    }
    if lower.starts_with("$1$") {
        out.push("md5-crypt ($1$)".into());
    }
    if lower.starts_with("$apr1$") {
        out.push("Apache MD5 ($apr1$)".into());
    }
    // phpass markers can be upper- or lower-case; `lower` is lowercase.
    if lower.starts_with("$p$") || lower.starts_with("$h$") {
        out.push("phpass (WordPress/Drupal)".into());
    }
    if lower.starts_with("{sha1}") {
        out.push("LDAP {SHA1}".into());
    }
    if lower.starts_with("{ssha}") {
        out.push("LDAP {SSHA}".into());
    }
    if lower.starts_with("pbkdf2:sha256:") {
        out.push("Django PBKDF2-SHA256".into());
    }
    if lower.starts_with("sha1$") || lower.starts_with("sha256$") {
        out.push("Django salted SHA".into());
    }

    // Hex-encoded message digests.
    let hex_only = h.chars().all(|c| c.is_ascii_hexdigit());
    if hex_only {
        match h.len() {
            32 => {
                out.push("MD5".into());
                out.push("NTLM (hex MD4)".into());
                out.push("MySQL323".into());
            }
            40 => {
                out.push("SHA1".into());
                out.push("MySQL5".into());
            }
            56 => out.push("SHA224".into()),
            64 => {
                out.push("SHA256".into());
                out.push("RIPEMD-160 (hex)".into());
            }
            96 => out.push("SHA384".into()),
            128 => out.push("SHA512".into()),
            16 => out.push("CRC32 / NTLM (hex)".into()),
            8 => out.push("CRC16 / FNV (hex)".into()),
            _ => {}
        }
    }
    if out.is_empty() {
        out.push("unknown format".into());
    }
    out
}

fn md5_hex(data: &[u8]) -> String {
    let digest = md5::compute(data);
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn sha224_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha224};
    let mut hasher = Sha224::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn sha384_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha384};
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn sha512_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// Which algorithms to try for a given target.
fn hash_with(algo: &str, data: &[u8]) -> String {
    match algo {
        "md5" => md5_hex(data),
        "sha1" => sha1_hex(data),
        "sha224" => sha224_hex(data),
        "sha256" => sha256_hex(data),
        "sha384" => sha384_hex(data),
        "sha512" => sha512_hex(data),
        _ => unreachable!("unsupported algo: {algo}"),
    }
}

const ALGOS: &[&str] = &["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];

/// Pick a default algorithm from the hex digest length.
fn default_algo(hash: &str) -> Option<&'static str> {
    match hash.trim().len() {
        32 => Some("md5"),
        40 => Some("sha1"),
        56 => Some("sha224"),
        64 => Some("sha256"),
        96 => Some("sha384"),
        128 => Some("sha512"),
        _ => None,
    }
}

/// Parse `--algo` and `--threads` options shared by crack modes.
fn parse_crack_options(args: &[String], start: usize, hash: &str) -> (String, usize) {
    let mut algo = String::new();
    let mut threads = num_cpus::get().clamp(2, 32);
    let mut i = start;
    while i < args.len() {
        match args[i].as_str() {
            "--algo" => {
                if let Some(a) = args.get(i + 1) {
                    algo = a.to_lowercase();
                }
                i += 1;
            }
            "--threads" => {
                if let Some(t) = args.get(i + 1).and_then(|v| v.parse::<usize>().ok()) {
                    threads = t;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    if algo.is_empty() {
        match default_algo(hash) {
            Some(a) => {
                println!("[*] auto-detected algo: {a}");
                algo = a.to_string();
            }
            None => {
                eprintln!(
                    "error: cannot auto-detect algo for len {}; pass --algo ({})",
                    hash.trim().len(),
                    ALGOS.join("|")
                );
                std::process::exit(1);
            }
        }
    }
    if !ALGOS.contains(&algo.as_str()) {
        eprintln!(
            "error: unsupported algo '{algo}'; choose one of {}",
            ALGOS.join(", ")
        );
        std::process::exit(1);
    }
    (algo, threads.clamp(1, 256))
}

fn dict_mode(target: &str, wordlist: &str, algo: &str, threads: usize) {
    let file = match fs::File::open(wordlist) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot read wordlist: {e}");
            std::process::exit(1);
        }
    };
    let reader = Arc::new(Mutex::new(std::io::BufReader::new(file).lines()));
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicUsize::new(0));
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();
    let workers = threads.clamp(1, 256);

    let mut handles = Vec::new();
    for _ in 0..workers {
        let reader = reader.clone();
        let found = found.clone();
        let seen = seen.clone();
        let target = target_arc.clone();
        let algo = algo_arc.clone();
        handles.push(thread::spawn(move || {
            loop {
                if found.load(Ordering::Relaxed) {
                    return;
                }
                let next = {
                    let mut lines = reader.lock().unwrap();
                    lines.next()
                };
                let line = match next {
                    Some(Ok(l)) => l,
                    Some(Err(_)) | None => return,
                };
                let candidate = line.trim();
                if candidate.is_empty() {
                    continue;
                }
                seen.fetch_add(1, Ordering::Relaxed);
                if hash_with(&algo, candidate.as_bytes()) == target {
                    println!("[+] FOUND: {candidate}");
                    found.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    if !found.load(Ordering::Relaxed) {
        println!(
            "[-] not found in {} words ({:.2}s)",
            seen.load(Ordering::Relaxed),
            start.elapsed().as_secs_f32()
        );
    } else {
        println!("[*] cracked in {:.2}s", start.elapsed().as_secs_f32());
    }
}

fn brute_mode(target: &str, charset: &str, max_len: usize, algo: &str, threads: usize) {
    println!(
        "[*] HashSleuth {VERSION} | brute force | algo={algo} | charset=\"{charset}\" | maxlen={max_len}"
    );
    println!("[*] target: {target}");
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let chars: Vec<char> = charset.chars().collect();
    if chars.is_empty() || max_len == 0 {
        eprintln!("error: non-empty charset and maxlen >= 1 required");
        std::process::exit(1);
    }
    let workers = threads.clamp(1, 256);
    let mut handles = Vec::new();
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();

    // Parallelize across the first character of the first length.
    for w in 0..workers {
        let found = found.clone();
        let target = target_arc.clone();
        let algo = algo_arc.clone();
        let chars = chars.clone();
        handles.push(thread::spawn(move || {
            // length 1..=max_len
            for len in 1..=max_len {
                if found.load(Ordering::Relaxed) {
                    return;
                }
                let mut buf = vec![chars[0]; len];
                let total: usize = match chars.len().checked_pow(len as u32) {
                    Some(t) if t <= 100_000_000 => t,
                    _ => {
                        eprintln!("[-] search space too large (charset^{len}); aborting");
                        return;
                    }
                };
                let mut i = w;
                while i < total {
                    if found.load(Ordering::Relaxed) {
                        return;
                    }
                    // Decode index i into charset digits.
                    let mut idx = i;
                    for pos in (0..len).rev() {
                        buf[pos] = chars[idx % chars.len()];
                        idx /= chars.len();
                    }
                    let candidate: String = buf.iter().collect();
                    if hash_with(&algo, candidate.as_bytes()) == target {
                        println!("[+] FOUND: {candidate}");
                        found.store(true, Ordering::Relaxed);
                        return;
                    }
                    i += workers;
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    if !found.load(Ordering::Relaxed) {
        println!(
            "[-] not cracked within maxlen={max_len} ({:.2}s)",
            start.elapsed().as_secs_f32()
        );
    } else {
        println!("[*] cracked in {:.2}s", start.elapsed().as_secs_f32());
    }
}

/// Split a mask into per-position character sets.
/// Tokens: ?l lowercase, ?u uppercase, ?d digits, ?s symbols, ?a alnum,
/// ?h lowercase hex, ?? literal '?'. Any other character is a literal.
fn parse_mask(mask: &str) -> Result<Vec<Vec<char>>, String> {
    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";
    const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>/?|~";
    let mut out = Vec::new();
    let mut it = mask.chars().peekable();
    while let Some(c) = it.next() {
        if c != '?' {
            out.push(vec![c]);
            continue;
        }
        let token = it
            .next()
            .ok_or_else(|| "mask ends with a dangling '?' (use ?? for a literal ?)".to_string())?;
        let chars: Vec<char> = match token {
            'l' => LOWER.chars().collect(),
            'u' => UPPER.chars().collect(),
            'd' => DIGITS.chars().collect(),
            's' => SYMBOLS.chars().collect(),
            'a' => LOWER
                .chars()
                .chain(UPPER.chars())
                .chain(DIGITS.chars())
                .collect(),
            'h' => "0123456789abcdef".chars().collect(),
            '?' => vec!['?'],
            other => return Err(format!("unknown mask token '?{other}'")),
        };
        out.push(chars);
    }
    if out.is_empty() {
        return Err("empty mask".into());
    }
    Ok(out)
}

fn mask_mode(target: &str, mask: &str, algo: &str, threads: usize) {
    let positions = match parse_mask(mask) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let total: usize = match positions
        .iter()
        .try_fold(1usize, |acc, chars| acc.checked_mul(chars.len()))
    {
        Some(t) if t <= 100_000_000 => t,
        _ => {
            eprintln!("error: mask search space too large (>100M candidates)");
            std::process::exit(1);
        }
    };
    println!(
        "[*] HashSleuth {VERSION} | mask | algo={algo} | mask=\"{mask}\" | candidates={total}"
    );
    println!("[*] target: {target}");
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let workers = threads.clamp(1, 256);
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();
    let positions = Arc::new(positions);

    let mut handles = Vec::new();
    for w in 0..workers {
        let found = found.clone();
        let target = target_arc.clone();
        let algo = algo_arc.clone();
        let positions = positions.clone();
        handles.push(thread::spawn(move || {
            let len = positions.len();
            let mut buf = vec![' '; len];
            let mut i = w;
            while i < total {
                if found.load(Ordering::Relaxed) {
                    return;
                }
                let mut idx = i;
                for pos in (0..len).rev() {
                    let chars = &positions[pos];
                    buf[pos] = chars[idx % chars.len()];
                    idx /= chars.len();
                }
                let candidate: String = buf.iter().collect();
                if hash_with(&algo, candidate.as_bytes()) == target {
                    println!("[+] FOUND: {candidate}");
                    found.store(true, Ordering::Relaxed);
                    return;
                }
                i += workers;
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    if found.load(Ordering::Relaxed) {
        println!("[*] cracked in {:.2}s", start.elapsed().as_secs_f32());
    } else {
        println!(
            "[-] not cracked ({total} candidates, {:.2}s)",
            start.elapsed().as_secs_f32()
        );
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-V" || a == "--version") {
        println!("HashSleuth {VERSION}");
        return;
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!(
            "HashSleuth {VERSION} — hash identification & password cracking\n\
             \n\
             USAGE:\n  hashsleuth identify <hash>\n  hashsleuth dict <hash> <wordlist> [--algo ...] [--threads N]\n  hashsleuth brute <hash> <charset> <maxlen> [--algo ...] [--threads N]\n  hashsleuth mask <hash> <mask> [--algo ...] [--threads N]\n\
             \n\
             ALGORITHMS: md5, sha1, sha224, sha256, sha384, sha512\n\
             MASK TOKENS: ?l lowercase ?u uppercase ?d digits ?s symbols ?a alnum ?h hex ?? literal ?\n\
             \n\
             EXAMPLES:\n  hashsleuth identify 5f4dcc3b5aa765d61d8327deb882cf99\n  hashsleuth dict 5f4dcc3b5aa765d61d8327deb882cf99 rockyou.txt\n  hashsleuth brute 5f4dcc3b5aa765d61d8327deb882cf99 abc123 5 --algo md5\n  hashsleuth mask ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad '?l?l?l'"
        );
        return;
    }

    match args[0].as_str() {
        "identify" => {
            let Some(hash) = args.get(1) else {
                eprintln!("usage: hashsleuth identify <hash>");
                std::process::exit(1);
            };
            let results = identify(hash);
            println!("[*] hash: {hash}");
            for r in &results {
                println!("[?] possible: {r}");
            }
        }
        "dict" => {
            let (Some(hash), Some(wordlist)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: hashsleuth dict <hash> <wordlist> [--algo ...] [--threads N]");
                std::process::exit(1);
            };
            let (algo, threads) = parse_crack_options(&args, 3, hash);
            dict_mode(hash, wordlist, &algo, threads);
        }
        "brute" => {
            let (Some(hash), Some(charset), Some(maxlen)) = (
                args.get(1),
                args.get(2),
                args.get(3).and_then(|v| v.parse::<usize>().ok()),
            ) else {
                eprintln!(
                    "usage: hashsleuth brute <hash> <charset> <maxlen> [--algo ...] [--threads N]"
                );
                std::process::exit(1);
            };
            let (algo, threads) = parse_crack_options(&args, 4, hash);
            brute_mode(hash, charset, maxlen, &algo, threads);
        }
        "mask" => {
            let (Some(hash), Some(mask)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: hashsleuth mask <hash> <mask> [--algo ...] [--threads N]");
                std::process::exit(1);
            };
            let (algo, threads) = parse_crack_options(&args, 3, hash);
            mask_mode(hash, mask, &algo, threads);
        }
        other => {
            eprintln!("unknown command: {other}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_known_hex_digests() {
        let md5 = identify("5f4dcc3b5aa765d61d8327deb882cf99");
        assert!(md5.iter().any(|s| s.contains("MD5")), "{md5:?}");
        let sha256 = identify("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(sha256.iter().any(|s| s.contains("SHA256")), "{sha256:?}");
        let sha512 = identify(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        );
        // 128 hex chars -> SHA512 family.
        assert!(sha512.iter().any(|s| s.contains("SHA512")), "{sha512:?}");
    }

    #[test]
    fn identify_crypt_prefixes() {
        let bcrypt = identify("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy");
        assert!(bcrypt.iter().any(|s| s.contains("bcrypt")), "{bcrypt:?}");
        let phpass = identify("$P$B5EhV6fL9pVlT7q8zYyGxJ3m2rWvU0k1");
        assert!(phpass.iter().any(|s| s.contains("phpass")), "{phpass:?}");
    }

    #[test]
    fn unknown_format_is_reported() {
        assert_eq!(identify("zzz-not-a-hash"), vec!["unknown format"]);
    }

    #[test]
    fn digest_helpers_match_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"hello"), "5d41402abc4b2a76b9719d911017c592");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_with("md5", b"hello"),
            "5d41402abc4b2a76b9719d911017c592"
        );
    }

    #[test]
    fn identify_more_hex_lengths() {
        // 40 hex chars -> SHA1 family; 96 -> SHA384.
        let sha1 = identify("a9993e364706816aba3e25717850c26c9cd0d89d");
        assert!(sha1.iter().any(|s| s.contains("SHA1")), "{sha1:?}");
        let sha224 = identify(&"ab".repeat(28));
        assert!(sha224.iter().any(|s| s.contains("SHA224")), "{sha224:?}");
        let sha384 = identify(&"ab".repeat(48));
        assert!(sha384.iter().any(|s| s.contains("SHA384")), "{sha384:?}");
        let crc16 = identify(&"ab".repeat(4));
        assert!(crc16.iter().any(|s| s.contains("CRC16")), "{crc16:?}");
    }

    #[test]
    fn identify_crypt_and_django_prefixes() {
        let sha256_crypt =
            identify("$5$rounds=535000$wBcWwLeRbvNMf8hS$ylXEmvNHYJNgbYvSX4uqhO3kUo1pX9vN2");
        assert!(
            sha256_crypt.iter().any(|s| s.contains("sha256-crypt")),
            "{sha256_crypt:?}"
        );
        let sha512_crypt =
            identify("$6$rounds=656000$hQdFQj6Gz0nQk1rQ$vQFZPk0lM4q5wJ2tV7sNqB1uD3fH8yW2");
        assert!(
            sha512_crypt.iter().any(|s| s.contains("sha512-crypt")),
            "{sha512_crypt:?}"
        );
        let md5_crypt = identify("$1$salt$hashstring");
        assert!(
            md5_crypt.iter().any(|s| s.contains("md5-crypt")),
            "{md5_crypt:?}"
        );
        let ldap = identify("{SHA1}base64encodeddigest");
        assert!(ldap.iter().any(|s| s.contains("LDAP")), "{ldap:?}");
        let django = identify("pbkdf2:sha256:100000$salt$hash");
        assert!(django.iter().any(|s| s.contains("Django")), "{django:?}");
    }

    #[test]
    fn phpass_uppercase_markers_are_recognized() {
        // WordPress ($P$) and Drupal ($H$) markers must both match.
        assert!(
            identify("$P$B5EhV6fL9pVlT7q8zYyGxJ3m2rWvU0k1")
                .iter()
                .any(|s| s.contains("phpass"))
        );
        assert!(
            identify("$H$B5EhV6fL9pVlT7q8zYyGxJ3m2rWvU0k1")
                .iter()
                .any(|s| s.contains("phpass"))
        );
    }

    #[test]
    fn identify_trims_whitespace() {
        let clean = identify("d41d8cd98f00b204e9800998ecf8427e");
        let padded = identify("  d41d8cd98f00b204e9800998ecf8427e \t");
        assert_eq!(padded, clean);
    }

    #[test]
    fn sha2_family_matches_known_vectors() {
        assert_eq!(
            sha224_hex(b"abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            sha384_hex(b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha512_hex(b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(hash_with("sha512", b"abc"), sha512_hex(b"abc"));
    }

    #[test]
    fn default_algo_maps_all_lengths() {
        assert_eq!(default_algo(&"a".repeat(32)), Some("md5"));
        assert_eq!(default_algo(&"a".repeat(40)), Some("sha1"));
        assert_eq!(default_algo(&"a".repeat(56)), Some("sha224"));
        assert_eq!(default_algo(&"a".repeat(64)), Some("sha256"));
        assert_eq!(default_algo(&"a".repeat(96)), Some("sha384"));
        assert_eq!(default_algo(&"a".repeat(128)), Some("sha512"));
        assert_eq!(default_algo("abc"), None);
    }

    #[test]
    fn parse_mask_handles_tokens_and_literals() {
        let p = parse_mask("a?d?l??").unwrap();
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], vec!['a']);
        assert_eq!(p[1].len(), 10);
        assert_eq!(p[2].len(), 26);
        assert_eq!(p[3], vec!['?']);
        assert!(parse_mask("abc?").is_err());
        assert!(parse_mask("?x").is_err());
        assert!(parse_mask("").is_err());
    }

    #[test]
    fn mask_search_space_is_product_of_sets() {
        let p = parse_mask("?d?d").unwrap();
        let total: usize = p.iter().map(|c| c.len()).product();
        assert_eq!(total, 100);
    }
}
