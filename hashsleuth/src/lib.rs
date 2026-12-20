//! HashSleuth library API — hash identification + password cracking toolkit.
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

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Identify the hash algorithm from its encoding and length.
pub fn identify(hash: &str) -> Vec<String> {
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

pub fn md5_hex(data: &[u8]) -> String {
    let digest = md5::compute(data);
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

pub fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

pub fn sha224_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha224};
    let mut hasher = Sha224::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

pub fn sha384_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha384};
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

pub fn sha512_hex(data: &[u8]) -> String {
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
pub fn hash_with(algo: &str, data: &[u8]) -> String {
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

pub const ALGOS: &[&str] = &["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];

/// Pick a default algorithm from the hex digest length.
pub fn default_algo(hash: &str) -> Option<&'static str> {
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

/// Split a mask into per-position character sets.
/// Tokens: ?l lowercase, ?u uppercase, ?d digits, ?s symbols, ?a alnum,
/// ?h lowercase hex, ?? literal '?'. Any other character is a literal.
pub fn parse_mask(mask: &str) -> Result<Vec<Vec<char>>, String> {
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

/// Result of a cracking run.
#[derive(Debug, Clone)]
pub struct CrackResult {
    pub found: Option<String>,
    pub attempts: usize,
    pub elapsed_secs: f32,
}

/// Try a wordlist file. Returns an error only if the file cannot be read.
pub fn crack_dict(
    target: &str,
    wordlist: &str,
    algo: &str,
    threads: usize,
) -> Result<CrackResult, String> {
    if !ALGOS.contains(&algo) {
        return Err(format!("unsupported algo '{algo}'"));
    }
    let file = fs::File::open(wordlist).map_err(|e| format!("cannot read wordlist: {e}"))?;
    let reader = Arc::new(Mutex::new(std::io::BufReader::new(file).lines()));
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let result: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen = Arc::new(AtomicUsize::new(0));
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();
    let workers = threads.clamp(1, 256);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let reader = reader.clone();
        let found = found.clone();
        let result = result.clone();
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
                    *result.lock().unwrap() = Some(candidate.to_string());
                    found.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let found_pw = result.lock().unwrap().clone();
    Ok(CrackResult {
        found: found_pw,
        attempts: seen.load(Ordering::Relaxed),
        elapsed_secs: start.elapsed().as_secs_f32(),
    })
}

/// Brute-force a charset up to `max_len`.
pub fn crack_brute(
    target: &str,
    charset: &str,
    max_len: usize,
    algo: &str,
    threads: usize,
) -> Result<CrackResult, String> {
    if !ALGOS.contains(&algo) {
        return Err(format!("unsupported algo '{algo}'"));
    }
    let chars: Vec<char> = charset.chars().collect();
    if chars.is_empty() || max_len == 0 {
        return Err("non-empty charset and maxlen >= 1 required".into());
    }
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let result: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let attempts = Arc::new(AtomicUsize::new(0));
    let workers = threads.clamp(1, 256);
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();
    let mut handles = Vec::new();
    for w in 0..workers {
        let found = found.clone();
        let result = result.clone();
        let attempts = attempts.clone();
        let target = target_arc.clone();
        let algo = algo_arc.clone();
        let chars = chars.clone();
        handles.push(thread::spawn(move || {
            for len in 1..=max_len {
                if found.load(Ordering::Relaxed) {
                    return;
                }
                let mut buf = vec![chars[0]; len];
                let total: usize = match chars.len().checked_pow(len as u32) {
                    Some(t) if t <= 100_000_000 => t,
                    _ => return,
                };
                let mut i = w;
                while i < total {
                    if found.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut idx = i;
                    for pos in (0..len).rev() {
                        buf[pos] = chars[idx % chars.len()];
                        idx /= chars.len();
                    }
                    let candidate: String = buf.iter().collect();
                    attempts.fetch_add(1, Ordering::Relaxed);
                    if hash_with(&algo, candidate.as_bytes()) == target {
                        *result.lock().unwrap() = Some(candidate);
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
    let found_pw = result.lock().unwrap().clone();
    Ok(CrackResult {
        found: found_pw,
        attempts: attempts.load(Ordering::Relaxed),
        elapsed_secs: start.elapsed().as_secs_f32(),
    })
}

/// Mask attack: tokens ?l ?u ?d ?s ?a ?h and ?? literal.
pub fn crack_mask(
    target: &str,
    mask: &str,
    algo: &str,
    threads: usize,
) -> Result<CrackResult, String> {
    if !ALGOS.contains(&algo) {
        return Err(format!("unsupported algo '{algo}'"));
    }
    let positions = parse_mask(mask)?;
    let total: usize = positions
        .iter()
        .try_fold(1usize, |acc, chars| acc.checked_mul(chars.len()))
        .ok_or_else(|| "mask search space too large".to_string())?;
    if total > 100_000_000 {
        return Err("mask search space too large (>100M candidates)".into());
    }
    let start = Instant::now();
    let found = Arc::new(AtomicBool::new(false));
    let result: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let attempts = Arc::new(AtomicUsize::new(0));
    let workers = threads.clamp(1, 256);
    let target_arc = target.trim().to_lowercase();
    let algo_arc = algo.to_string();
    let positions = Arc::new(positions);
    let mut handles = Vec::new();
    for w in 0..workers {
        let found = found.clone();
        let result = result.clone();
        let attempts = attempts.clone();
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
                attempts.fetch_add(1, Ordering::Relaxed);
                if hash_with(&algo, candidate.as_bytes()) == target {
                    *result.lock().unwrap() = Some(candidate);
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
    let found_pw = result.lock().unwrap().clone();
    Ok(CrackResult {
        found: found_pw,
        attempts: attempts.load(Ordering::Relaxed),
        elapsed_secs: start.elapsed().as_secs_f32(),
    })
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
