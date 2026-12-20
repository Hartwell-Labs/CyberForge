//! HashSleuth CLI.

use std::env;

use hashsleuth::{ALGOS, VERSION, crack_brute, crack_dict, crack_mask, default_algo, identify};

fn parse_options(args: &[String], start: usize, hash: &str) -> (String, usize) {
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

fn print_result(r: Result<hashsleuth::CrackResult, String>, not_found: &str, unit: &str) {
    match r {
        Ok(res) => {
            if let Some(pw) = &res.found {
                println!("[+] FOUND: {pw}");
                println!(
                    "[*] cracked in {:.2}s ({} {unit})",
                    res.elapsed_secs, res.attempts
                );
            } else {
                println!("[-] {not_found} ({:.2}s)", res.elapsed_secs);
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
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
            println!("[*] hash: {hash}");
            for r in identify(hash) {
                println!("[?] possible: {r}");
            }
        }
        "dict" => {
            let (Some(hash), Some(wordlist)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: hashsleuth dict <hash> <wordlist> [--algo ...] [--threads N]");
                std::process::exit(1);
            };
            let (algo, threads) = parse_options(&args, 3, hash);
            print_result(
                crack_dict(hash, wordlist, &algo, threads),
                "not found",
                "words",
            );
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
            let (algo, threads) = parse_options(&args, 4, hash);
            println!(
                "[*] HashSleuth {VERSION} | brute force | algo={algo} | charset=\"{charset}\" | maxlen={maxlen}"
            );
            println!("[*] target: {hash}");
            print_result(
                crack_brute(hash, charset, maxlen, &algo, threads),
                "not cracked",
                "attempts",
            );
        }
        "mask" => {
            let (Some(hash), Some(mask)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: hashsleuth mask <hash> <mask> [--algo ...] [--threads N]");
                std::process::exit(1);
            };
            let (algo, threads) = parse_options(&args, 3, hash);
            println!("[*] HashSleuth {VERSION} | mask | algo={algo} | mask=\"{mask}\"");
            println!("[*] target: {hash}");
            print_result(
                crack_mask(hash, mask, &algo, threads),
                "not cracked",
                "attempts",
            );
        }
        other => {
            eprintln!("unknown command: {other}");
            std::process::exit(1);
        }
    }
}
