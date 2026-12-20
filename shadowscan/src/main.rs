//! ShadowScan CLI.

use std::env;
use std::fs;

use shadowscan::{ScanOptions, VERSION, scan};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-V" || a == "--version") {
        println!("ShadowScan {VERSION}");
        return;
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!(
            "ShadowScan {VERSION} — web vulnerability scanner\n\
             \n\
             USAGE: shadowscan <url> [options]\n\
             \n\
             OPTIONS:\n  --timeout SECS       per-request timeout (default 10)\n  --header 'K: V'      add a request header (repeatable)\n  --cookie 'a=b; c=d'  send a Cookie header\n  --paths FILE         extra paths to probe (one per line)\n  --json               print JSON report to stdout\n  --output FILE        write JSON report to FILE"
        );
        return;
    }
    let mut target = String::new();
    let mut opts = ScanOptions::default();
    let mut json_out = false;
    let mut output_file: Option<String> = None;
    let mut cookie: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--timeout" => {
                i += 1;
                opts.timeout_secs = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(10);
            }
            "--json" => json_out = true,
            "--output" => {
                i += 1;
                output_file = args.get(i).cloned();
            }
            "--header" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    if let Some((k, v)) = raw.split_once(':') {
                        let k = k.trim();
                        let v = v.trim();
                        if !k.is_empty() {
                            opts.headers.push((k.to_string(), v.to_string()));
                        }
                    } else {
                        eprintln!("error: --header expects 'Name: Value'");
                        std::process::exit(1);
                    }
                }
            }
            "--cookie" => {
                i += 1;
                cookie = args.get(i).cloned();
            }
            "--paths" => {
                i += 1;
                if let Some(path) = args.get(i) {
                    match fs::read_to_string(path) {
                        Ok(text) => opts.extra_paths.extend(text.lines().map(|l| l.to_string())),
                        Err(e) => {
                            eprintln!("error: cannot read paths file {path}: {e}");
                            std::process::exit(1);
                        }
                    }
                }
            }
            other if target.is_empty() => target = other.to_string(),
            _ => {}
        }
        i += 1;
    }
    if target.is_empty() {
        eprintln!("error: missing target URL");
        std::process::exit(1);
    }
    if let Some(c) = cookie {
        opts.headers.push(("Cookie".to_string(), c));
    }
    if !json_out {
        println!(
            "[*] ShadowScan {VERSION} | target: {}",
            shadowscan::normalize_target(&target)
        );
        println!("[*] timeout: {}s\n", opts.timeout_secs);
        println!(
            "[1/4] security headers\n[2/4] TLS inspection\n[3/4] injection probes (XSS / SQLi)\n[4/4] path discovery"
        );
    }
    let report = scan(&target, &opts);
    if let Some(path) = &output_file {
        match fs::write(
            path,
            serde_json::to_string_pretty(&report).unwrap_or_default() + "\n",
        ) {
            Ok(()) => {
                if !json_out {
                    println!("[*] report written to {path}");
                }
            }
            Err(e) => eprintln!("error: cannot write {path}: {e}"),
        }
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("\n=== findings ===");
        for f in &report.findings {
            println!("  {f}");
        }
        println!("\n[*] done: {} findings", report.findings_count);
    }
}
