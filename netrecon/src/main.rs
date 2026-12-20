//! NetRecon CLI.

use std::env;

use netrecon::{DEFAULT_THREADS, DEFAULT_TIMEOUT_MS, ScanOptions, VERSION, scan, top_ports};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-V" || a == "--version") {
        println!("netrecon {VERSION}");
        return;
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!(
            "NetRecon {VERSION} — concurrent TCP port scanner with banner grabbing\n\
             \n\
             USAGE:\n  netrecon <target> [ports] [options]\n\
             \n\
             ARGUMENTS:\n  target   IP address, hostname, IPv4/IPv6 CIDR\n  ports    comma list and/or ranges (default 1-1024)\n\
             \n\
             OPTIONS:\n  --threads N         worker threads (default {DEFAULT_THREADS})\n  --timeout MS        connect timeout ms (default {DEFAULT_TIMEOUT_MS})\n  --top N             scan the N most common ports (preset)\n  --exclude-ports P   skip ports (same syntax as ports, e.g. 53,135,139)\n  --json              print one JSON report to stdout\n  --output FILE       write the JSON report to FILE"
        );
        return;
    }

    let mut json_out = false;
    let mut opts = ScanOptions::default();
    let mut top_n: Option<usize> = None;
    let mut output_file: Option<String> = None;
    let mut pos_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--top" => {
                i += 1;
                top_n = args
                    .get(i)
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|n| *n > 0);
            }
            "--threads" => {
                i += 1;
                opts.threads = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(DEFAULT_THREADS);
            }
            "--timeout" => {
                i += 1;
                opts.timeout_ms = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(DEFAULT_TIMEOUT_MS);
            }
            "--exclude-ports" => {
                i += 1;
                let spec = args.get(i).cloned().unwrap_or_default();
                match netrecon::parse_ports(&spec) {
                    Ok(ports) => opts.exclude_ports = ports,
                    Err(e) => {
                        eprintln!("error: --exclude-ports: {e}");
                        std::process::exit(1);
                    }
                }
            }
            "--output" => {
                i += 1;
                output_file = args.get(i).cloned();
            }
            other => pos_args.push(other.to_string()),
        }
        i += 1;
    }
    let Some(target) = pos_args.first().cloned() else {
        eprintln!("error: missing target");
        std::process::exit(1);
    };
    if let Some(n) = top_n {
        if pos_args.len() < 2 {
            let ports = top_ports(n)
                .into_iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",");
            pos_args.push(ports);
        }
    }
    let port_spec = pos_args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "1-1024".to_string());
    if json_out {
        eprintln!("[*] NetRecon {VERSION} | scanning {target} ports {port_spec}");
    } else {
        println!("[*] NetRecon {VERSION} | scanning {target} ports {port_spec}");
    }
    let report = match scan(&target, &port_spec, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let json = serde_json::json!({
        "tool": "netrecon",
        "version": VERSION,
        "probes": report.probes,
        "open": report.open,
        "results": report.results,
    });
    if let Some(path) = &output_file {
        match std::fs::write(
            path,
            serde_json::to_string_pretty(&json).unwrap_or_default() + "\n",
        ) {
            Ok(()) => println!("[*] report written to {path}"),
            Err(e) => eprintln!("error: cannot write {path}: {e}"),
        }
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json).unwrap_or_default()
        );
    } else {
        for f in &report.results {
            println!(
                "{:>15}:{:<6} {:<16} {}",
                f.addr,
                f.port,
                f.service,
                f.product.as_deref().unwrap_or("")
            );
        }
        println!("[*] done: {} probes, {} open", report.probes, report.open);
    }
}
