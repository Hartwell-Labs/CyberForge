//! PacketEye CLI.

use std::env;
use std::time::Instant;

use packeteye::{Summary, VERSION, analyze_file, analyze_live};

fn report_json(summary: &Summary, label: &str, top_n: usize) -> serde_json::Value {
    serde_json::json!({
        "tool": "packeteye",
        "version": VERSION,
        "label": label,
        "packets": summary.total,
        "bytes": summary.bytes,
        "protocols": summary.protocols,
        "tcp_handshakes": { "syn": summary.tcp_syn, "synack": summary.tcp_synack },
        "per_ip": summary.per_ip.iter().map(|(ip, c)| (ip.to_string(), *c)).collect::<std::collections::HashMap<_, _>>(),
        "per_port": summary.per_port.iter().map(|(p, c)| (p.to_string(), *c)).collect::<std::collections::HashMap<_, _>>(),
        "top_talkers": summary.top_talkers(top_n).into_iter().map(|(ip, c)| serde_json::json!({"ip": ip.to_string(), "packets": c})).collect::<Vec<_>>(),
        "top_ports": summary.top_ports(top_n).into_iter().map(|(p, c)| serde_json::json!({"port": p, "packets": c})).collect::<Vec<_>>(),
    })
}

fn print_human(summary: &Summary, label: &str, top_n: usize) {
    println!("\n=== report: {label} ===");
    println!("packets: {} | bytes: {}", summary.total, summary.bytes);
    println!(
        "protocols: tcp={} udp={} icmp={} other={}",
        summary.protocols.tcp,
        summary.protocols.udp,
        summary.protocols.icmp,
        summary.protocols.other
    );
    println!(
        "tcp handshakes: syn={} synack={}",
        summary.tcp_syn, summary.tcp_synack
    );
    println!("\ntop talkers (by packets):");
    for (ip, count) in summary.top_talkers(top_n) {
        println!("  {ip:>39}  {count}");
    }
    println!("\ntop ports (by packets):");
    for (port, count) in summary.top_ports(top_n) {
        println!("  {port:<6}  {count}");
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-V" || a == "--version") {
        println!("PacketEye {VERSION}");
        return;
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!(
            "PacketEye {VERSION} — pcap traffic analyzer\n\
             \n\
             USAGE:\n  packeteye live <iface> [count] [options]\n  packeteye file <dump.pcap> [options]\n\
             \n\
             OPTIONS:\n  --filter 'BPF'   tcpdump-style filter\n  --json           print a JSON report\n  --top N          top talkers/ports (default 10)"
        );
        return;
    }
    let command = args[0].as_str();
    let mut positional: Vec<String> = Vec::new();
    let mut filter: Option<String> = None;
    let mut json_out = false;
    let mut top_n = 10usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--filter" => {
                i += 1;
                filter = args.get(i).cloned();
            }
            "--json" => json_out = true,
            "--top" => {
                i += 1;
                if let Some(n) = args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    top_n = n.max(1);
                }
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    let start = Instant::now();
    let result: Result<(Summary, String), String> = match command {
        "live" => match positional.first() {
            Some(iface) => {
                let count = positional.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
                analyze_live(iface, count, filter.as_deref()).map(|s| {
                    let label = format!("live {iface} ({} pkts)", s.total);
                    (s, label)
                })
            }
            None => Err("usage: packeteye live <iface> [count]".into()),
        },
        "file" => match positional.first() {
            Some(path) => analyze_file(path, filter.as_deref()).map(|s| {
                let label = format!("file {path} ({} pkts)", s.total);
                (s, label)
            }),
            None => Err("usage: packeteye file <dump.pcap>".into()),
        },
        other => Err(format!("unknown command: {other}")),
    };
    match result {
        Ok((summary, label)) => {
            let _elapsed = start.elapsed();
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report_json(&summary, &label, top_n))
                        .unwrap_or_default()
                );
            } else {
                print_human(&summary, &label, top_n);
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
