//! PacketEye — pcap-based traffic analyzer.
//!
//! Modes:
//!   live   <iface> [count]   — capture from an interface
//!   file   <dump.pcap>       — parse an offline capture
//!
//! Reports per-IP and per-port volume, protocol mix, top talkers, and a
//! connection summary (TCP SYN/ACK pairs, TCP/UDP/ICMP counts).

use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default, Clone, Debug)]
struct ProtoStats {
    tcp: u64,
    udp: u64,
    icmp: u64,
    other: u64,
}

#[derive(Default, Debug)]
struct Summary {
    total: u64,
    bytes: u64,
    per_ip: HashMap<IpAddr, u64>,
    per_port: HashMap<u16, u64>,
    tcp_syn: u64,
    tcp_synack: u64,
    protocols: ProtoStats,
}

/// Minimal Ethernet/IP/TCP/UDP/ICMP parsing — enough for solid stats.
fn analyze_packet(data: &[u8], summary: &mut Summary) {
    summary.total += 1;
    summary.bytes += data.len() as u64;

    // Ethernet header (14 bytes): dst(6) src(6) ethertype(2).
    if data.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    let ip_start = 14usize;
    let (src, dst, protocol, l4): (IpAddr, IpAddr, u8, usize);

    match ethertype {
        0x0800 => {
            // IPv4 header.
            if data.len() < ip_start + 20 {
                return;
            }
            let ihl = ((data[ip_start] & 0x0f) as usize) * 4;
            if ihl < 20 || data.len() < ip_start + ihl {
                return;
            }
            src = IpAddr::V4(Ipv4Addr::new(
                data[ip_start + 12],
                data[ip_start + 13],
                data[ip_start + 14],
                data[ip_start + 15],
            ));
            dst = IpAddr::V4(Ipv4Addr::new(
                data[ip_start + 16],
                data[ip_start + 17],
                data[ip_start + 18],
                data[ip_start + 19],
            ));
            protocol = data[ip_start + 9];
            l4 = ip_start + ihl;
        }
        0x86dd => {
            // IPv6 header (40 bytes); extension headers are treated as payload.
            if data.len() < ip_start + 40 {
                return;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&data[ip_start + 8..ip_start + 24]);
            d.copy_from_slice(&data[ip_start + 24..ip_start + 40]);
            src = IpAddr::V6(Ipv6Addr::from(s));
            dst = IpAddr::V6(Ipv6Addr::from(d));
            protocol = data[ip_start + 6];
            l4 = ip_start + 40;
        }
        _ => return,
    }

    *summary.per_ip.entry(src).or_insert(0) += 1;
    *summary.per_ip.entry(dst).or_insert(0) += 1;

    match protocol {
        6 => {
            // TCP
            summary.protocols.tcp += 1;
            if data.len() < l4 + 20 {
                return;
            }
            let sport = u16::from_be_bytes([data[l4], data[l4 + 1]]);
            let dport = u16::from_be_bytes([data[l4 + 2], data[l4 + 3]]);
            *summary.per_port.entry(sport).or_insert(0) += 1;
            *summary.per_port.entry(dport).or_insert(0) += 1;
            let flags = data[l4 + 13];
            if flags & 0x02 != 0 && flags & 0x10 != 0 {
                summary.tcp_synack += 1;
            } else if flags & 0x02 != 0 {
                summary.tcp_syn += 1;
            }
        }
        17 => {
            // UDP
            summary.protocols.udp += 1;
            if data.len() < l4 + 8 {
                return;
            }
            let sport = u16::from_be_bytes([data[l4], data[l4 + 1]]);
            let dport = u16::from_be_bytes([data[l4 + 2], data[l4 + 3]]);
            *summary.per_port.entry(sport).or_insert(0) += 1;
            *summary.per_port.entry(dport).or_insert(0) += 1;
        }
        1 | 58 => summary.protocols.icmp += 1,
        _ => summary.protocols.other += 1,
    }
}

fn print_report(summary: &Summary, label: &str, json_out: bool, top_n: usize) {
    let mut ips: Vec<(&IpAddr, &u64)> = summary.per_ip.iter().collect();
    ips.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut ports: Vec<(&u16, &u64)> = summary.per_port.iter().collect();
    ports.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));

    if json_out {
        let report = serde_json::json!({
            "tool": "packeteye",
            "version": VERSION,
            "label": label,
            "packets": summary.total,
            "bytes": summary.bytes,
            "protocols": {
                "tcp": summary.protocols.tcp,
                "udp": summary.protocols.udp,
                "icmp": summary.protocols.icmp,
                "other": summary.protocols.other,
            },
            "tcp_handshakes": {
                "syn": summary.tcp_syn,
                "synack": summary.tcp_synack,
            },
            "per_ip": summary.per_ip.iter().map(|(ip, c)| (ip.to_string(), *c)).collect::<HashMap<_, _>>(),
            "per_port": summary.per_port.iter().map(|(p, c)| (p.to_string(), *c)).collect::<HashMap<_, _>>(),
            "top_talkers": ips.iter().take(top_n).map(|(ip, c)| serde_json::json!({"ip": ip.to_string(), "packets": **c})).collect::<Vec<_>>(),
            "top_ports": ports.iter().take(top_n).map(|(p, c)| serde_json::json!({"port": **p, "packets": **c})).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return;
    }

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
    for (ip, count) in ips.iter().take(top_n) {
        println!("  {ip:>39}  {count}");
    }

    println!("\ntop ports (by packets):");
    for (port, count) in ports.iter().take(top_n) {
        println!("  {port:<6}  {count}");
    }
}

fn live_mode(
    iface: &str,
    count: usize,
    filter: Option<&str>,
    json_out: bool,
    top_n: usize,
) -> Result<(), String> {
    let mut cap = pcap::Capture::from_device(iface)
        .map_err(|e| format!("cannot open {iface}: {e}"))?
        .promisc(true)
        .snaplen(65535)
        .timeout(200)
        .open()
        .map_err(|e| format!("cannot open {iface}: {e}"))?;
    if let Some(f) = filter {
        cap.filter(f, true)
            .map_err(|e| format!("invalid BPF filter '{f}': {e}"))?;
    }

    let mut summary = Summary::default();
    let mut seen = 0usize;
    if !json_out {
        println!("[*] PacketEye {VERSION} | listening on {iface} (promisc)");
        if let Some(f) = filter {
            println!("[*] filter: {f}");
        }
        println!("[*] Ctrl+C to stop\n");
    }
    while count == 0 || seen < count {
        match cap.next_packet() {
            Ok(pkt) => {
                analyze_packet(pkt.data, &mut summary);
                seen += 1;
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("warning: {e}");
                break;
            }
        }
    }
    print_report(
        &summary,
        &format!("live {iface} ({seen} pkts)"),
        json_out,
        top_n,
    );
    Ok(())
}

fn file_mode(path: &str, filter: Option<&str>, json_out: bool, top_n: usize) -> Result<(), String> {
    let mut cap = pcap::Capture::from_file(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    if let Some(f) = filter {
        cap.filter(f, true)
            .map_err(|e| format!("invalid BPF filter '{f}': {e}"))?;
    }
    let mut summary = Summary::default();
    let mut seen = 0usize;
    while let Ok(pkt) = cap.next_packet() {
        analyze_packet(pkt.data, &mut summary);
        seen += 1;
    }
    print_report(
        &summary,
        &format!("file {path} ({seen} pkts)"),
        json_out,
        top_n,
    );
    Ok(())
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
             USAGE:\n  packeteye live <iface> [count] [options]   capture live (count=0 for infinite)\n  packeteye file <dump.pcap> [options]       parse offline capture\n\
             \n\
             OPTIONS:\n  --filter 'BPF'   tcpdump-style filter, e.g. 'tcp port 443' or 'host 10.0.0.1'\n  --json           print a JSON report\n  --top N          number of top talkers/ports to show (default 10)\n\
             \n\
             EXAMPLES:\n  sudo packeteye live eth0\n  packeteye file capture.pcap --json\n  sudo packeteye live wlan0 1000 --filter 'tcp or udp'\n  packeteye file dump.pcap --filter 'ip6' --top 5"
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

    let result = match command {
        "live" => match positional.first() {
            Some(iface) => {
                let count = positional.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
                live_mode(iface, count, filter.as_deref(), json_out, top_n)
            }
            None => Err("usage: packeteye live <iface> [count]".into()),
        },
        "file" => match positional.first() {
            Some(path) => file_mode(path, filter.as_deref(), json_out, top_n),
            None => Err("usage: packeteye file <dump.pcap>".into()),
        },
        other => Err(format!("unknown command: {other}")),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal Ethernet + IPv4 + TCP SYN frame.
    fn tcp_syn_frame() -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0u8; 6]); // dst MAC
        pkt.extend_from_slice(&[0u8; 6]); // src MAC
        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType IPv4
        // IPv4 header (20 bytes, IHL=5, protocol=6 TCP).
        pkt.push(0x45); // version + IHL
        pkt.push(0x00); // DSCP/ECN
        pkt.extend_from_slice(&[0x00, 0x2c]); // total length
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // id/flags/frag
        pkt.push(64); // TTL
        pkt.push(6); // protocol: TCP
        pkt.extend_from_slice(&[0x00, 0x00]); // checksum (ignored)
        pkt.extend_from_slice(&[10, 0, 0, 1]); // src IP
        pkt.extend_from_slice(&[10, 0, 0, 2]); // dst IP
        // TCP header (20 bytes), SYN flag set.
        pkt.extend_from_slice(&[0x30, 0x39]); // sport 12345
        pkt.extend_from_slice(&[0x00, 0x50]); // dport 80
        pkt.extend_from_slice(&[0u8; 4]); // seq
        pkt.extend_from_slice(&[0u8; 4]); // ack
        pkt.push(0x50); // data offset 5
        pkt.push(0x02); // flags: SYN
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // window/checksum/urg
        pkt
    }

    #[test]
    fn counts_tcp_syn_into_summary() {
        let mut s = Summary::default();
        analyze_packet(&tcp_syn_frame(), &mut s);
        assert_eq!(s.total, 1);
        assert_eq!(s.tcp_syn, 1);
        assert_eq!(s.tcp_synack, 0);
        assert_eq!(s.protocols.tcp, 1);
        assert_eq!(
            s.per_ip.get(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            Some(&1)
        );
        assert_eq!(s.per_port.get(&80), Some(&1));
        assert_eq!(s.bytes, tcp_syn_frame().len() as u64);
    }

    #[test]
    fn short_garbage_is_safe() {
        let mut s = Summary::default();
        analyze_packet(&[0u8; 5], &mut s);
        assert_eq!(s.total, 1);
        assert_eq!(s.protocols.other, 0); // too short to parse L3
    }

    #[test]
    fn icmp_is_counted() {
        let mut pkt = tcp_syn_frame();
        pkt[14 + 9] = 1; // protocol -> ICMP
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.protocols.icmp, 1);
        assert_eq!(s.protocols.tcp, 0);
    }

    #[test]
    fn tcp_synack_is_counted() {
        let mut pkt = tcp_syn_frame();
        pkt[14 + 20 + 13] = 0x12; // flags: SYN|ACK
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.tcp_synack, 1);
        assert_eq!(s.tcp_syn, 0);
    }

    #[test]
    fn tcp_fin_counts_as_tcp_traffic_not_handshake() {
        let mut pkt = tcp_syn_frame();
        pkt[14 + 20 + 13] = 0x01; // flags: FIN
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.protocols.tcp, 1);
        assert_eq!(s.tcp_syn, 0);
        assert_eq!(s.tcp_synack, 0);
    }

    #[test]
    fn udp_is_counted_with_ports() {
        let mut pkt = tcp_syn_frame();
        pkt[14 + 9] = 17; // protocol -> UDP
        // Replace the TCP header with an 8-byte UDP header: sport 12345, dport 53.
        pkt[14 + 20] = 0x30;
        pkt[14 + 21] = 0x39;
        pkt[14 + 22] = 0x00;
        pkt[14 + 23] = 0x35;
        pkt[14 + 24] = 0x00;
        pkt[14 + 25] = 0x08;
        pkt[14 + 26] = 0x00;
        pkt[14 + 27] = 0x00;
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.protocols.udp, 1);
        assert_eq!(s.protocols.tcp, 0);
        assert_eq!(s.per_port.get(&53), Some(&1));
        assert_eq!(s.per_port.get(&12345), Some(&1));
    }

    #[test]
    fn arp_frames_are_counted_without_protocol_classification() {
        let mut pkt = tcp_syn_frame();
        pkt[12] = 0x08;
        pkt[13] = 0x06; // EtherType ARP (not IPv4)
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.total, 1);
        assert_eq!(s.protocols.tcp, 0);
        assert_eq!(s.protocols.udp, 0);
        assert_eq!(s.per_ip.len(), 0); // no L3 parse
    }

    fn ipv6_tcp_syn_frame() -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0u8; 6]); // dst MAC
        pkt.extend_from_slice(&[0u8; 6]); // src MAC
        pkt.extend_from_slice(&[0x86, 0xdd]); // EtherType IPv6
        // IPv6 header (40 bytes): version/tc/flow, payload len, next=TCP, hop limit.
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x14]); // payload length 20
        pkt.push(6); // next header: TCP
        pkt.push(64); // hop limit
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        // TCP SYN header.
        pkt.extend_from_slice(&[0x30, 0x39]); // sport 12345
        pkt.extend_from_slice(&[0x01, 0xbb]); // dport 443
        pkt.extend_from_slice(&[0u8; 4]);
        pkt.extend_from_slice(&[0u8; 4]);
        pkt.push(0x50);
        pkt.push(0x02);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt
    }

    #[test]
    fn ipv6_frames_are_parsed() {
        let mut s = Summary::default();
        analyze_packet(&ipv6_tcp_syn_frame(), &mut s);
        assert_eq!(s.total, 1);
        assert_eq!(s.protocols.tcp, 1);
        assert_eq!(s.tcp_syn, 1);
        assert_eq!(s.per_port.get(&443), Some(&1));
        assert_eq!(s.per_port.get(&12345), Some(&1));
        let src: IpAddr = "2001:db8::1".parse().unwrap();
        let dst: IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(s.per_ip.get(&src), Some(&1));
        assert_eq!(s.per_ip.get(&dst), Some(&1));
    }

    #[test]
    fn truncated_ipv6_is_ignored_safely() {
        let mut pkt = ipv6_tcp_syn_frame();
        pkt.truncate(30);
        let mut s = Summary::default();
        analyze_packet(&pkt, &mut s);
        assert_eq!(s.total, 1);
        assert_eq!(s.per_ip.len(), 0);
    }
}
