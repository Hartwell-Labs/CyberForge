//! CyberForge API facade.
//!
//! The toolkit is split into four focused crates. This crate re-exports them
//! and adds a terminal UI binary (`cyberforge`) on top.
//!
//! ```
//! let report = cyberforge::netrecon::scan(
//!     "127.0.0.1",
//!     "1",
//!     &cyberforge::netrecon::ScanOptions { timeout_ms: 100, threads: 1, ..Default::default() },
//! );
//! assert!(report.is_ok());
//! ```

pub use hashsleuth;
pub use netrecon;
pub use packeteye;
pub use shadowscan;

/// CyberForge version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Convenience re-exports of the most common API entry points.
pub use hashsleuth::{CrackResult, crack_brute, crack_dict, crack_mask, hash_with, identify};
pub use netrecon::{
    Found, ScanOptions as PortScanOptions, ScanReport as PortScanReport, scan as scan_ports,
};
pub use packeteye::{Summary as PacketSummary, analyze_file, analyze_live};
pub use shadowscan::{
    Finding, ScanOptions as WebScanOptions, ScanReport as WebScanReport, scan as scan_web,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_cracks_mask_and_identifies() {
        let res = crack_mask(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "?l?l?l",
            "sha256",
            2,
        )
        .unwrap();
        assert_eq!(res.found.as_deref(), Some("abc"));
        assert!(
            identify("5f4dcc3b5aa765d61d8327deb882cf99")
                .iter()
                .any(|s| s.contains("MD5"))
        );
    }

    #[test]
    fn facade_exposes_port_helpers() {
        assert_eq!(
            netrecon::parse_ports("22,80,443").unwrap(),
            vec![22, 80, 443]
        );
        assert_eq!(netrecon::service_name(443), "https");
        assert_eq!(netrecon::top_ports(3).len(), 3);
    }

    #[test]
    fn facade_exposes_web_and_packet_types() {
        let report = shadowscan::finding_from_raw("[xss] potential reflected XSS");
        assert_eq!(report.severity, "high");
        let summary = packeteye::Summary::default();
        assert_eq!(summary.total, 0);
        assert!(summary.top_talkers(5).is_empty());
    }
}
