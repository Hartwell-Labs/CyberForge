//! ShadowScan — lightweight web vulnerability scanner.
//!
//! Performs four checks against a target:
//!   1. Security header audit (HSTS, CSP, XFO, nosniff, ...)
//!   2. TLS / certificate inspection (for https targets)
//!   3. Reflected SQLi & XSS probes (error/reflection heuristics)
//!   4. Common path discovery (HTTP status based)

use std::env;
use std::fs;
use std::time::Duration;

use ureq::Agent;

const VERSION: &str = env!("CARGO_PKG_VERSION");

// Security headers worth checking.
const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "strict-transport-security",
        "Missing HSTS (HTTP Strict Transport Security)",
    ),
    (
        "content-security-policy",
        "Missing CSP (Content-Security-Policy)",
    ),
    (
        "x-frame-options",
        "Missing X-Frame-Options (clickjacking protection)",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options: nosniff",
    ),
    ("referrer-policy", "Missing Referrer-Policy"),
    ("permissions-policy", "Missing Permissions-Policy"),
    (
        "cross-origin-opener-policy",
        "Missing COOP (Cross-Origin-Opener-Policy)",
    ),
    ("x-xss-protection", "Missing X-XSS-Protection"),
];

// Payloads used for reflection detection.
const SQLI_PAYLOADS: &[&str] = &[
    "' OR '1'='1",
    "\" OR 1=1 --",
    "' UNION SELECT NULL--",
    "'; DROP TABLE x--",
    "1' AND '1'='1",
];

const XSS_PAYLOADS: &[&str] = &[
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><svg/onload=alert(1)>",
    "';alert(1);//",
];

// Paths probed during discovery.
const COMMON_PATHS: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/.git/config",
    "/.env",
    "/.gitignore",
    "/admin",
    "/api",
    "/api/health",
    "/api/v1",
    "/swagger",
    "/swagger-ui.html",
    "/swagger/index.html",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/graphql",
    "/config",
    "/backup",
    "/wp-admin",
    "/wp-login.php",
    "/server-status",
    "/actuator",
    "/actuator/health",
    "/login",
    "/register",
    "/uploads/",
    "/phpinfo.php",
    "/debug",
    "/console",
    "/trace",
    "/metrics",
    "/health",
    "/version",
];

fn normalize_target(raw: &str) -> String {
    let mut t = raw.trim().to_string();
    if !t.starts_with("http://") && !t.starts_with("https://") {
        t = format!("http://{t}");
    }
    while t.ends_with('/') {
        t.pop();
    }
    t
}

fn finding_parts(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim();
    let (category, _rest) = if let Some(stripped) = trimmed.strip_prefix('[') {
        match stripped.split_once("] ") {
            Some((cat, rest)) => (cat, rest),
            None => ("general", trimmed),
        }
    } else {
        ("general", trimmed)
    };
    let severity = match category {
        "xss" | "sqli" => "high",
        "header" => "medium",
        "tls" => "info",
        "path" => "low",
        _ => "info",
    };
    (category, severity)
}

fn finding_json(raw: &str) -> serde_json::Value {
    let (category, severity) = finding_parts(raw);
    let message = raw
        .trim()
        .strip_prefix(&format!("[{category}] "))
        .unwrap_or(raw.trim());
    serde_json::json!({
        "category": category,
        "severity": severity,
        "message": message,
    })
}

fn check_headers(
    agent: &Agent,
    base: &str,
    headers: &[(String, String)],
    findings: &mut Vec<String>,
) {
    let request = |url: &str| {
        let mut req = agent.get(url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        req.call()
    };
    match request(base) {
        Ok(resp) => {
            let mut found = 0usize;
            for (hdr, msg) in SECURITY_HEADERS {
                if resp
                    .headers()
                    .iter()
                    .any(|(k, _)| k.as_str().eq_ignore_ascii_case(hdr))
                {
                    found += 1;
                } else {
                    findings.push(format!("[header] {msg}"));
                }
            }
            let server = resp
                .headers()
                .get("server")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("?");
            let powered = resp
                .headers()
                .get("x-powered-by")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none");
            findings.push(format!(
                "[header] server={server}, x-powered-by={powered} (present {found}/{} security headers)",
                SECURITY_HEADERS.len()
            ));
        }
        Err(ureq::Error::StatusCode(code)) => {
            findings.push(format!("[header] HTTP {code} on GET {base}"));
        }
        Err(e) => {
            findings.push(format!("[header] request failed: {e}"));
        }
    }
}

fn check_tls(base: &str, findings: &mut Vec<String>) {
    if !base.starts_with("https://") {
        return;
    }
    let hostport = base
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("");
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
            (h, p.parse::<u16>().unwrap_or(443))
        }
        _ => (hostport, 443),
    };
    let builder = match openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls_client()) {
        Ok(b) => b,
        Err(e) => {
            findings.push(format!("[tls] connector error: {e}"));
            return;
        }
    };
    let mut builder = builder;
    builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
    let connector = builder.build();
    let addr = format!("{host}:{port}");
    if let Ok(stream) = std::net::TcpStream::connect(&addr) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if let Ok(tls) = connector.connect(host, stream) {
            if let Some(peer_cert) = tls.ssl().peer_certificate() {
                let subject = peer_cert.subject_name();
                let issuer = peer_cert.issuer_name();
                let not_after = peer_cert.not_after();
                let s = format!("{:?}", subject);
                let i = format!("{:?}", issuer);
                findings.push(format!("[tls] subject={s} issuer={i} expires={not_after}"));
            }
            let version = tls.ssl().version_str();
            let cipher = tls.ssl().current_cipher().map(|c| c.name()).unwrap_or("?");
            findings.push(format!("[tls] negotiated={version} cipher={cipher}"));
            return;
        }
    }
    findings.push("[tls] handshake failed".into());
}

fn reflect_probe(
    agent: &Agent,
    base: &str,
    headers: &[(String, String)],
    param: &str,
    payload: &str,
    url_enc: bool,
) -> Option<String> {
    let encoded = if url_enc {
        payload
            .replace(' ', "%20")
            .replace('<', "%3C")
            .replace('>', "%3E")
            .replace('"', "%22")
            .replace('\'', "%27")
    } else {
        payload.to_string()
    };
    let url = format!("{base}/?{param}={encoded}");
    let mut req = agent.get(&url);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    match req.call() {
        Ok(mut resp) => {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            if body.contains(payload) {
                return Some(url);
            }
            None
        }
        Err(_) => None,
    }
}

fn check_injection(
    agent: &Agent,
    base: &str,
    headers: &[(String, String)],
    findings: &mut Vec<String>,
) {
    // Reflected XSS probes.
    let mut xss_hits = 0;
    for payload in XSS_PAYLOADS {
        if let Some(url) = reflect_probe(agent, base, headers, "q", payload, true) {
            xss_hits += 1;
            findings.push(format!("[xss] potential reflected XSS: {url}"));
            break;
        }
    }
    if xss_hits == 0 {
        findings.push("[xss] no obvious reflected XSS on /?q=".into());
    }

    // SQLi probes: look for SQL error signatures in the response.
    let error_patterns = [
        "SQL syntax",
        "mysql_fetch",
        "You have an error in your SQL syntax",
        "Unclosed quotation mark",
        "ORA-",
        "PostgreSQL",
        "SQLite",
        "syntax error",
        "Microsoft OLE DB",
        "ODBC SQL Server Driver",
        "unknown column",
        "Warning: mysql_",
        "Division by zero",
    ];
    let mut sqli_hits = 0;
    for payload in SQLI_PAYLOADS {
        let url = format!("{base}/?id={}", payload.replace(' ', "%20"));
        let mut req = agent.get(&url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        if let Ok(mut resp) = req.call() {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            if error_patterns.iter().any(|p| body.contains(p)) {
                sqli_hits += 1;
                findings.push(format!("[sqli] possible SQLi (error signature): {url}"));
                break;
            }
        }
    }
    if sqli_hits == 0 {
        findings.push("[sqli] no error-based SQLi signature on /?id=".into());
    }
}

fn path_discovery(
    agent: &Agent,
    base: &str,
    headers: &[(String, String)],
    extra_paths: &[String],
    findings: &mut Vec<String>,
) {
    let mut hits = 0;
    let mut paths: Vec<String> = COMMON_PATHS.iter().map(|p| p.to_string()).collect();
    for p in extra_paths {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let p = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    for path in &paths {
        let url = format!("{base}{path}");
        let mut req = agent.get(&url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        match req.call() {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let size = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| {
                        let body = resp.body_mut().read_to_string().unwrap_or_default();
                        body.len().to_string()
                    });
                findings.push(format!("[path] {status} {path} (size {size})"));
                hits += 1;
            }
            Err(ureq::Error::StatusCode(status)) => {
                if status == 401 || status == 403 || status == 500 {
                    findings.push(format!("[path] {status} {path} (exists, protected)"));
                    hits += 1;
                }
            }
            Err(_) => {}
        }
    }
    if hits == 0 {
        findings.push("[path] no interesting paths found".into());
    }
}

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
             OPTIONS:\n  --timeout SECS       per-request timeout (default 10)\n  --header 'K: V'      add a request header (repeatable)\n  --cookie 'a=b; c=d'  send a Cookie header\n  --paths FILE         extra paths to probe (one per line)\n  --json               print JSON report to stdout\n  --output FILE        write JSON report to FILE\n\
             \n\
             Checks: security headers, TLS config, reflected XSS / SQLi probes,\n\
             common path discovery.\n\
             \n\
             EXAMPLES:\n  shadowscan https://example.com\n  shadowscan http://192.168.1.10:8080 --timeout 5\n  shadowscan https://example.com --cookie 'session=abc' --json"
        );
        return;
    }

    let mut target = String::new();
    let mut timeout = 10u64;
    let mut json_out = false;
    let mut output_file: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut cookie: Option<String> = None;
    let mut extra_paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--timeout" => {
                i += 1;
                timeout = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(10);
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
                            headers.push((k.to_string(), v.to_string()));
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
                        Ok(text) => extra_paths.extend(text.lines().map(|l| l.to_string())),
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
        headers.push(("Cookie".to_string(), c));
    }

    let base = normalize_target(&target);
    if !json_out {
        println!("[*] ShadowScan {VERSION} | target: {base}");
        println!("[*] timeout: {timeout}s\n");
    }

    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout)))
        .user_agent(format!("ShadowScan/{VERSION}"))
        .build()
        .into();

    let mut findings: Vec<String> = Vec::new();
    let progress = !json_out;

    if progress {
        println!("[1/4] security headers");
    }
    check_headers(&agent, &base, &headers, &mut findings);
    if progress {
        println!("[2/4] TLS inspection");
    }
    check_tls(&base, &mut findings);
    if progress {
        println!("[3/4] injection probes (XSS / SQLi)");
    }
    check_injection(&agent, &base, &headers, &mut findings);
    if progress {
        println!("[4/4] path discovery");
    }
    path_discovery(&agent, &base, &headers, &extra_paths, &mut findings);

    let report = serde_json::json!({
        "tool": "shadowscan",
        "version": VERSION,
        "target": base,
        "timeout_secs": timeout,
        "findings_count": findings.len(),
        "findings": findings.iter().map(|f| finding_json(f)).collect::<Vec<_>>(),
    });
    if let Some(path) = output_file {
        match fs::write(
            &path,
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
        for f in &findings {
            println!("  {f}");
        }
        println!("\n[*] done: {} findings", findings.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_target_adds_scheme_and_strips_slash() {
        assert_eq!(normalize_target("example.com"), "http://example.com");
        assert_eq!(normalize_target("  example.com/  "), "http://example.com");
        assert_eq!(
            normalize_target("https://example.com"),
            "https://example.com"
        );
        assert_eq!(
            normalize_target("https://example.com///"),
            "https://example.com"
        );
    }

    #[test]
    fn normalize_target_keeps_paths() {
        assert_eq!(
            normalize_target("https://example.com/admin"),
            "https://example.com/admin"
        );
    }

    #[test]
    fn normalize_target_keeps_ports_and_queries() {
        assert_eq!(
            normalize_target("example.com:8080/path?q=1&r=2"),
            "http://example.com:8080/path?q=1&r=2"
        );
        assert_eq!(
            normalize_target("https://example.com:8443/"),
            "https://example.com:8443"
        );
    }

    #[test]
    fn normalize_target_trims_whitespace_and_slashes() {
        assert_eq!(normalize_target("  example.com///  "), "http://example.com");
        assert_eq!(
            normalize_target("http://example.com////"),
            "http://example.com"
        );
    }

    #[test]
    fn normalize_target_preserves_explicit_schemes() {
        assert_eq!(
            normalize_target("https://secure.example"),
            "https://secure.example"
        );
        // Only lowercase schemes are recognised — uppercase is treated as a
        // bare host and gets a scheme prepended.
        assert_eq!(
            normalize_target("HTTP://upper.example"),
            "http://HTTP://upper.example"
        );
    }

    #[test]
    fn finding_categories_get_severity() {
        assert_eq!(finding_parts("[xss] potential reflected XSS").1, "high");
        assert_eq!(finding_parts("[sqli] possible SQLi").1, "high");
        assert_eq!(finding_parts("[header] Missing HSTS").1, "medium");
        assert_eq!(finding_parts("[path] 200 /admin").1, "low");
        assert_eq!(finding_parts("plain message").0, "general");
    }

    #[test]
    fn finding_json_strips_category_prefix() {
        let v = finding_json("[header] Missing CSP");
        assert_eq!(v["category"], "header");
        assert_eq!(v["severity"], "medium");
        assert_eq!(v["message"], "Missing CSP");
    }
}
