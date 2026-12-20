//! CyberForge TUI — an all-in-one terminal console for the toolkit.

use std::io;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};

use cyberforge::{VERSION, hashsleuth, netrecon, packeteye, shadowscan};

// ── palette ────────────────────────────────────────────────────────────────
const BG: Color = Color::Rgb(8, 11, 18);
const PANEL: Color = Color::Rgb(15, 20, 32);
const BORDER: Color = Color::Rgb(40, 54, 82);
const ACCENT: Color = Color::Rgb(0, 229, 255);
const MAGENTA: Color = Color::Rgb(190, 120, 255);
const GREEN: Color = Color::Rgb(80, 250, 123);
const YELLOW: Color = Color::Rgb(255, 203, 107);
const RED: Color = Color::Rgb(255, 95, 95);
const TEXT: Color = Color::Rgb(222, 230, 242);
const MUTED: Color = Color::Rgb(112, 130, 158);

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ALGOS: [&str; 7] = [
    "auto", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
];
const HASH_MODES: [&str; 3] = ["identify", "dictionary", "mask"];
const PACKET_MODES: [&str; 2] = ["file", "live"];

fn base_style() -> Style {
    Style::default().fg(TEXT).bg(BG)
}

fn panel_block(title: &str, color: Color) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color))
        .style(Style::default().bg(PANEL))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ))
}

// ── state ──────────────────────────────────────────────────────────────────
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Ports,
    Web,
    Hash,
    Packets,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Dashboard,
        Tab::Ports,
        Tab::Web,
        Tab::Hash,
        Tab::Packets,
    ];

    fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn title(self) -> &'static str {
        match self {
            Tab::Dashboard => " Overview ",
            Tab::Ports => " NetRecon ",
            Tab::Web => " ShadowScan ",
            Tab::Hash => " HashSleuth ",
            Tab::Packets => " PacketEye ",
        }
    }

    fn next(self) -> Tab {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Tab {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

struct PortState {
    target: String,
    ports: String,
    exclude: String,
    field: usize,
    running: bool,
    report: Option<netrecon::ScanReport>,
    error: Option<String>,
    rx: Option<Receiver<Result<netrecon::ScanReport, String>>>,
    scroll: usize,
}

impl Default for PortState {
    fn default() -> Self {
        Self {
            target: "127.0.0.1".into(),
            ports: "1-1024".into(),
            exclude: String::new(),
            field: 0,
            running: false,
            report: None,
            error: None,
            rx: None,
            scroll: 0,
        }
    }
}

struct WebState {
    url: String,
    cookie: String,
    paths: String,
    timeout: String,
    field: usize,
    running: bool,
    report: Option<shadowscan::ScanReport>,
    error: Option<String>,
    rx: Option<Receiver<shadowscan::ScanReport>>,
    scroll: usize,
}

impl Default for WebState {
    fn default() -> Self {
        Self {
            url: "https://example.com".into(),
            cookie: String::new(),
            paths: String::new(),
            timeout: "10".into(),
            field: 0,
            running: false,
            report: None,
            error: None,
            rx: None,
            scroll: 0,
        }
    }
}

struct HashView {
    lines: Vec<String>,
    found: Option<String>,
    color: Color,
}

struct HashState {
    hash: String,
    mode: usize,
    algo: usize,
    wordlist: String,
    mask: String,
    field: usize,
    running: bool,
    view: Option<HashView>,
    error: Option<String>,
    rx: Option<Receiver<Result<HashView, String>>>,
    scroll: usize,
}

impl Default for HashState {
    fn default() -> Self {
        Self {
            hash: String::new(),
            mode: 0,
            algo: 0,
            wordlist: String::new(),
            mask: "?l?l?l?l".into(),
            field: 0,
            running: false,
            view: None,
            error: None,
            rx: None,
            scroll: 0,
        }
    }
}

struct PacketState {
    mode: usize,
    source: String,
    filter: String,
    top: String,
    field: usize,
    running: bool,
    summary: Option<packeteye::Summary>,
    label: String,
    error: Option<String>,
    rx: Option<Receiver<Result<(packeteye::Summary, String), String>>>,
    scroll: usize,
}

impl Default for PacketState {
    fn default() -> Self {
        Self {
            mode: 0,
            source: String::new(),
            filter: String::new(),
            top: "10".into(),
            field: 0,
            running: false,
            summary: None,
            label: String::new(),
            error: None,
            rx: None,
            scroll: 0,
        }
    }
}

struct App {
    tab: Tab,
    port: PortState,
    web: WebState,
    hash: HashState,
    packet: PacketState,
    show_help: bool,
    quit: bool,
    tick: u64,
    status: String,
    status_color: Color,
}

impl Default for App {
    fn default() -> Self {
        Self {
            tab: Tab::Dashboard,
            port: PortState::default(),
            web: WebState::default(),
            hash: HashState::default(),
            packet: PacketState::default(),
            show_help: false,
            quit: false,
            tick: 0,
            status: "Ready. Tab switches tools, Ctrl+C quits.".into(),
            status_color: MUTED,
        }
    }
}

// ── actions ────────────────────────────────────────────────────────────────
impl App {
    fn set_status(&mut self, msg: impl Into<String>, color: Color) {
        self.status = msg.into();
        self.status_color = color;
    }

    fn start_ports(&mut self) {
        if self.port.running {
            return;
        }
        let target = self.port.target.trim().to_string();
        let ports = if self.port.ports.trim().is_empty() {
            "1-1024".to_string()
        } else {
            self.port.ports.trim().to_string()
        };
        let exclude = if self.port.exclude.trim().is_empty() {
            Vec::new()
        } else {
            match netrecon::parse_ports(self.port.exclude.trim()) {
                Ok(p) => p,
                Err(e) => {
                    self.port.error = Some(format!("exclude-ports: {e}"));
                    self.set_status("Invalid exclude list", RED);
                    return;
                }
            }
        };
        if target.is_empty() {
            self.port.error = Some("Target is required".into());
            self.set_status("Target is required", RED);
            return;
        }
        let opts = netrecon::ScanOptions {
            exclude_ports: exclude,
            ..Default::default()
        };
        let ports_for_status = ports.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = netrecon::scan(&target, &ports, &opts);
            let _ = tx.send(res);
        });
        self.port.rx = Some(rx);
        self.port.running = true;
        self.port.error = None;
        self.port.scroll = 0;
        self.set_status(
            format!(
                "NetRecon scanning {} ({})...",
                self.port.target, ports_for_status
            ),
            YELLOW,
        );
    }

    fn start_web(&mut self) {
        if self.web.running {
            return;
        }
        let url = self.web.url.trim().to_string();
        if url.is_empty() {
            self.set_status("URL is required", RED);
            return;
        }
        let mut headers = Vec::new();
        if !self.web.cookie.trim().is_empty() {
            headers.push(("Cookie".to_string(), self.web.cookie.trim().to_string()));
        }
        let mut extra_paths = Vec::new();
        if !self.web.paths.trim().is_empty() {
            match std::fs::read_to_string(self.web.paths.trim()) {
                Ok(t) => extra_paths.extend(t.lines().map(|l| l.to_string())),
                Err(e) => {
                    self.web.error = Some(format!("paths file: {e}"));
                    self.set_status("Cannot read paths file", RED);
                    return;
                }
            }
        }
        let opts = shadowscan::ScanOptions {
            timeout_secs: self.web.timeout.trim().parse().unwrap_or(10).max(1),
            headers,
            extra_paths,
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(shadowscan::scan(&url, &opts));
        });
        self.web.rx = Some(rx);
        self.web.running = true;
        self.web.error = None;
        self.web.scroll = 0;
        self.set_status(format!("ShadowScan probing {}...", self.web.url), YELLOW);
    }

    fn resolve_algo(&self) -> Result<String, String> {
        let selected = ALGOS[self.hash.algo % ALGOS.len()];
        if selected != "auto" {
            return Ok(selected.to_string());
        }
        let hash = self.hash.hash.trim();
        match hashsleuth::default_algo(hash) {
            Some(a) => Ok(a.to_string()),
            None => Err(format!(
                "Cannot auto-detect algorithm for length {}; choose one manually",
                hash.len()
            )),
        }
    }

    fn start_hash(&mut self) {
        if self.hash.running {
            return;
        }
        let hash = self.hash.hash.trim().to_string();
        if hash.is_empty() {
            self.set_status("Hash is required", RED);
            return;
        }
        self.hash.error = None;
        self.hash.scroll = 0;
        match self.hash.mode {
            0 => {
                let matches = hashsleuth::identify(&hash);
                let lines: Vec<String> = matches.iter().map(|m| format!("  • {m}")).collect();
                self.hash.view = Some(HashView {
                    lines,
                    found: None,
                    color: ACCENT,
                });
                self.set_status(
                    format!("Identified {} possible format(s)", matches.len()),
                    ACCENT,
                );
            }
            1 | 2 => {
                let algo = match self.resolve_algo() {
                    Ok(a) => a,
                    Err(e) => {
                        self.hash.error = Some(e.clone());
                        self.set_status(e, RED);
                        return;
                    }
                };
                let mode = self.hash.mode;
                let wordlist = self.hash.wordlist.trim().to_string();
                let mask = self.hash.mask.trim().to_string();
                if mode == 1 && wordlist.is_empty() {
                    self.set_status("Wordlist path is required for dictionary mode", RED);
                    return;
                }
                if mode == 2 && mask.is_empty() {
                    self.set_status("Mask is required for mask mode", RED);
                    return;
                }
                let threads = num_cpus::get().clamp(2, 32);
                let algo_for_status = algo.clone();
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let res = if mode == 1 {
                        hashsleuth::crack_dict(&hash, &wordlist, &algo, threads)
                    } else {
                        hashsleuth::crack_mask(&hash, &mask, &algo, threads)
                    };
                    let out = res.map(|r| {
                        let mut lines = Vec::new();
                        match &r.found {
                            Some(pw) => {
                                lines.push(format!("  [+] FOUND: {pw}"));
                                lines.push(format!(
                                    "  attempts: {}   time: {:.2}s   algo: {}",
                                    r.attempts, r.elapsed_secs, algo
                                ));
                            }
                            None => {
                                lines.push("  [-] not found".to_string());
                                lines.push(format!(
                                    "  attempts: {}   time: {:.2}s   algo: {}",
                                    r.attempts, r.elapsed_secs, algo
                                ));
                            }
                        }
                        HashView {
                            lines,
                            found: r.found.clone(),
                            color: if r.found.is_some() { GREEN } else { YELLOW },
                        }
                    });
                    let _ = tx.send(out);
                });
                self.hash.rx = Some(rx);
                self.hash.running = true;
                self.set_status(
                    format!(
                        "HashSleuth running {} ({algo_for_status})...",
                        HASH_MODES[mode]
                    ),
                    YELLOW,
                );
            }
            _ => {}
        }
    }

    fn start_packet(&mut self) {
        if self.packet.running {
            return;
        }
        let source = self.packet.source.trim().to_string();
        if source.is_empty() {
            self.packet.error = Some("File path or interface is required".into());
            self.set_status("Source is required", RED);
            return;
        }
        let filter = if self.packet.filter.trim().is_empty() {
            None
        } else {
            Some(self.packet.filter.trim().to_string())
        };
        let mode = self.packet.mode;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = if mode == 0 {
                packeteye::analyze_file(&source, filter.as_deref())
                    .map(|s| (s, format!("file {source}")))
            } else {
                packeteye::analyze_live(&source, 500, filter.as_deref())
                    .map(|s| (s, format!("live {source} (500 pkts cap)")))
            };
            let _ = tx.send(res);
        });
        self.packet.rx = Some(rx);
        self.packet.running = true;
        self.packet.error = None;
        self.packet.scroll = 0;
        self.set_status(
            format!("PacketEye analyzing {}...", self.packet.source),
            YELLOW,
        );
    }

    fn run_current(&mut self) {
        match self.tab {
            Tab::Ports => self.start_ports(),
            Tab::Web => self.start_web(),
            Tab::Hash => self.start_hash(),
            Tab::Packets => self.start_packet(),
            Tab::Dashboard => {}
        }
    }

    fn poll_jobs(&mut self) {
        if let Some(rx) = self.port.rx.take() {
            match rx.try_recv() {
                Ok(Ok(report)) => {
                    let open = report.open;
                    self.port.report = Some(report);
                    self.port.running = false;
                    self.set_status(format!("NetRecon finished: {open} open port(s)"), GREEN);
                }
                Ok(Err(e)) => {
                    self.port.error = Some(e.clone());
                    self.port.running = false;
                    self.set_status(format!("NetRecon error: {e}"), RED);
                }
                Err(TryRecvError::Empty) => self.port.rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.port.running = false;
                    self.set_status("NetRecon worker stopped unexpectedly", RED);
                }
            }
        }
        if let Some(rx) = self.web.rx.take() {
            match rx.try_recv() {
                Ok(report) => {
                    let count = report.findings_count;
                    self.web.report = Some(report);
                    self.web.running = false;
                    self.set_status(format!("ShadowScan finished: {count} finding(s)"), GREEN);
                }
                Err(TryRecvError::Empty) => self.web.rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.web.running = false;
                    self.set_status("ShadowScan worker stopped unexpectedly", RED);
                }
            }
        }
        if let Some(rx) = self.hash.rx.take() {
            match rx.try_recv() {
                Ok(Ok(view)) => {
                    let msg = match &view.found {
                        Some(pw) => format!("HashSleuth cracked: {pw}"),
                        None => "HashSleuth finished: not found".to_string(),
                    };
                    let color = if view.found.is_some() { GREEN } else { YELLOW };
                    self.hash.view = Some(view);
                    self.hash.running = false;
                    self.set_status(msg, color);
                }
                Ok(Err(e)) => {
                    self.hash.error = Some(e.clone());
                    self.hash.running = false;
                    self.set_status(format!("HashSleuth error: {e}"), RED);
                }
                Err(TryRecvError::Empty) => self.hash.rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.hash.running = false;
                    self.set_status("HashSleuth worker stopped unexpectedly", RED);
                }
            }
        }
        if let Some(rx) = self.packet.rx.take() {
            match rx.try_recv() {
                Ok(Ok((summary, label))) => {
                    let total = summary.total;
                    self.packet.summary = Some(summary);
                    self.packet.label = label;
                    self.packet.running = false;
                    self.set_status(format!("PacketEye finished: {total} packet(s)"), GREEN);
                }
                Ok(Err(e)) => {
                    self.packet.error = Some(e.clone());
                    self.packet.running = false;
                    self.set_status(format!("PacketEye error: {e}"), RED);
                }
                Err(TryRecvError::Empty) => self.packet.rx = Some(rx),
                Err(TryRecvError::Disconnected) => {
                    self.packet.running = false;
                    self.set_status("PacketEye worker stopped unexpectedly", RED);
                }
            }
        }
    }

    fn cycle_option(&mut self, forward: bool) {
        let delta = if forward { 1 } else { -1 };
        match self.tab {
            Tab::Hash => match self.hash.field {
                1 => {
                    self.hash.mode = (self.hash.mode as isize + delta)
                        .rem_euclid(HASH_MODES.len() as isize)
                        as usize;
                }
                2 => {
                    self.hash.algo =
                        (self.hash.algo as isize + delta).rem_euclid(ALGOS.len() as isize) as usize;
                }
                _ => {}
            },
            Tab::Packets if self.packet.field == 0 => {
                self.packet.mode = (self.packet.mode as isize + delta)
                    .rem_euclid(PACKET_MODES.len() as isize)
                    as usize;
            }
            _ => {}
        }
    }

    fn edit_field(&mut self, f: impl FnOnce(&mut String)) {
        match self.tab {
            Tab::Ports => match self.port.field {
                0 => f(&mut self.port.target),
                1 => f(&mut self.port.ports),
                2 => f(&mut self.port.exclude),
                _ => {}
            },
            Tab::Web => match self.web.field {
                0 => f(&mut self.web.url),
                1 => f(&mut self.web.cookie),
                2 => f(&mut self.web.paths),
                3 => f(&mut self.web.timeout),
                _ => {}
            },
            Tab::Hash => match self.hash.field {
                0 => f(&mut self.hash.hash),
                3 => f(&mut self.hash.wordlist),
                4 => f(&mut self.hash.mask),
                _ => {}
            },
            Tab::Packets => match self.packet.field {
                1 => f(&mut self.packet.source),
                2 => f(&mut self.packet.filter),
                3 => f(&mut self.packet.top),
                _ => {}
            },
            Tab::Dashboard => {}
        }
    }

    fn field_count(&self) -> usize {
        match self.tab {
            Tab::Ports => 3,
            Tab::Web => 4,
            Tab::Hash => 5,
            Tab::Packets => 4,
            Tab::Dashboard => 0,
        }
    }

    fn current_field(&mut self) -> &mut usize {
        match self.tab {
            Tab::Ports => &mut self.port.field,
            Tab::Web => &mut self.web.field,
            Tab::Hash => &mut self.hash.field,
            Tab::Packets => &mut self.packet.field,
            Tab::Dashboard => &mut self.port.field,
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.code == KeyCode::F(1) {
            self.show_help = !self.show_help;
            return;
        }
        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::F(1))
                || (key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('h')))
            {
                self.show_help = false;
            }
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c') | KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('h') => self.show_help = true,
                KeyCode::Char('u') => self.edit_field(|s| s.clear()),
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Tab => {
                self.tab = self.tab.next();
                return;
            }
            KeyCode::BackTab => {
                self.tab = self.tab.prev();
                return;
            }
            KeyCode::Esc => {
                self.tab = Tab::Dashboard;
                return;
            }
            _ => {}
        }
        if self.tab == Tab::Dashboard {
            match key.code {
                KeyCode::Char('1') => self.tab = Tab::Ports,
                KeyCode::Char('2') => self.tab = Tab::Web,
                KeyCode::Char('3') => self.tab = Tab::Hash,
                KeyCode::Char('4') => self.tab = Tab::Packets,
                KeyCode::Char('0') | KeyCode::Char('d') | KeyCode::Char('q') => {
                    self.tab = Tab::Dashboard
                }
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Up => {
                let n = self.field_count();
                let field = self.current_field();
                *field = (*field + n - 1) % n;
            }
            KeyCode::Down => {
                let n = self.field_count();
                let field = self.current_field();
                *field = (*field + 1) % n;
            }
            KeyCode::Left => self.cycle_option(false),
            KeyCode::Right => self.cycle_option(true),
            KeyCode::Enter => self.run_current(),
            KeyCode::Backspace => self.edit_field(|s| {
                s.pop();
            }),
            KeyCode::PageUp => {
                let scroll = match self.tab {
                    Tab::Ports => &mut self.port.scroll,
                    Tab::Web => &mut self.web.scroll,
                    Tab::Hash => &mut self.hash.scroll,
                    Tab::Packets => &mut self.packet.scroll,
                    Tab::Dashboard => return,
                };
                *scroll = scroll.saturating_sub(5);
            }
            KeyCode::PageDown => {
                let scroll = match self.tab {
                    Tab::Ports => &mut self.port.scroll,
                    Tab::Web => &mut self.web.scroll,
                    Tab::Hash => &mut self.hash.scroll,
                    Tab::Packets => &mut self.packet.scroll,
                    Tab::Dashboard => return,
                };
                *scroll = scroll.saturating_add(5);
            }
            KeyCode::Char(c) => self.edit_field(|s| s.push(c)),
            _ => {}
        }
    }
}

// ── drawing ────────────────────────────────────────────────────────────────
fn ui(frame: &mut Frame, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(base_style()), area);

    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(area);

    draw_header(frame, chunks[0]);
    let titles = Tab::ALL.iter().map(|t| t.title());
    let tabs = Tabs::new(titles)
        .select(app.tab.index())
        .style(Style::default().fg(MUTED).bg(BG))
        .highlight_style(
            Style::default()
                .fg(ACCENT)
                .bg(PANEL)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled("│", Style::default().fg(BORDER)));
    frame.render_widget(tabs, chunks[1]);

    match app.tab {
        Tab::Dashboard => draw_dashboard(frame, chunks[2]),
        Tab::Ports => draw_ports(frame, chunks[2], app),
        Tab::Web => draw_web(frame, chunks[2], app),
        Tab::Hash => draw_hash(frame, chunks[2], app),
        Tab::Packets => draw_packets(frame, chunks[2], app),
    }

    draw_footer(frame, chunks[3], app);
    if app.show_help {
        draw_help(frame, area);
    }
}

fn draw_header(frame: &mut Frame, area: Rect) {
    let cols =
        Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area);
    let left = Paragraph::new(Line::from(vec![
        Span::styled(
            "◆ ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "CYBERFORGE",
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  v{VERSION}"), Style::default().fg(MUTED)),
        Span::styled("  ·  offensive toolkit", Style::default().fg(MAGENTA)),
    ]))
    .block(Block::default().style(base_style()));
    frame.render_widget(left, cols[0]);
    let right = Paragraph::new(Line::from(vec![
        Span::styled(
            "TUI ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "offline · std threads · Rust edition 2024",
            Style::default().fg(MUTED),
        ),
    ]))
    .alignment(Alignment::Right)
    .block(Block::default().style(base_style()));
    frame.render_widget(right, cols[1]);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let cols =
        Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area);
    let mut spans = vec![Span::styled(" ● ", Style::default().fg(app.status_color))];
    spans.push(Span::styled(
        app.status.clone(),
        Style::default().fg(app.status_color),
    ));
    frame.render_widget(Paragraph::new(Line::from(spans)), cols[0]);
    let keys = if app.show_help {
        " F1 close help "
    } else {
        " Tab switch · ↑↓ field · ←→ option · Enter run · PgUp/PgDn scroll · F1 help · Ctrl+C quit "
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(keys, Style::default().fg(MUTED))))
            .alignment(Alignment::Right),
        cols[1],
    );
}

fn draw_dashboard(frame: &mut Frame, area: Rect) {
    let chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).split(area);
    let intro = Paragraph::new(Line::from(vec![
        Span::styled(
            "Four focused offensive-security tools. ",
            Style::default().fg(TEXT),
        ),
        Span::styled("One keyboard-driven console.", Style::default().fg(ACCENT)),
    ]))
    .block(Block::default().style(base_style()));
    frame.render_widget(intro, chunks[0]);

    let rows =
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).split(chunks[1]);
    let top =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[0]);
    let bottom =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[1]);

    let cards: [(&str, &str, Color, &str, &str, &str); 4] = [
        (
            "1  NetRecon  ·  port scanner",
            "TCP connect scan with a worker pool.",
            ACCENT,
            "• IPv4 + IPv6 CIDR",
            "• banery, HTTP HEAD probe, fingerprint",
            "• --exclude-ports, JSON report",
        ),
        (
            "2  ShadowScan  ·  web scanner",
            "Headers, TLS and reflection probes.",
            MAGENTA,
            "• security headers + TLS inspection",
            "• reflected XSS / SQLi signatures",
            "• custom headers, cookie, path list",
        ),
        (
            "3  HashSleuth  ·  hash cracker",
            "Identify and crack hashes locally.",
            GREEN,
            "• MD5, SHA-1, SHA-224/256/384/512",
            "• dictionary, brute and mask modes",
            "• parallel workers, no network calls",
        ),
        (
            "4  PacketEye  ·  pcap analyzer",
            "Offline pcap and live interface stats.",
            YELLOW,
            "• IPv4 + IPv6, TCP/UDP/ICMP",
            "• top talkers and ports, BPF filter",
            "• live capture or file analysis",
        ),
    ];
    for (i, (title, desc, color, l1, l2, l3)) in cards.iter().enumerate() {
        let rect = match i {
            0 => top[0],
            1 => top[1],
            2 => bottom[0],
            _ => bottom[1],
        };
        let lines = vec![
            Line::from(Span::styled(
                *desc,
                Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(*l1, Style::default().fg(MUTED))),
            Line::from(Span::styled(*l2, Style::default().fg(MUTED))),
            Line::from(Span::styled(*l3, Style::default().fg(MUTED))),
            Line::from(""),
            Line::from(Span::styled(
                format!("Press [{}] to open", i + 1),
                Style::default().fg(*color).add_modifier(Modifier::BOLD),
            )),
        ];
        let p = Paragraph::new(lines)
            .block(panel_block(title, *color))
            .wrap(Wrap { trim: false });
        frame.render_widget(p, rect);
    }
}

struct FormField<'a> {
    label: &'a str,
    value: String,
    focused: bool,
}

fn draw_form(frame: &mut Frame, area: Rect, title: &str, color: Color, fields: Vec<FormField<'_>>) {
    let mut lines: Vec<Line> = Vec::new();
    for f in fields {
        let label_style = if f.focused {
            Style::default()
                .fg(BG)
                .bg(color)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(color)
        };
        let value_style = if f.focused {
            Style::default()
                .fg(TEXT)
                .bg(Color::Rgb(26, 36, 56))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT)
        };
        let marker = if f.focused { "▸ " } else { "  " };
        let shown = if f.focused {
            format!(
                " {}{} ",
                f.value,
                if f.value.is_empty() { " " } else { "▌" }
            )
        } else {
            format!(" {} ", f.value)
        };
        lines.push(Line::from(vec![
            Span::styled(marker, Style::default().fg(color)),
            Span::styled(format!(" {:<11} ", f.label), label_style),
            Span::styled(shown, value_style),
        ]));
    }
    let p = Paragraph::new(lines)
        .block(panel_block(title, color))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, area);
}

fn draw_results(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    color: Color,
    content: Vec<Line<'static>>,
    scroll: usize,
    spinner: Option<u64>,
) {
    let shown_title = if let Some(tick) = spinner {
        format!(
            "{} {} ",
            SPINNER[(tick as usize / 2) % SPINNER.len()],
            title.trim()
        )
    } else {
        title.trim().to_string()
    };
    let block = panel_block(&shown_title, if spinner.is_some() { YELLOW } else { color });
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines = if content.is_empty() {
        vec![Line::from(Span::styled(
            "Configure the fields above and press Enter to run.",
            Style::default().fg(MUTED),
        ))]
    } else {
        content
    };
    let p = Paragraph::new(lines)
        .style(Style::default().bg(PANEL))
        .scroll((scroll as u16, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, inner);
}

fn draw_ports(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(6), Constraint::Min(0)]).split(area);
    draw_form(
        frame,
        chunks[0],
        "NetRecon · target",
        ACCENT,
        vec![
            FormField {
                label: "Target",
                value: app.port.target.clone(),
                focused: app.port.field == 0,
            },
            FormField {
                label: "Ports",
                value: app.port.ports.clone(),
                focused: app.port.field == 1,
            },
            FormField {
                label: "Exclude",
                value: app.port.exclude.clone(),
                focused: app.port.field == 2,
            },
        ],
    );
    let mut lines = Vec::new();
    if let Some(err) = &app.port.error {
        lines.push(Line::from(Span::styled(
            format!("✖ {err}"),
            Style::default().fg(RED),
        )));
    }
    if let Some(report) = &app.port.report {
        lines.push(Line::from(vec![
            Span::styled(
                format!("probes: {}", report.probes),
                Style::default().fg(MUTED),
            ),
            Span::styled(
                format!("   open: {}", report.open),
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            "────────────────────────────────────────────────────────────────────────────",
            Style::default().fg(BORDER),
        )));
        for f in &report.results {
            let product = f.product.as_deref().unwrap_or("");
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<39}", f.addr.to_string()),
                    Style::default().fg(ACCENT),
                ),
                Span::styled(format!("{:<6}", f.port), Style::default().fg(YELLOW)),
                Span::styled(format!("{:<16}", f.service), Style::default().fg(TEXT)),
                Span::styled(product.to_string(), Style::default().fg(GREEN)),
            ]));
        }
        if report.results.is_empty() {
            lines.push(Line::from(Span::styled(
                "No open ports found.",
                Style::default().fg(MUTED),
            )));
        }
    }
    draw_results(
        frame,
        chunks[1],
        " Results ",
        ACCENT,
        lines,
        app.port.scroll,
        app.port.running.then_some(app.tick),
    );
}

fn draw_web(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(7), Constraint::Min(0)]).split(area);
    draw_form(
        frame,
        chunks[0],
        "ShadowScan · target",
        MAGENTA,
        vec![
            FormField {
                label: "URL",
                value: app.web.url.clone(),
                focused: app.web.field == 0,
            },
            FormField {
                label: "Cookie",
                value: app.web.cookie.clone(),
                focused: app.web.field == 1,
            },
            FormField {
                label: "Paths file",
                value: app.web.paths.clone(),
                focused: app.web.field == 2,
            },
            FormField {
                label: "Timeout (s)",
                value: app.web.timeout.clone(),
                focused: app.web.field == 3,
            },
        ],
    );
    let mut lines = Vec::new();
    if let Some(err) = &app.web.error {
        lines.push(Line::from(Span::styled(
            format!("✖ {err}"),
            Style::default().fg(RED),
        )));
    }
    if let Some(report) = &app.web.report {
        lines.push(Line::from(vec![
            Span::styled("target: ", Style::default().fg(MUTED)),
            Span::styled(report.target.clone(), Style::default().fg(TEXT)),
            Span::styled(
                format!("   findings: {}", report.findings_count),
                Style::default().fg(YELLOW),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            "────────────────────────────────────────────────────────────────────────────",
            Style::default().fg(BORDER),
        )));
        for f in &report.findings {
            let color = match f.severity.as_str() {
                "high" => RED,
                "medium" => YELLOW,
                "low" => GREEN,
                _ => MUTED,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<7}", f.severity.to_uppercase()),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{:<9}", f.category), Style::default().fg(ACCENT)),
                Span::styled(f.message.clone(), Style::default().fg(TEXT)),
            ]));
        }
    }
    draw_results(
        frame,
        chunks[1],
        " Findings ",
        MAGENTA,
        lines,
        app.web.scroll,
        app.web.running.then_some(app.tick),
    );
}

fn draw_hash(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(8), Constraint::Min(0)]).split(area);
    let algo = ALGOS[app.hash.algo % ALGOS.len()];
    let mode = HASH_MODES[app.hash.mode % HASH_MODES.len()];
    draw_form(
        frame,
        chunks[0],
        "HashSleuth · identify / crack",
        GREEN,
        vec![
            FormField {
                label: "Hash",
                value: app.hash.hash.clone(),
                focused: app.hash.field == 0,
            },
            FormField {
                label: "Mode ◂▸",
                value: mode.to_string(),
                focused: app.hash.field == 1,
            },
            FormField {
                label: "Algo ◂▸",
                value: algo.to_string(),
                focused: app.hash.field == 2,
            },
            FormField {
                label: "Wordlist",
                value: app.hash.wordlist.clone(),
                focused: app.hash.field == 3,
            },
            FormField {
                label: "Mask",
                value: app.hash.mask.clone(),
                focused: app.hash.field == 4,
            },
        ],
    );
    let mut lines = Vec::new();
    if let Some(err) = &app.hash.error {
        lines.push(Line::from(Span::styled(
            format!("✖ {err}"),
            Style::default().fg(RED),
        )));
    }
    if let Some(view) = &app.hash.view {
        for l in &view.lines {
            let color = if l.contains("FOUND") {
                GREEN
            } else if l.contains("not found") {
                YELLOW
            } else {
                view.color
            };
            lines.push(Line::from(Span::styled(
                l.clone(),
                Style::default().fg(color),
            )));
        }
    }
    draw_results(
        frame,
        chunks[1],
        " Output ",
        GREEN,
        lines,
        app.hash.scroll,
        app.hash.running.then_some(app.tick),
    );
}

fn draw_packets(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::vertical([Constraint::Length(7), Constraint::Min(0)]).split(area);
    let mode = PACKET_MODES[app.packet.mode % PACKET_MODES.len()];
    let source_label = if app.packet.mode == 0 {
        "Pcap file"
    } else {
        "Interface"
    };
    draw_form(
        frame,
        chunks[0],
        "PacketEye · pcap analyzer",
        YELLOW,
        vec![
            FormField {
                label: "Mode ◂▸",
                value: mode.to_string(),
                focused: app.packet.field == 0,
            },
            FormField {
                label: source_label,
                value: app.packet.source.clone(),
                focused: app.packet.field == 1,
            },
            FormField {
                label: "BPF filter",
                value: app.packet.filter.clone(),
                focused: app.packet.field == 2,
            },
            FormField {
                label: "Top N",
                value: app.packet.top.clone(),
                focused: app.packet.field == 3,
            },
        ],
    );
    let mut lines = Vec::new();
    if let Some(err) = &app.packet.error {
        lines.push(Line::from(Span::styled(
            format!("✖ {err}"),
            Style::default().fg(RED),
        )));
    }
    if let Some(s) = &app.packet.summary {
        let top_n = app.packet.top.trim().parse::<usize>().unwrap_or(10).max(1);
        lines.push(Line::from(vec![
            Span::styled(
                format!("source: {}   ", app.packet.label),
                Style::default().fg(ACCENT),
            ),
            Span::styled(
                format!("packets: {}   bytes: {}", s.total, s.bytes),
                Style::default().fg(TEXT),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("protocols  ", Style::default().fg(MUTED)),
            Span::styled(
                format!(
                    "tcp {}  udp {}  icmp {}  other {}",
                    s.protocols.tcp, s.protocols.udp, s.protocols.icmp, s.protocols.other
                ),
                Style::default().fg(TEXT),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("handshakes  ", Style::default().fg(MUTED)),
            Span::styled(
                format!("syn {}  synack {}", s.tcp_syn, s.tcp_synack),
                Style::default().fg(TEXT),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            "────────────────────────────────────────────────────────────────────────────",
            Style::default().fg(BORDER),
        )));
        lines.push(Line::from(Span::styled(
            "TOP TALKERS",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )));
        for (ip, c) in s.top_talkers(top_n) {
            lines.push(Line::from(vec![
                Span::styled("  ", Style::default()),
                Span::styled(format!("{:<39}", ip.to_string()), Style::default().fg(TEXT)),
                Span::styled(format!("{c}"), Style::default().fg(GREEN)),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "TOP PORTS",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )));
        for (p, c) in s.top_ports(top_n) {
            lines.push(Line::from(vec![
                Span::styled(format!("  {:<6}", p), Style::default().fg(YELLOW)),
                Span::styled(format!("{c}"), Style::default().fg(TEXT)),
            ]));
        }
    }
    draw_results(
        frame,
        chunks[1],
        " Summary ",
        YELLOW,
        lines,
        app.packet.scroll,
        app.packet.running.then_some(app.tick),
    );
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);
    let horiz = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vert[1]);
    horiz[1]
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let rect = centered_rect(76, 76, area);
    frame.render_widget(Clear, rect);
    let lines = vec![
        Line::from(Span::styled(
            "CyberForge TUI",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![Span::styled(
            "Keys",
            Style::default().fg(MAGENTA).add_modifier(Modifier::BOLD),
        )]),
        Line::from("  Tab / Shift+Tab   switch tool tabs"),
        Line::from("  ↑ / ↓             move between form fields"),
        Line::from("  ← / →             change mode / algorithm options"),
        Line::from("  Enter             run the selected tool"),
        Line::from("  Ctrl+U            clear the focused field"),
        Line::from("  PgUp / PgDn       scroll results"),
        Line::from("  F1 / Ctrl+H       toggle this help"),
        Line::from("  Esc               back to Overview"),
        Line::from("  Ctrl+C            quit"),
        Line::from(""),
        Line::from(vec![Span::styled(
            "Tools",
            Style::default().fg(MAGENTA).add_modifier(Modifier::BOLD),
        )]),
        Line::from("  NetRecon    concurrent TCP scan, banners, HTTP probe, IPv4/IPv6 CIDR"),
        Line::from("  ShadowScan  headers, TLS, reflected XSS/SQLi probes, path discovery"),
        Line::from("  HashSleuth  identify, dictionary / mask cracks, SHA-2 family"),
        Line::from("  PacketEye   pcap file or live capture, BPF filter, IPv4/IPv6 stats"),
        Line::from(""),
        Line::from(Span::styled(
            "All jobs run in background threads; the UI stays responsive.",
            Style::default().fg(MUTED),
        )),
        Line::from(Span::styled(
            "Use only on systems you own or are authorised to test.",
            Style::default().fg(YELLOW),
        )),
    ];
    let p = Paragraph::new(lines)
        .block(panel_block(" Help ", ACCENT))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, rect);
}

// ── main loop ──────────────────────────────────────────────────────────────
fn run_app(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    let mut app = App::default();
    loop {
        app.poll_jobs();
        terminal.draw(|f| ui(f, &app))?;
        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key);
            }
        }
        app.tick = app.tick.wrapping_add(1);
        if app.quit {
            return Ok(());
        }
    }
}

fn print_cli_help() {
    println!(
        "CyberForge {VERSION} — terminal UI + Rust API for the offensive-security toolkit\n\
         \n\
         USAGE:\n  cyberforge              open the TUI\n  cyberforge --help       show this help\n  cyberforge --version    show version\n\
         \n\
         TUI KEYS:\n  Tab / Shift+Tab   switch tool tabs\n  ↑ / ↓             move between form fields\n  ← / →             change mode / algorithm options\n  Enter             run the selected tool\n  Ctrl+U            clear the focused field\n  PgUp / PgDn       scroll results\n  F1 / Ctrl+H       help overlay\n  Esc               back to Overview\n  Ctrl+C            quit\n\
         \n\
         TOOLS:\n  NetRecon    port scanner (TCP, banners, HTTP probe, IPv4/IPv6 CIDR)\n  ShadowScan  web scanner (headers, TLS, XSS/SQLi probes, paths)\n  HashSleuth  hash identifier + dictionary/brute/mask cracker (SHA-2 family)\n  PacketEye   pcap analyzer (IPv4/IPv6, BPF filter, live or file)\n\
         \n\
         LIBRARY:\n  use cyberforge::{{netrecon, shadowscan, hashsleuth, packeteye}};\n  // convenience: scan_ports, scan_web, crack_mask, analyze_file"
    );
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "-V" || a == "--version") {
        println!("cyberforge {VERSION}");
        return Ok(());
    }
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        print_cli_help();
        return Ok(());
    }
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let result = run_app(&mut terminal);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}
