use serde::{Deserialize, Serialize};
macro_rules! choices {
    ($($name:ident: $first:ident $(, $variant:ident)+;)*) => {$(
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name { #[default] $first, $($variant),+ }
    )*};
}
choices! {
    Lang: Ru, En;
    ThemeId: Tokyo, Gruvbox, Mono;
    EntryKind: Process, App, Daemon, Orphan;
    TrustStatus: New, Ok, Root, Orphan, Apple, Stopped;
    SourceTag: App, Daemon, Tun, Port, Orphan, Apple, Cron;
    FilterTab: All, Unknown, Ports, Autostart, Orphan;
    AutostartKind: None, LaunchDaemon, LaunchAgent, SmAppService, LoginItem, Cron;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ListeningPort {
    pub addr: String,
    pub port: u16,
    pub external: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceBadge {
    pub name: String,
    pub addresses: Vec<String>,
    pub peers: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartItem {
    pub kind: AutostartKind,
    pub label: String,
    pub program: String,
    pub arguments: Vec<String>,
    pub plist_path: Option<std::path::PathBuf>,
    pub modified_ym: Option<String>,
    pub keep_alive: bool,
    pub run_at_load: bool,
    pub last_exit_code: Option<i32>,
    pub schedule: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub name: String,
    pub kind: EntryKind,
    pub trust: TrustStatus,
    pub sources: Vec<SourceTag>,
    pub is_apple_system: bool,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub user: String,
    pub binary: String,
    pub args: String,
    pub signer: Option<String>,
    pub autostart: Vec<AutostartItem>,
    pub ports: Vec<ListeningPort>,
    pub interfaces: Vec<String>,
    pub cpu_percent: f64,
    pub ram_mb: f64,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemTelemetry {
    pub non_system_cpu_percent: f64,
    pub non_system_ram_mb: f64,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
    pub external_port_count: usize,
    pub hidden_apple_count: usize,
    pub interfaces: Vec<InterfaceBadge>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub entries: Vec<AuditEntry>,
    pub telemetry: SystemTelemetry,
}
impl Snapshot {
    pub fn visible_entries(&self, show_apple_system: bool) -> impl Iterator<Item = &AuditEntry> {
        let visible = move |entry: &&AuditEntry| show_apple_system || !entry.is_apple_system;
        self.entries.iter().filter(visible)
    }
}
