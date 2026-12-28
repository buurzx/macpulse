pub mod launchd;
pub mod proc_net;
use crate::model::{
    AuditEntry, AutostartItem, AutostartKind as Kind, EntryKind, InterfaceBadge, ListeningPort,
    Snapshot, SourceTag, SystemTelemetry, TrustStatus,
};
use launchd::LaunchStatus;
use proc_net::{NetTracker, Rates, apple_system, basename};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

#[derive(Default)]
pub struct Collector {
    net: NetTracker,
    last_tick: Option<Instant>,
    signers: HashMap<String, String>,
}
impl Collector {
    pub fn collect(&mut self) -> Snapshot {
        let rates = proc_net::nettop().map_or_else(Rates::new, |counters| {
            let now = Instant::now();
            let then = self.last_tick.replace(now).unwrap_or(now);
            let dt = (now - then).as_secs_f64();
            self.net.update(counters, dt)
        });
        let mut items = launchd::plists();
        items.extend(launchd::background_items());
        items.extend(launchd::cron_jobs());
        let status = launchd::launch_status();
        let ps = proc_net::processes();
        let sockets = proc_net::listening_ports();
        let interfaces = proc_net::interfaces();
        let mut snapshot = merge_snapshot(ps, sockets, interfaces, items, &status, &rates);
        let signable = |row: &&mut AuditEntry| row.binary.starts_with('/');
        for entry in snapshot.entries.iter_mut().filter(signable) {
            let binary = &entry.binary;
            if !self.signers.contains_key(binary) {
                let signer = launchd::codesign(binary).unwrap_or_default();
                self.signers.insert(binary.clone(), signer);
            }
            entry.signer = self.signers.get(binary).filter(|s| !s.is_empty()).cloned();
        }
        snapshot
    }
}

// When launchctl omits a job, require one exact invocation.
fn find_pid(rows: &BTreeMap<u32, AuditEntry>, item: &AutostartItem) -> Option<u32> {
    let bin = &item.program;
    (!bin.is_empty()).then_some(())?;
    let args = item.arguments.get(1..).unwrap_or_default().join(" ");
    let argv0 = item.arguments.first().unwrap_or(bin);
    let names = [argv0.as_str(), bin, basename(bin)];
    let matches = |tail: &str| {
        tail.strip_prefix(' ') == Some(args.as_str()) || tail.is_empty() && args.is_empty()
    };
    let mut candidates = rows.values().filter(|row| {
        let mut tails = names.iter().filter_map(|name| row.args.strip_prefix(name));
        row.ppid.is_some() && row.binary == *bin && tails.any(matches)
    });
    let first = candidates.next()?.pid?;
    candidates.next().is_none().then_some(first)
}
fn identity(item: &AutostartItem) -> (Kind, &str, &Option<std::path::PathBuf>, &Option<String>) {
    (item.kind, &item.label, &item.plist_path, &item.schedule)
}
pub fn merge_snapshot(
    processes: Vec<AuditEntry>,
    mut ports: HashMap<u32, Vec<ListeningPort>>,
    interfaces: Vec<InterfaceBadge>,
    mut items: Vec<AutostartItem>,
    status: &HashMap<String, LaunchStatus>,
    rates: &Rates,
) -> Snapshot {
    let mut running = BTreeMap::new();
    for row in processes {
        if let Some(pid) = row.pid {
            running.entry(pid).or_insert(row);
        }
    }
    items.sort_by(|a, b| identity(a).cmp(&identity(b)));
    items.dedup_by(|a, b| identity(a) == identity(b));
    let mut stopped = Vec::new();
    for mut item in items {
        let pid = if item.kind == Kind::Cron {
            None
        } else if let Some(live) = status.get(&item.label) {
            item.last_exit_code = Some(live.exit_code);
            live.pid
        } else {
            find_pid(&running, &item)
        };
        if let Some(pid) = pid {
            let row = running.entry(pid).or_default();
            if row.pid.is_none() {
                row.pid = Some(pid);
                row.binary.clone_from(&item.program);
            }
            row.autostart.push(item);
        } else {
            let detail = item.schedule.as_deref().unwrap_or_default();
            let id = match &item.plist_path {
                Some(path) => format!("{:?}:{}", item.kind, path.display()),
                None => format!("{:?}:{}:{detail}", item.kind, item.label),
            };
            stopped.push(AuditEntry {
                id,
                binary: item.program.clone(),
                autostart: vec![item],
                ..Default::default()
            });
        }
    }
    for (label, live) in status {
        if let Some(row) = live.pid.and_then(|pid| running.get_mut(&pid)) {
            row.is_apple_system |= apple_system(&row.binary, label);
        }
    }
    let mut telemetry = SystemTelemetry::default();
    let sum = |(rx, tx), &(r, t): &(f64, f64)| (rx + r, tx + t);
    (telemetry.rx_kbps, telemetry.tx_kbps) = rates.values().fold((0., 0.), sum);
    let mut entries: Vec<_> = running.into_values().chain(stopped).collect();
    for row in &mut entries {
        if let Some(pid) = row.pid {
            row.id = format!("pid:{pid}");
            row.ports = ports.remove(&pid).unwrap_or_default();
            (row.rx_kbps, row.tx_kbps) = rates.get(&pid).copied().unwrap_or_default();
        }
        classify(row, &interfaces);
        if row.is_apple_system {
            telemetry.hidden_apple_count += 1;
        } else {
            telemetry.non_system_cpu_percent += row.cpu_percent;
            telemetry.non_system_ram_mb += row.ram_mb;
        }
        telemetry.external_port_count += row.ports.iter().filter(|port| port.external).count();
    }
    telemetry.interfaces = interfaces;
    Snapshot { entries, telemetry }
}
fn classify(row: &mut AuditEntry, interfaces: &[InterfaceBadge]) {
    let label = row.autostart.first().map_or("", |item| item.label.as_str());
    let candidates = [basename(&row.binary), label];
    let name = candidates.into_iter().find(|s| !s.is_empty());
    row.name = name
        .or_else(|| row.args.split_whitespace().next())
        .unwrap_or_default()
        .into();
    let is_apple = |item: &AutostartItem| apple_system(&row.binary, &item.label);
    row.is_apple_system |= row.autostart.iter().any(is_apple);
    let app = row.binary.contains(".app/");
    use Kind::{LaunchAgent, LaunchDaemon, SmAppService};
    let root_daemon = row.ppid == Some(1) && row.user == "root" && !app;
    let registered = |kind| matches!(kind, LaunchDaemon | LaunchAgent | SmAppService);
    let daemon = root_daemon || row.autostart.iter().any(|item| registered(item.kind));
    row.kind = match (daemon, app) {
        (true, _) => EntryKind::Daemon,
        (_, true) => EntryKind::App,
        _ => EntryKind::Process,
    };
    row.trust = match (row.is_apple_system, row.pid, daemon && row.user == "root") {
        (true, _, _) => TrustStatus::Apple,
        (_, None, _) => TrustStatus::Stopped,
        (_, _, true) => TrustStatus::Root,
        _ => TrustStatus::New,
    };
    if row.pid.is_some() {
        let separate = |c: char| c.is_whitespace() || matches!(c, '=' | '\'' | '"');
        let launch_args = row.autostart.iter().flat_map(|item| &item.arguments);
        let args = row.args.split(separate);
        let args = args.chain(launch_args.map(String::as_str));
        for badge in interfaces {
            let tunnel = badge.name.starts_with("utun");
            if tunnel && args.clone().any(|arg| arg == badge.name) {
                row.interfaces.push(badge.name.clone());
            }
        }
    }
    let cron = row.autostart.iter().any(|item| item.kind == Kind::Cron);
    let tags = [
        (app, SourceTag::App),
        (daemon, SourceTag::Daemon),
        (!row.interfaces.is_empty(), SourceTag::Tun),
        (!row.ports.is_empty(), SourceTag::Port),
        (row.is_apple_system, SourceTag::Apple),
        (cron, SourceTag::Cron),
    ];
    let included = |(include, tag): (bool, _)| include.then_some(tag);
    row.sources.extend(tags.into_iter().filter_map(included));
}
