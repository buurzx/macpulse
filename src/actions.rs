use crate::{
    collect::proc_net::{NetTracker, parse_lsof, parse_nettop},
    model::{
        AuditEntry, AutostartItem, AutostartKind, EntryKind, ListeningPort, Snapshot, SourceTag,
        TrustStatus,
    },
    quarantine,
};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Command,
};

const LOGIN_ITEMS: &str = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
const NO_PATH: &str = "No target path / Нет пути к объекту";
const NO_PID: &str = "No valid process ID / Нет корректного PID";
const NO_AUTOSTART: &str = "No removable autostart item / Нет удаляемого объекта автозапуска";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    StopProcess,
    RemoveAutostart,
    RevealInFinder,
    OpenLoginItems,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    pub kind: ActionKind,
    pub display_cmd: String,
    pub requires_admin: bool,
    pub target_path: Option<PathBuf>,
    /// Base name in the quarantine directory; execution prefixes the current timestamp.
    pub quarantine_dest: Option<PathBuf>,
    pub plist_label: Option<String>,
    pub pid: Option<u32>,
}

impl PlannedAction {
    /// Summarizes the operation for display; execution still checks `display_cmd`.
    pub fn preview_summary(&self) -> String {
        if self.kind == ActionKind::RemoveAutostart
            && let (Some(path), Some(dest), Some(label)) =
                (&self.target_path, &self.quarantine_dest, &self.plist_label)
        {
            let sudo = if self.requires_admin { "sudo " } else { "" };
            let domain = if path.starts_with("/Library/LaunchDaemons/") {
                "system"
            } else {
                "gui"
            };
            let source = escape_posix_single(&path.to_string_lossy());
            let dir = escape_posix_single(&quarantine_dir(dest).to_string_lossy());
            return format!("{sudo}launchctl bootout {domain}/{label}\n{sudo}mv {source} {dir}");
        }
        self.display_cmd.clone()
    }
}

pub fn escape_posix_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn escape_applescript_string(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}

fn path_text(path: &Path) -> Result<&str, String> {
    path.to_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| NO_PATH.into())
}

fn valid_pid(pid: Option<u32>) -> Result<u32, String> {
    pid.filter(|&pid| pid != 0 && i32::try_from(pid).is_ok())
        .ok_or_else(|| NO_PID.into())
}

pub fn plan_action(
    entry: &AuditEntry,
    kind: ActionKind,
    quarantine_dir: &Path,
) -> Result<PlannedAction, String> {
    use ActionKind::*;
    if entry.is_apple_system && matches!(kind, StopProcess | RemoveAutostart) {
        return Err("Apple system items are protected / Системные объекты Apple защищены".into());
    }
    let mut plan = PlannedAction {
        kind,
        display_cmd: String::new(),
        requires_admin: false,
        target_path: None,
        quarantine_dest: None,
        plist_label: None,
        pid: None,
    };
    plan.display_cmd = match kind {
        StopProcess => {
            let pid = valid_pid(entry.pid)?;
            plan.pid = Some(pid);
            plan.requires_admin = entry.user == "root";
            let sudo = if plan.requires_admin { "sudo " } else { "" };
            format!("{sudo}kill -TERM {pid}")
        }
        RemoveAutostart => {
            if let Some((item, path)) = entry.autostart.iter().find_map(|item| {
                matches!(
                    item.kind,
                    AutostartKind::LaunchDaemon | AutostartKind::LaunchAgent
                )
                .then_some(item.plist_path.as_deref())
                .flatten()
                .map(|path| (item, path))
            }) {
                let name = path.file_name().ok_or(NO_PATH)?;
                plan.requires_admin = path.starts_with("/Library/");
                plan.target_path = Some(path.into());
                plan.quarantine_dest = Some(quarantine_dir.join(name));
                plan.plist_label = Some(item.label.clone());
                quarantine_script(&plan)?
            } else if entry.autostart.iter().any(|item| {
                matches!(
                    item.kind,
                    AutostartKind::SmAppService | AutostartKind::LoginItem
                )
            }) {
                plan.kind = OpenLoginItems;
                format!("open {LOGIN_ITEMS}")
            } else {
                return Err(NO_AUTOSTART.into());
            }
        }
        RevealInFinder => {
            let path = if entry.binary.is_empty() {
                entry
                    .autostart
                    .iter()
                    .find_map(|item| item.plist_path.as_deref())
                    .ok_or(NO_PATH)?
            } else {
                Path::new(&entry.binary)
            };
            let text = path_text(path)?;
            let path = if text.starts_with('-') {
                Path::new(".").join(path)
            } else {
                path.into()
            };
            let cmd = format!("open -R {}", escape_posix_single(path_text(&path)?));
            plan.target_path = Some(path);
            cmd
        }
        OpenLoginItems => format!("open {LOGIN_ITEMS}"),
    };
    Ok(plan)
}

fn quarantine_dir(dest: &Path) -> &Path {
    dest.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn quarantine_script(plan: &PlannedAction) -> Result<String, String> {
    let path = plan.target_path.as_deref().ok_or(NO_PATH)?;
    let dest = plan.quarantine_dest.as_deref().ok_or(NO_PATH)?;
    let label = plan.plist_label.as_deref().ok_or(NO_AUTOSTART)?;
    quarantine::command(path, quarantine_dir(dest), label, plan.requires_admin)
}

fn command_output(command: &mut Command) -> Result<String, String> {
    let output = command.output().map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "Command failed / Ошибка команды ({}): {}",
            output.status,
            stderr.trim()
        ))
    }
}

fn elevated(script: &str) -> Result<String, String> {
    let script = escape_applescript_string(script);
    let source = format!(
        "do shell script {script} with administrator privileges without altering line endings"
    );
    command_output(Command::new("/usr/bin/osascript").args(["-e", &source]))
}

/// The UI must confirm destructive actions before calling this function.
pub fn execute_action(plan: &PlannedAction) -> Result<String, String> {
    match plan.kind {
        ActionKind::StopProcess => {
            let pid = valid_pid(plan.pid)?.to_string();
            if plan.requires_admin {
                elevated(&format!("/bin/kill -TERM {pid}"))
            } else {
                command_output(Command::new("/bin/kill").args(["-TERM", &pid]))
            }
        }
        ActionKind::RemoveAutostart => {
            if quarantine_script(plan)? != plan.display_cmd {
                return Err(
                    "The quarantine preview changed / Предварительная команда карантина изменилась"
                        .into(),
                );
            }
            command_output(Command::new("/bin/sh").args(["-c", &plan.display_cmd]))
        }
        ActionKind::RevealInFinder => {
            let path = plan.target_path.as_deref().ok_or(NO_PATH)?;
            command_output(Command::new("/usr/bin/open").arg("-R").arg(path))
        }
        ActionKind::OpenLoginItems => {
            command_output(Command::new("/usr/bin/open").arg(LOGIN_ITEMS))
        }
    }
}

/// The UI must confirm destructive actions before calling this function.
pub fn execute_action_with_session(
    plan: &PlannedAction,
    session: &mut crate::session::DeepScanSession,
) -> Result<String, String> {
    if !plan.requires_admin {
        return execute_action(plan);
    }
    match plan.kind {
        ActionKind::StopProcess => {
            let pid = valid_pid(plan.pid)?;
            session.kill_pid(pid).map(|()| String::new())
        }
        ActionKind::RemoveAutostart => {
            if quarantine_script(plan)? != plan.display_cmd {
                return Err(
                    "The quarantine preview changed / Предварительная команда карантина изменилась"
                        .into(),
                );
            }
            let source = plan.target_path.as_deref().ok_or(NO_PATH)?;
            let dest = plan.quarantine_dest.as_deref().ok_or(NO_PATH)?;
            let label = plan.plist_label.as_deref().ok_or(NO_AUTOSTART)?;
            let dir = quarantine_dir(dest);
            let domain = if source.starts_with("/Library/LaunchDaemons/") {
                "system"
            } else {
                "gui"
            };
            session.quarantine_plist(source, dir, label, domain)
        }
        _ => execute_action(plan),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeepScanData {
    pub ports_by_pid: HashMap<u32, Vec<ListeningPort>>,
    pub bytes_by_pid: HashMap<u32, (u64, u64)>,
    pub system_jobs: HashMap<String, SystemJob>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SystemJob {
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
}

fn udp_socket(line: &str) -> Option<(u32, ListeningPort)> {
    let mut cols = line.split_whitespace();
    let pid = cols.nth(1)?.parse::<u32>().ok().filter(|&pid| pid != 0)?;
    let mut tail = cols.rev();
    let endpoints = tail.next()?;
    (tail.next()? == "UDP").then_some(())?;
    let local = endpoints.split("->").next()?;
    let (addr, port) = local.rsplit_once(':')?;
    let host = addr.trim_start_matches('[').trim_end_matches(']');
    let external = host == "*"
        || !host
            .split('%')
            .next()?
            .parse::<IpAddr>()
            .ok()?
            .to_canonical()
            .is_loopback();
    Some((
        pid,
        ListeningPort {
            addr: addr.into(),
            port: port.parse().ok()?,
            external,
        },
    ))
}

fn parse_system_jobs(section: &str) -> impl Iterator<Item = (String, SystemJob)> + '_ {
    section
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "services = {")
        .skip(1)
        .take_while(|line| *line != "}")
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?;
            let exit = fields.next()?;
            let label = fields.next()?;
            // launchctl print uses PID 0 for stopped jobs and status flags such as (pe).
            let pid = if pid == "-" {
                None
            } else {
                Some(pid.parse::<u32>().ok()?).filter(|&pid| pid != 0)
            };
            let exit_code = if exit == "-" || exit.starts_with('(') && exit.ends_with(')') {
                None
            } else {
                Some(exit.parse().ok()?)
            };
            fields
                .next()
                .is_none()
                .then(|| (label.into(), SystemJob { pid, exit_code }))
        })
}

fn insert_port(ports: &mut Vec<ListeningPort>, port: &ListeningPort) {
    if !ports.contains(port) {
        ports.push(port.clone());
    }
}

pub fn parse_deep_scan_output(stdout: &str) -> DeepScanData {
    let mut data = DeepScanData::default();
    let mut marker = "";
    let mut start = 0;
    let mut offset = 0;
    for line in stdout.split_inclusive('\n').chain(std::iter::once("")) {
        let trimmed = line.trim_end();
        if line.is_empty() || (trimmed.starts_with("===") && trimmed.ends_with("===")) {
            let section = &stdout[start..offset];
            match marker {
                "===LSOF===" => {
                    for (pid, ports) in parse_lsof(section.as_bytes()) {
                        let merged = data.ports_by_pid.entry(pid).or_default();
                        if merged.is_empty() {
                            *merged = ports;
                        } else {
                            for port in ports {
                                insert_port(merged, &port);
                            }
                        }
                    }
                }
                "===UDP===" => {
                    for (pid, port) in section.lines().filter_map(udp_socket) {
                        insert_port(data.ports_by_pid.entry(pid).or_default(), &port);
                    }
                }
                "===NETTOP===" => data.bytes_by_pid.extend(parse_nettop(section.as_bytes())),
                "===LAUNCHCTL===" => data.system_jobs.extend(parse_system_jobs(section)),
                _ => {}
            }
            marker = trimmed;
            start = offset + line.len();
        }
        offset += line.len();
    }
    data
}

pub fn apply_deep_scan(
    snapshot: &mut Snapshot,
    data: &DeepScanData,
    net_tracker: &mut NetTracker,
    dt_secs: f64,
) {
    let counters = snapshot
        .entries
        .iter()
        .filter(|entry| entry.user == "root")
        .filter_map(|entry| {
            let pid = entry.pid?;
            Some((pid, *data.bytes_by_pid.get(&pid)?))
        });
    let rates = net_tracker.update(counters.collect(), dt_secs);
    let mut system_by_pid = HashMap::<u32, (&str, &SystemJob)>::new();
    for (label, job) in &data.system_jobs {
        if let Some(pid) = job.pid {
            let item = system_by_pid.entry(pid).or_insert((label, job));
            if label.as_str() < item.0 {
                *item = (label, job);
            }
        }
    }
    for entry in &mut snapshot.entries {
        for item in entry
            .autostart
            .iter_mut()
            .filter(|item| item.kind == AutostartKind::LaunchDaemon)
        {
            if let Some(exit) = data
                .system_jobs
                .get(&item.label)
                .and_then(|job| job.exit_code)
            {
                item.last_exit_code = Some(exit);
            }
        }
        if entry.user != "root" {
            continue;
        }
        let Some(pid) = entry.pid else { continue };
        if let Some(&(label, job)) = system_by_pid.get(&pid)
            && entry.autostart.iter().all(|item| item.label != label)
        {
            entry.autostart.push(AutostartItem {
                kind: AutostartKind::LaunchDaemon,
                label: label.into(),
                last_exit_code: job.exit_code,
                ..Default::default()
            });
            if entry.kind == EntryKind::Process {
                entry.kind = EntryKind::Daemon;
            }
            if !entry.sources.contains(&SourceTag::Daemon) {
                entry.sources.push(SourceTag::Daemon);
            }
            if label.starts_with("com.apple.")
                && (!entry.binary.starts_with('/') || entry.binary.starts_with("/usr/bin/"))
                && !entry.is_apple_system
            {
                entry.is_apple_system = true;
                entry.trust = TrustStatus::Apple;
                if !entry.sources.contains(&SourceTag::Apple) {
                    entry.sources.push(SourceTag::Apple);
                }
                snapshot.telemetry.hidden_apple_count += 1;
                snapshot.telemetry.non_system_cpu_percent -= entry.cpu_percent;
                snapshot.telemetry.non_system_ram_mb -= entry.ram_mb;
            }
        }
        if let Some(&rate) = rates.get(&pid) {
            (entry.rx_kbps, entry.tx_kbps) = rate;
        }
        if let Some(ports) = data.ports_by_pid.get(&pid) {
            for port in ports {
                insert_port(&mut entry.ports, port);
            }
            if !entry.ports.is_empty() && !entry.sources.contains(&SourceTag::Port) {
                entry.sources.push(SourceTag::Port);
            }
        }
    }
    snapshot.telemetry.external_port_count = snapshot
        .entries
        .iter()
        .flat_map(|entry| &entry.ports)
        .filter(|port| port.external)
        .count();
}

const DEEP_SCAN_SCRIPT: &str = r#"
export LC_ALL=C
scan() {
    printf '===%s===\n' "$1"
    shift
    /usr/bin/perl -MPOSIX=WNOHANG -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep -e '
        my $limit = shift @ARGV;
        my $child = fork();
        exit 1 unless defined $child;
        if (!$child) { exec @ARGV or exit 1; }
        my $deadline = clock_gettime(CLOCK_MONOTONIC) + $limit;
        while (waitpid($child, WNOHANG) == 0) {
            if (clock_gettime(CLOCK_MONOTONIC) >= $deadline) {
                kill "KILL", $child;
                waitpid($child, 0);
                last;
            }
            sleep 0.05;
        }
    ' "$@" 2>/dev/null
    printf '\n'
}
scan LSOF 3 /usr/sbin/lsof -iTCP -sTCP:LISTEN -n -P
scan UDP 3 /usr/sbin/lsof -iUDP -n -P
scan LAUNCHCTL 3 /bin/launchctl print system
scan NETTOP 3 /usr/bin/nettop -P -L 1 -J bytes_in,bytes_out
"#;

pub fn run_deep_scan() -> Result<DeepScanData, String> {
    elevated(DEEP_SCAN_SCRIPT).map(|stdout| parse_deep_scan_output(&stdout))
}

pub fn run_deep_scan_session(
    session: &mut crate::session::DeepScanSession,
) -> Result<DeepScanData, String> {
    session.scan().map(|stdout| parse_deep_scan_output(&stdout))
}
