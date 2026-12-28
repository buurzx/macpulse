use std::io::{Read, Seek};
use std::{collections::HashMap, fs, path::Path};

use plist::{Date, Value};

use super::proc_net::{command, field, read_command};
use crate::model::{AutostartItem, AutostartKind as Kind};

fn read_plist(reader: impl Read + Seek, path: &Path, kind: Kind) -> Option<AutostartItem> {
    let value = Value::from_reader(reader).ok()?;
    let dict = value.as_dictionary()?;
    let string = |key| dict.get(key)?.as_string().filter(|s| !s.is_empty());
    let label = string("Label")?.into();
    let mut item = AutostartItem {
        kind,
        label,
        ..AutostartItem::default()
    };
    item.plist_path = Some(path.into());
    if let Some(args) = dict.get("ProgramArguments").and_then(Value::as_array) {
        let argument = |arg: &Value| arg.as_string().map(String::from);
        item.arguments = args.iter().map(argument).collect::<Option<_>>()?;
    }
    let arg0 = || item.arguments.first().map(String::as_str);
    item.program = string("Program").or_else(arg0).unwrap_or_default().into();
    item.keep_alive = match dict.get("KeepAlive") {
        Some(Value::Boolean(flag)) => *flag,
        Some(Value::Dictionary(rules)) => !rules.is_empty(),
        _ => false,
    };
    item.run_at_load = dict.get("RunAtLoad").and_then(Value::as_boolean) == Some(true);
    Some(item)
}
pub fn parse_plist(bytes: &[u8], path: &Path, kind: Kind) -> Option<AutostartItem> {
    read_plist(std::io::Cursor::new(bytes), path, kind)
}
pub fn scan_plists(dir: &Path, kind: Kind) -> Vec<AutostartItem> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let item_at = |entry: fs::DirEntry| {
        let path = entry.path();
        (path.extension()? == "plist").then_some(())?;
        let meta = fs::metadata(&path).ok()?;
        meta.is_file().then_some(())?;
        let mut item = read_plist(fs::File::open(&path).ok()?, &path, kind)?;
        if let Ok(time) = meta.modified() {
            item.modified_ym = Date::from(time).to_xml_format().get(..7).map(String::from);
        }
        Some(item)
    };
    entries.filter_map(item_at).collect()
}
pub fn plists() -> Vec<AutostartItem> {
    use Kind::{LaunchAgent, LaunchDaemon};
    let mut items = scan_plists(Path::new("/Library/LaunchDaemons"), LaunchDaemon);
    items.extend(scan_plists(Path::new("/Library/LaunchAgents"), LaunchAgent));
    if let Some(home) = std::env::var_os("HOME") {
        let dir = Path::new(&home).join("Library/LaunchAgents");
        items.extend(scan_plists(&dir, LaunchAgent));
    }
    items
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchStatus {
    pub pid: Option<u32>,
    pub exit_code: i32,
}
fn launch_row(line: &str) -> Option<(String, LaunchStatus)> {
    let mut fields = line.split_whitespace();
    let pid = match fields.next()? {
        "-" => None,
        pid => Some(pid.parse().ok().filter(|pid| *pid != 0)?),
    };
    let exit_code = fields.next()?.parse().ok()?;
    let label = fields.next()?;
    (fields.next().is_none()).then(|| (label.into(), LaunchStatus { pid, exit_code }))
}
pub fn parse_launchctl(bytes: &[u8]) -> HashMap<String, LaunchStatus> {
    let text = String::from_utf8_lossy(bytes);
    text.lines().filter_map(launch_row).collect()
}
pub fn launch_status() -> HashMap<String, LaunchStatus> {
    read_command("launchctl", &["list"], parse_launchctl)
}

pub fn parse_btm(bytes: &[u8]) -> Vec<AutostartItem> {
    let mut items = Vec::new();
    let mut item = AutostartItem::default();
    let mut name = "";
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines().map(str::trim).chain(["#0:"]) {
        if line.starts_with('#') || line.starts_with("UUID:") {
            let mut record = std::mem::take(&mut item);
            if record.kind != Kind::None {
                if record.label.is_empty() {
                    record.label = name.into();
                }
                if !record.label.is_empty() {
                    items.push(record);
                }
            }
            name = "";
        }
        let (key, value) = line.split_once(':').unwrap_or_default();
        let value = value.trim();
        match key {
            "Name" => name = value,
            "Identifier" => item.label = value.into(),
            "Executable Path" => item.program = value.into(),
            "Type" => {
                item.kind = match value.split(" (").next() {
                    Some("agent" | "daemon" | "SMAppService") => Kind::SmAppService,
                    Some("login item" | "legacy login item") => Kind::LoginItem,
                    _ => Kind::None,
                }
            }
            _ => {}
        }
    }
    items
}
pub fn background_items() -> Vec<AutostartItem> {
    read_command("sfltool", &["dumpbtm"], parse_btm)
}

const MONTHS: &str = "jan feb mar apr may jun jul aug sep oct nov dec";
const WEEKDAYS: &str = "sun mon tue wed thu fri sat";
fn cron_field(s: &str, min: u8, max: u8, names: &str) -> bool {
    let named = |s: &str| {
        names
            .split_whitespace()
            .any(|name| s.eq_ignore_ascii_case(name))
    };
    let atom = |s: &str| s.parse::<u8>().is_ok_and(|n| (min..=max).contains(&n)) || named(s);
    s.split(',').all(|part| {
        let base = match part.split_once('/') {
            Some((base, n)) if n.parse::<u8>().is_ok_and(|n| n > 0) => base,
            Some(_) => return false,
            None => part,
        };
        base == "*" || base.split('-').all(atom) && base.matches('-').count() <= 1
    })
}
fn cron_row(line: &str) -> Option<AutostartItem> {
    let line = line.trim();
    let mut rest = line;
    let first = field(&mut rest)?;
    if first.starts_with('@') {
        let aliases = "@reboot @yearly @annually @monthly @weekly @daily @midnight @hourly";
        aliases
            .split_whitespace()
            .any(|s| s == first)
            .then_some(())?;
    } else {
        cron_field(first, 0, 59, "").then_some(())?;
        for (min, max, names) in [(0, 23, ""), (1, 31, ""), (1, 12, MONTHS), (0, 7, WEEKDAYS)] {
            cron_field(field(&mut rest)?, min, max, names).then_some(())?;
        }
    }
    let schedule = line[..line.len() - rest.len()].trim_end().into();
    Some(AutostartItem {
        kind: Kind::Cron,
        label: rest.into(),
        schedule: Some(schedule),
        ..AutostartItem::default()
    })
}
pub fn parse_crontab(bytes: &[u8]) -> Vec<AutostartItem> {
    let text = String::from_utf8_lossy(bytes);
    text.lines().filter_map(cron_row).collect()
}
pub fn cron_jobs() -> Vec<AutostartItem> {
    read_command("crontab", &["-l"], parse_crontab)
}

pub fn parse_signer(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let signer = |key| {
        text.lines()
            .filter_map(|line| line.strip_prefix(key))
            .find(|s| !s.is_empty() && *s != "not set")
    };
    signer("Authority=")
        .or_else(|| signer("TeamIdentifier="))
        .map(String::from)
}
pub(super) fn codesign(binary: &str) -> Option<String> {
    let args = ["-dv", "--verbose=2", binary];
    let output = command("codesign").args(args).output().ok()?;
    output.status.success().then_some(())?;
    parse_signer(&output.stderr).or_else(|| parse_signer(&output.stdout))
}
