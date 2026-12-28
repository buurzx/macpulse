pub mod dict;
pub mod store;

use crate::model::{AuditEntry, AutostartKind, EntryKind, Lang, Snapshot, SourceTag, TrustStatus};
use std::{collections::HashMap, fmt::Write, fs, net::IpAddr, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictTone {
    Info,
    Warn,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub tone: VerdictTone,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanReason {
    MissingBinary,
    MissingApp,
}

fn stem<'a>(name: &'a str, extension: &str) -> Option<&'a str> {
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && ext.eq_ignore_ascii_case(extension)).then_some(stem)
}

enum AppReference<'a> {
    Bundle(&'a str, &'a Path),
    Helper(&'a str),
}

fn app_reference(path: &str) -> Option<AppReference<'_>> {
    // A dotted launchd label ending in ".app" is not itself a bundle path.
    if !path.contains('/') {
        return None;
    }
    let mut start = 0;
    for component in path.split('/') {
        let end = start + component.len();
        if let Some(app) = stem(component, "app") {
            return Some(AppReference::Bundle(app, Path::new(&path[..end])));
        }
        start = end + 1;
    }
    let roots = [
        "/Library/Application Support/",
        "/Library/Frameworks/",
        "/opt/",
    ];
    let helper = roots.into_iter().find_map(|root| path.strip_prefix(root))?;
    (!helper.is_empty()).then_some(AppReference::Helper(helper))
}

fn matches_app(app: &str, token: &str) -> bool {
    // Match whole words: Cisco matches Cisco AnyConnect, but Arc does not match Archive.
    let suffixes = app.match_indices(|c: char| !c.is_alphanumeric());
    std::iter::once(app)
        .chain(suffixes.map(|(i, sep)| &app[i + sep.len()..]))
        .any(|suffix| {
            let Some((head, tail)) = suffix.split_at_checked(token.len()) else {
                return false;
            };
            !tail.starts_with(char::is_alphanumeric)
                && (head.eq_ignore_ascii_case(token)
                    || head
                        .chars()
                        .flat_map(char::to_lowercase)
                        .eq(token.chars().flat_map(char::to_lowercase)))
        })
}

fn installed_app_matches(token: &str, installed_apps: &[String]) -> bool {
    let aliases = dict::aliases(token).unwrap_or_default();
    installed_apps
        .iter()
        .any(|app| matches_app(app, token) || aliases.iter().any(|alias| matches_app(app, alias)))
}

fn is_app_token(token: &str) -> bool {
    const ROLES: &[&str] = &["app", "agent", "daemon", "helper", "service"];
    !token.is_empty() && !ROLES.iter().any(|role| token.eq_ignore_ascii_case(role))
}

fn label_matches_app(label: &str, installed_apps: &[String]) -> bool {
    if label.contains('/') {
        return false;
    }
    const NAMESPACES: &[&str] = &["com", "org", "net", "io"];
    // Ignore common reverse-DNS prefixes, not a product leading the label.
    let tokens = match label.split_once('.') {
        Some((prefix, rest)) if NAMESPACES.iter().any(|ns| prefix.eq_ignore_ascii_case(ns)) => rest,
        _ => label,
    };
    tokens
        .split('.')
        .filter(|token| is_app_token(token))
        .any(|token| installed_app_matches(token, installed_apps))
}

pub fn detect_orphan(
    entry: &AuditEntry,
    path_exists: impl Fn(&Path) -> bool,
    installed_apps: &[String],
) -> Option<OrphanReason> {
    if entry.is_apple_system {
        return None;
    }
    use AutostartKind::{LaunchAgent, LaunchDaemon};
    let mut jobs = entry
        .autostart
        .iter()
        .filter(|item| matches!(item.kind, LaunchDaemon | LaunchAgent));
    if jobs
        .clone()
        .any(|item| !item.program.is_empty() && !path_exists(Path::new(&item.program)))
    {
        return Some(OrphanReason::MissingBinary);
    }
    if entry.pid.is_some() {
        return None;
    }
    jobs.any(|item| {
        let apple_prefix = "com.apple.";
        if item
            .label
            .get(..apple_prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(apple_prefix))
        {
            return false;
        }
        let mut refs = [&item.program, &item.label]
            .into_iter()
            .filter_map(|s| app_reference(s))
            .peekable();
        refs.peek().is_some()
            && !refs.any(|reference| match reference {
                AppReference::Bundle(name, path) => {
                    (path.is_absolute() && path_exists(path))
                        || installed_app_matches(name, installed_apps)
                }
                AppReference::Helper(path) => {
                    // The product can be in a package directory or the executable name.
                    path.split('/')
                        .filter(|s| {
                            !matches!(*s, "opt" | "Cellar" | "bin" | "sbin" | "lib" | "libexec")
                        })
                        .map(|s| stem(s, "framework").unwrap_or(s))
                        .filter(|token| is_app_token(token))
                        .any(|token| installed_app_matches(token, installed_apps))
                }
            })
            && !label_matches_app(&item.label, installed_apps)
    })
    .then_some(OrphanReason::MissingApp)
}

pub fn apply_audit(
    snapshot: &mut Snapshot,
    trusted: &HashMap<String, Option<String>>,
    path_exists: impl Fn(&Path) -> bool,
    installed_apps: &[String],
) {
    for entry in &mut snapshot.entries {
        let trust = if entry.is_apple_system {
            TrustStatus::Apple
        } else if trusted.contains_key(&entry.id)
            || entry
                .autostart
                .iter()
                .any(|item| trusted.contains_key(&item.label))
        {
            TrustStatus::Ok
        } else if detect_orphan(entry, &path_exists, installed_apps).is_some() {
            entry.trust = TrustStatus::Orphan;
            entry.kind = EntryKind::Orphan;
            if !entry.sources.contains(&SourceTag::Orphan) {
                entry.sources.push(SourceTag::Orphan);
            }
            continue;
        } else if entry.trust == TrustStatus::Orphan {
            match (entry.pid, entry.user.as_str()) {
                (None, _) => TrustStatus::Stopped,
                (Some(_), "root") => TrustStatus::Root,
                (Some(_), _) => TrustStatus::New,
            }
        } else {
            entry.trust
        };
        entry.trust = trust;
        if entry.kind == EntryKind::Orphan {
            // Only launchd jobs can be classified as orphans; their base kind is Daemon.
            entry.kind = EntryKind::Daemon;
        }
        entry.sources.retain(|tag| *tag != SourceTag::Orphan);
    }
}

pub fn build_verdict(
    entry: &AuditEntry,
    lang: Lang,
    deep_scan: bool,
    user_note: Option<&str>,
    orphan_reason: Option<OrphanReason>,
) -> Verdict {
    use VerdictTone::{Danger, Info, Warn};
    let tr = |ru, en| match lang {
        Lang::Ru => ru,
        Lang::En => en,
    };
    let mut text = user_note.map_or_else(String::new, |note| note.trim().to_owned());
    let orphan = orphan_reason.filter(|_| !entry.is_apple_system && entry.trust != TrustStatus::Ok);
    let tone = if let Some(reason) = orphan {
        append(
            &mut text,
            match reason {
                OrphanReason::MissingBinary => tr(
                    "Исполняемый файл автозапуска отсутствует. Запись осталась в launchd.",
                    "The autostart executable is missing. Its launchd entry remains.",
                ),
                OrphanReason::MissingApp => tr(
                    "Служба не запущена, а связанное приложение не найдено среди установленных.",
                    "The job is not running and its associated app was not found among installed apps.",
                ),
            },
        );
        if entry.autostart.iter().any(|item| item.keep_alive) {
            append(
                &mut text,
                tr(
                    "Включён KeepAlive: launchd может повторять попытки запуска.",
                    "KeepAlive is enabled: launchd may keep trying to start the job.",
                ),
            );
        }
        Danger
    } else if let Some(port) = entry.ports.iter().find(|port| port.external) {
        append(
            &mut text,
            tr(
                "Порт доступен из локальной сети:",
                "Listening port exposed to the LAN:",
            ),
        );
        let _ = write!(text, " {}:{}.", port.addr, port.port);
        Warn
    } else if !deep_scan
        && entry.pid.is_some()
        && entry.user == "root"
        && (entry.kind == EntryKind::Daemon
            || entry
                .autostart
                .iter()
                .any(|item| item.kind == AutostartKind::LaunchDaemon))
    {
        append(
            &mut text,
            tr(
                "Для просмотра сокетов и трафика службы root нужна глубокая проверка (Deep Scan).",
                "Deep Scan is required to see this root daemon’s sockets and traffic.",
            ),
        );
        Warn
    } else {
        Info
    };

    if let Some(description) = dict::lookup_description(entry, lang) {
        append(&mut text, description);
    }
    if let Some(signer) = entry.signer.as_deref().filter(|s| !s.trim().is_empty()) {
        append(&mut text, tr("Подпись:", "Signed by:"));
        let _ = write!(text, " {signer}.");
    }
    if [
        "/opt/homebrew/",
        "/usr/local/Cellar/",
        "/usr/local/Homebrew/",
    ]
    .iter()
    .any(|prefix| entry.binary.starts_with(prefix))
    {
        append(
            &mut text,
            tr(
                "Путь указывает на Homebrew.",
                "The binary path points to Homebrew.",
            ),
        );
    }
    if let Some(port) = entry.ports.iter().find(|port| {
        let addr = port.addr.trim_matches(['[', ']']);
        !port.external
            && (addr.eq_ignore_ascii_case("localhost")
                || addr
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.to_canonical().is_loopback()))
    }) {
        append(&mut text, tr("Локальный порт:", "Loopback-only port:"));
        let _ = write!(text, " {}:{}.", port.addr, port.port);
    }
    if let Some(tunnel) = entry
        .interfaces
        .iter()
        .find(|name| name.starts_with("utun"))
    {
        append(&mut text, tr("Туннель:", "Tunnel:"));
        let _ = write!(text, " {tunnel}.");
    }
    if text.is_empty() {
        text.push_str(tr(
            "Источник не определён. Проверьте путь к исполняемому файлу и записи автозапуска.",
            "Origin unknown. Check the executable path and autostart entries.",
        ));
    }
    Verdict { tone, text }
}

fn append(text: &mut String, sentence: &str) {
    if !text.is_empty() {
        text.push(' ');
    }
    text.push_str(sentence);
}

pub fn installed_app_names(applications_dir: &Path) -> Vec<String> {
    let Ok(items) = fs::read_dir(applications_dir) else {
        return Vec::new();
    };
    let mut names: Vec<_> = items
        .flatten()
        .filter_map(|item| {
            let name = item.file_name();
            let app = stem(name.to_str()?, "app")?;
            item.path().is_dir().then(|| app.to_lowercase())
        })
        .collect();
    names.sort_unstable();
    names
}
