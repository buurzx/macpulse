use crate::model::{AuditEntry, InterfaceBadge, ListeningPort};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{collections::HashMap, net::IpAddr, thread};

pub(super) fn basename(binary: &str) -> &str {
    binary.rsplit('/').next().unwrap_or(binary)
}
pub(super) fn apple_system(binary: &str, label: &str) -> bool {
    let system = ["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"];
    system.iter().any(|prefix| binary.starts_with(prefix))
        || (label.starts_with("com.apple.")
            && (!binary.starts_with('/') || binary.starts_with("/usr/bin/")))
}
pub(super) fn field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (word, tail) = rest.split_once(char::is_whitespace)?;
    *rest = tail.trim_start();
    Some(word)
}
fn pid(s: &str) -> Option<u32> {
    s.parse().ok().filter(|n| *n != 0)
}
type PathLookup = fn(u32) -> Option<String>;
fn ps_row(line: &str, resolve: Option<PathLookup>) -> Option<AuditEntry> {
    let mut rest = line.trim();
    let pid = pid(field(&mut rest)?)?;
    let ppid = field(&mut rest)?.parse().ok()?;
    let user = field(&mut rest)?.into();
    let metric = |s| if s == "?" { "0" } else { s };
    let cpu_percent = metric(field(&mut rest)?).parse::<f64>().ok()?;
    let rss_kib: u64 = metric(field(&mut rest)?).parse().ok()?;
    (cpu_percent.is_finite() && cpu_percent >= 0.0 && !rest.is_empty()).then_some(())?;
    let (binary, args) = if let Some(resolve) = resolve {
        (resolve(pid).unwrap_or_default(), rest)
    } else {
        let (comm, args) = headerless_command(rest);
        (comm.into(), args)
    };
    let is_apple_system = apple_system(&binary, basename(&binary));
    Some(AuditEntry {
        pid: Some(pid),
        ppid: Some(ppid),
        user,
        cpu_percent,
        ram_mb: rss_kib as f64 / 1024.0,
        binary,
        args: args.into(),
        is_apple_system,
        ..Default::default()
    })
}
// Headerless input is ambiguous; prefer a repeated argv[0] when available.
fn headerless_command(rest: &str) -> (&str, &str) {
    for (i, _) in rest.match_indices(char::is_whitespace) {
        let comm = rest[..i].trim_end();
        let args = rest[i..].trim_start();
        let boundary = |s: &str| s.is_empty() || s.starts_with(char::is_whitespace);
        let repeats = |s| args.strip_prefix(s).is_some_and(boundary);
        if repeats(comm) || repeats(basename(comm)) {
            return (comm, args);
        }
    }
    let fallback = rest
        .split_once(char::is_whitespace)
        .filter(|_| !rest.contains(".app/"));
    fallback.map_or((rest, ""), |(comm, args)| (comm, args.trim_start()))
}
pub fn parse_ps(bytes: &[u8]) -> Vec<AuditEntry> {
    ps_rows(bytes, None)
}
fn ps_rows(bytes: &[u8], resolve: Option<PathLookup>) -> Vec<AuditEntry> {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .filter_map(|line| ps_row(line, resolve))
        .collect()
}
pub(super) fn read_command<T: Default>(program: &str, args: &[&str], parse: fn(&[u8]) -> T) -> T {
    match command(program).args(args).output() {
        Ok(result) if result.status.success() => parse(&result.stdout),
        _ => T::default(),
    }
}
pub(super) fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env("LC_ALL", "en_US.UTF-8");
    command
}
pub fn processes() -> Vec<AuditEntry> {
    let columns = "pid=,ppid=,user=,%cpu=,rss=,args=";
    read_command("ps", &["-ww", "-axo", columns], |bytes| {
        ps_rows(bytes, Some(executable_path))
    })
}
#[cfg(target_os = "macos")]
fn executable_path(pid: u32) -> Option<String> {
    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, size: u32) -> i32;
    }
    let pid = i32::try_from(pid).ok()?;
    let mut buffer = [0; 4096]; // PROC_PIDPATHINFO_MAXSIZE
    // SAFETY: libproc receives a writable buffer of the advertised size.
    let len = unsafe { proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    (len > 0).then_some(())?;
    Some(String::from_utf8_lossy(buffer.get(..len as usize)?).into_owned())
}
#[cfg(not(target_os = "macos"))]
fn executable_path(_: u32) -> Option<String> {
    None
}
pub type Counters = HashMap<u32, (u64, u64)>;
pub type Rates = HashMap<u32, (f64, f64)>;
pub fn parse_nettop(bytes: &[u8]) -> Counters {
    let text = String::from_utf8_lossy(bytes);
    text.lines().filter_map(nettop_row).collect()
}
fn nettop_row(line: &str) -> Option<(u32, (u64, u64))> {
    let line = line.trim_end();
    let line = line.strip_suffix(',').unwrap_or(line);
    let mut columns = line.rsplitn(3, ',').map(|s| s.trim().trim_matches('"'));
    let tx = columns.next()?.parse().ok()?;
    let rx = columns.next()?.parse().ok()?;
    let (_, number) = columns.next()?.rsplit_once('.')?;
    Some((pid(number)?, (rx, tx)))
}
#[derive(Default)]
pub struct NetTracker(Counters);
impl NetTracker {
    pub fn update(&mut self, current: Counters, dt_secs: f64) -> Rates {
        let valid = dt_secs.is_finite() && dt_secs > 0.0;
        let divisor = if valid {
            dt_secs * 1024.0
        } else {
            f64::INFINITY
        };
        let rate = |new: u64, old| new.saturating_sub(old) as f64 / divisor;
        let mut rates = Rates::with_capacity(current.len());
        for (&pid, &(rx, tx)) in &current {
            let (old_rx, old_tx) = self.0.get(&pid).copied().unwrap_or((rx, tx));
            rates.insert(pid, (rate(rx, old_rx), rate(tx, old_tx)));
        }
        self.0 = current;
        rates
    }
}
pub fn nettop() -> Option<Counters> {
    use std::{io::Read, sync::mpsc};
    let args = ["-P", "-L", "1", "-J", "bytes_in,bytes_out"];
    let mut command = command("nettop");
    command.args(args).stderr(Stdio::null());
    let mut child = command.stdout(Stdio::piped()).spawn().ok()?;
    let (send, receive) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            if stdout.read_to_end(&mut bytes).is_ok() {
                let _ = send.send(bytes);
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().ok().flatten() {
            status.success().then_some(())?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            return Some(parse_nettop(&receive.recv_timeout(remaining).ok()?));
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Reap only the diagnostic child we spawned, never an audited PID.
    if child.kill().is_ok() {
        let _ = child.wait();
    } else {
        let _ = child.try_wait();
    }
    None
}

fn socket(line: &str) -> Option<(u32, ListeningPort)> {
    let mut cols = line.split_whitespace();
    let pid = pid(cols.nth(1)?)?;
    let mut tail = cols.rev();
    (tail.next()? == "(LISTEN)").then_some(())?;
    let (addr, port) = tail.next()?.rsplit_once(':')?;
    (tail.next()? == "TCP").then_some(())?;
    let host = addr.trim_start_matches('[').trim_end_matches(']');
    let external = host == "*" || !ip_addr(host)?.to_canonical().is_loopback();
    let port = port.parse().ok()?;
    Some((
        pid,
        ListeningPort {
            addr: addr.into(),
            port,
            external,
        },
    ))
}
pub fn parse_lsof(bytes: &[u8]) -> HashMap<u32, Vec<ListeningPort>> {
    let mut by_pid = HashMap::<_, Vec<_>>::new();
    for (pid, socket) in String::from_utf8_lossy(bytes).lines().filter_map(socket) {
        let ports = by_pid.entry(pid).or_default();
        if !ports.contains(&socket) {
            ports.push(socket);
        }
    }
    by_pid
}
pub fn listening_ports() -> HashMap<u32, Vec<ListeningPort>> {
    let args = ["-iTCP", "-sTCP:LISTEN", "-n", "-P"];
    read_command("lsof", &args, parse_lsof)
}
fn ip_addr(s: &str) -> Option<IpAddr> {
    s.split('%').next()?.parse().ok()
}

pub fn parse_ifconfig(bytes: &[u8]) -> Vec<InterfaceBadge> {
    let mut interfaces = Vec::new();
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines().peekable();
    while let Some(header) = lines.next() {
        let Some((name, flags)) = header.split_once(": flags=") else {
            continue;
        };
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if name == stem || !matches!(stem, "en" | "utun") {
            continue;
        }
        let mut active = flags.split(['<', ',', '>']).any(|s| s == "UP");
        let (mut addresses, mut peers) = (Vec::new(), Vec::new());
        while let Some(line) = lines.next_if(|line| line.starts_with(char::is_whitespace)) {
            let mut cols = line.split_whitespace();
            match (cols.next(), cols.next()) {
                (Some("status:"), Some(status)) => active = status == "active",
                (Some("inet" | "inet6"), Some(addr)) if ip_addr(addr).is_some() => {
                    addresses.push(addr.into());
                    let peer = |s: &&str| ip_addr(s).is_some();
                    if cols.next() == Some("-->") {
                        peers.extend(cols.next().filter(peer).map(String::from));
                    }
                }
                _ => {}
            }
        }
        if active && (stem == "en" || !addresses.is_empty()) {
            interfaces.push(InterfaceBadge {
                name: name.into(),
                addresses,
                peers,
            });
        }
    }
    interfaces
}
pub fn interfaces() -> Vec<InterfaceBadge> {
    read_command("ifconfig", &[], parse_ifconfig)
}

pub fn wireguard_tunnels(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut tunnels = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let filename = entry.file_name();
        if let Some(name) = filename.to_str().and_then(|s| s.strip_suffix(".sock"))
            && name
                .strip_prefix("utun")
                .is_some_and(|suffix| !suffix.is_empty())
        {
            tunnels.push(name.to_owned());
        }
    }
    tunnels.sort_unstable();
    tunnels.dedup();
    tunnels
}
