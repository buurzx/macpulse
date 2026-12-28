use crate::{
    actions::{escape_applescript_string, escape_posix_single},
    quarantine::WORKER,
};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, DirBuilder, Permissions},
    io::{self, BufRead, BufReader, Error, ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixListener, UnixStream},
        prelude::*,
    },
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const DEFAULT_TTL: Duration = Duration::from_secs(300);
const EXPIRED: &str = "Deep Scan session expired / Сессия сканирования истекла";
// concat! cannot interpolate an existing const; assemble the two literals at compile time.
const SCRIPT: &str = {
    const TAIL: &str = concat!("\n", include_str!("session_worker.rb"));
    const BYTES: [u8; WORKER.len() + TAIL.len()] = {
        let mut bytes = [0; WORKER.len() + TAIL.len()];
        let (head, tail) = bytes.split_at_mut(WORKER.len());
        head.copy_from_slice(WORKER.as_bytes());
        tail.copy_from_slice(TAIL.as_bytes());
        bytes
    };
    // BYTES consists only of complete UTF-8 strings.
    unsafe { std::str::from_utf8_unchecked(&BYTES) }
};

unsafe extern "C" {
    fn geteuid() -> u32;
    fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    fn arc4random() -> u32;
}

pub struct DeepScanSession {
    reader: BufReader<UnixStream>,
    dir: PathBuf,
    expires_at: Instant,
    closed: bool,
    child: Option<Child>,
}

impl DeepScanSession {
    pub fn start(ttl: Duration) -> Result<Self, String> {
        Self::launch(ttl, false).map_err(text)
    }
    pub fn start_local_for_test(ttl: Duration) -> Result<Self, String> {
        Self::launch(ttl, true).map_err(text)
    }

    fn launch(ttl: Duration, local: bool) -> io::Result<Self> {
        let (pid, nonce) = (process::id(), unsafe { arc4random() });
        let dir = env::temp_dir().join(format!("macpulse-ds-{pid}-{nonce:08x}"));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let path = dir.join("sock");
        let mut child = None;
        let handshake = (|| {
            let listener = UnixListener::bind(&path)?;
            fs::set_permissions(&path, Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            let uid = unsafe { geteuid() };
            let socket = path.to_str().ok_or(ErrorKind::InvalidInput)?;
            let seconds = ttl.as_secs_f64();
            let exe = if local {
                "/usr/bin/ruby"
            } else {
                "/usr/bin/osascript"
            };
            let mut command = Command::new(exe);
            if local {
                command.env_clear().env("LC_ALL", "en_US.UTF-8");
                command
                    .args(["--disable-gems", "-e", SCRIPT, "--", socket])
                    .args([uid.to_string(), pid.to_string(), seconds.to_string()]);
            } else {
                let shell = format!(
                    "/usr/bin/env -i LC_ALL=en_US.UTF-8 /usr/bin/ruby --disable-gems -e {} -- {} {uid} {pid} {seconds} </dev/null >/dev/null 2>&1 &",
                    escape_posix_single(SCRIPT),
                    escape_posix_single(socket),
                );
                command.args(["-e", &format!("do shell script {} with administrator privileges without altering line endings", escape_applescript_string(&shell))]);
            }
            let worker = child.insert(command.stdout(Stdio::null()).spawn()?);
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut sock = loop {
                match listener.accept() {
                    Ok((sock, _)) => break sock,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {}
                    Err(err) => return Err(err),
                }
                if let Some(status) = worker.try_wait()?.filter(|s| local || !s.success()) {
                    return Err(Error::other(format!("Session launcher exited: {status}")));
                }
                if Instant::now() >= deadline {
                    return Err(Error::other("Timed out waiting for Deep Scan worker"));
                }
                thread::sleep(Duration::from_millis(10));
            };
            fs::remove_file(&path)?;
            let (mut euid, mut egid) = (0, 0);
            let expected = if local { uid } else { 0 };
            let status = unsafe { getpeereid(sock.as_raw_fd(), &mut euid, &mut egid) };
            if status != 0 || euid != expected {
                return Err(Error::other("Unexpected Deep Scan peer"));
            }
            sock.set_nonblocking(false)?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let now = Instant::now();
            let expires_at = now.checked_add(ttl).ok_or(ErrorKind::InvalidInput)?;
            let mut ready = [0; 6];
            sock.read_exact(&mut ready)?;
            if &ready != b"READY\n" {
                return Err(Error::other("Invalid Deep Scan greeting"));
            }
            Ok((BufReader::new(sock), expires_at))
        })();
        if let Some(mut launcher) = child.take_if(|_| !local || handshake.is_err()) {
            let _ = launcher.kill();
            let _ = launcher.wait();
        }
        let (reader, expires_at) = handshake.inspect_err(|_| {
            let _ = fs::remove_file(path);
            let _ = fs::remove_dir(&dir);
        })?;
        Ok(Self {
            reader,
            dir,
            expires_at,
            closed: false,
            child,
        })
    }

    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }
    pub fn is_expired(&self) -> bool {
        self.closed || self.remaining().is_zero()
    }
    fn active(&self) -> Result<Duration, &'static str> {
        let left = self.remaining();
        (!left.is_zero()).then_some(left).ok_or(EXPIRED)
    }

    fn request(&mut self, request: Value) -> Result<String, String> {
        let timeout = Some(self.active()?);
        let stream = self.reader.get_mut();
        stream.set_write_timeout(timeout).map_err(text)?;
        stream.set_read_timeout(timeout).map_err(text)?;
        let mut line = serde_json::to_vec(&request).map_err(text)?;
        line.push(b'\n');
        stream.write_all(&line).map_err(text)?;
        line.clear();
        self.reader.read_until(b'\n', &mut line).map_err(text)?;
        let mut reply: Value = serde_json::from_slice(&line).map_err(text)?;
        let ok = reply["ok"].as_bool().ok_or("Invalid Deep Scan reply")?;
        let key = if ok { "data" } else { "error" };
        match (ok, reply.get_mut(key).map(Value::take)) {
            (true, Some(Value::String(data))) => Ok(data),
            (false, Some(Value::String(err))) => Err(err),
            _ => Err("Invalid Deep Scan reply".into()),
        }
    }

    pub fn scan(&mut self) -> Result<String, String> {
        self.request(json!({"op": "scan"}))
    }
    pub fn kill_pid(&mut self, pid: u32) -> Result<(), String> {
        self.active()?;
        (pid > 1).then_some(()).ok_or("Invalid PID")?;
        self.request(json!({"op": "kill", "pid": pid})).map(|_| ())
    }

    pub fn quarantine_plist(
        &mut self,
        source: &Path,
        quarantine_dir: &Path,
        label: &str,
        domain: &str,
    ) -> Result<String, String> {
        self.active()?;
        let source = source.to_str().ok_or("Invalid plist path")?;
        let path = quarantine_dir.components().as_path();
        let dir = path.to_str().ok_or("Invalid quarantine path")?;
        if let Err(err) = DirBuilder::new().mode(0o700).create(dir)
            && err.kind() != ErrorKind::AlreadyExists
        {
            return Err(text(err));
        }
        let stat = fs::symlink_metadata(dir).map_err(text)?;
        let safe = stat.is_dir() && stat.mode() & 0o022 == 0 && stat.uid() == unsafe { geteuid() };
        safe.then_some(()).ok_or("Unsafe quarantine directory")?;
        self.request(
            json!({"op": "quarantine", "source": source, "dir": dir, "label": label,
            "domain": domain, "device": stat.dev(), "inode": stat.ino(), "uid": stat.uid()}),
        )
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        let stream = self.reader.get_mut();
        let _ = stream.set_nonblocking(true);
        let _ = stream.write_all(b"{\"op\":\"close\"}\n");
        let _ = stream.shutdown(Shutdown::Both);
        self.closed = true;
        self.expires_at = Instant::now();
        let _ = fs::remove_dir(&self.dir);
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

fn text(err: impl ToString) -> String {
    err.to_string()
}

impl Drop for DeepScanSession {
    fn drop(&mut self) {
        self.close();
    }
}
