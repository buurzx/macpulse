#![cfg(target_os = "macos")]

use macpulse::session::{DEFAULT_TTL, DeepScanSession};
use std::{
    collections::HashSet,
    env, fs,
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{self, Command},
    thread,
    time::Duration,
};

fn session_dirs() -> HashSet<PathBuf> {
    let prefix = format!("macpulse-ds-{}-", process::id());
    fs::read_dir(env::temp_dir())
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
        .collect()
}

#[test]
fn lifecycle_protections_and_expiry() {
    let before = session_dirs();
    let new_dir = || session_dirs().difference(&before).next().unwrap().clone();
    let mut session = thread::spawn(|| DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap())
        .join()
        .unwrap();
    let dir = new_dir();
    assert!(!session.is_expired());
    assert!(session.remaining() > Duration::from_secs(250));
    let mode = fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(!dir.join("sock").exists());

    assert!(session.kill_pid(1).is_err());
    let quarantine = dir.join("quarantine");
    let protected = Path::new("/System/Library/LaunchDaemons/com.apple.test.plist");
    let result = session.quarantine_plist(protected, &quarantine, "com.apple.test", "gui");
    fs::remove_dir(&quarantine).unwrap();
    assert!(
        result
            .unwrap_err()
            .contains("Invalid or protected launchd plist")
    );

    let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let killed = session.kill_pid(child.id());
    let status = (0..100).find_map(|_| {
        thread::sleep(Duration::from_millis(10));
        child.try_wait().unwrap()
    });
    if status.is_none() {
        let _ = child.kill();
        child.wait().unwrap();
    }
    killed.unwrap();
    assert_eq!(status.and_then(|status| status.signal()), Some(15));
    assert!(session.scan().unwrap().starts_with("===LSOF===\n"));
    session.close();
    assert!(session.is_expired());
    assert!(!dir.exists());

    let mut expiring = DeepScanSession::start_local_for_test(Duration::from_millis(250)).unwrap();
    let dir = new_dir();
    thread::sleep(Duration::from_millis(400));
    assert!(expiring.is_expired());
    let expired = "Deep Scan session expired / Сессия сканирования истекла";
    assert_eq!(expiring.scan().unwrap_err(), expired);
    assert_eq!(expiring.kill_pid(1).unwrap_err(), expired);
    let result = expiring.quarantine_plist(protected, &quarantine, "com.apple.test", "gui");
    assert_eq!(result.unwrap_err(), expired);
    drop(expiring);
    assert!(!dir.exists());
}
