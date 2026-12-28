use super::*;
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_SCRATCH: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "macpulse-quarantine-{}-{nonce}-{seq}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn worker_case(&self, script: &str) {
        let output = Command::new("/usr/bin/ruby")
            .env_clear()
            .env("LC_ALL", "en_US.UTF-8")
            .args(["--disable-gems", "-e", &format!("{WORKER}\n{script}"), "--"])
            .arg(&self.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn quarantine_rejects_directory_replacement_and_symlinks_in_its_path() {
    Scratch::new().worker_case(
        r##"
        dest = File.join(ARGV.first, 'quarantine')
        moved = File.join(ARGV.first, 'moved')
        Dir.mkdir(dest, 0700)
        pin = File.open(dest, Quarantine::DIRECTORY_FLAGS)
        identity = [pin.stat.dev, pin.stat.ino, pin.stat.uid]
        Quarantine.checked_directory(dest, *identity).close
        File.rename(dest, moved)
        File.symlink(moved, dest)
        alias_dir = "#{dest}-ancestor"
        File.symlink(ARGV.first, alias_dir)
        [dest, File.join(alias_dir, 'moved')].each do |path|
          begin
            Quarantine.checked_directory(path, *identity)
          rescue Errno::ELOOP
            next
          end
          abort "followed directory symlink: #{path}"
        end
        File.unlink(dest)
        Dir.mkdir(dest, 0700)
        begin
          Quarantine.checked_directory(dest, *identity)
        rescue RuntimeError => e
          exit if e.message.include?('directory changed')
          raise
        end
        abort 'accepted replacement directory'
    "##,
    );
}

#[test]
fn quarantine_conflicts_preserve_source_and_do_not_publish_false_metadata() {
    Scratch::new().worker_case(
        r#"
        base = ARGV.first
        dest = File.join(base, 'quarantine')
        original = File.join(base, 'source.fixture')
        unrelated = File.join(base, 'unrelated.fixture')
        Dir.mkdir(dest, 0700)
        File.write(original, 'source')
        File.write(unrelated, 'untouched')
        pin = File.open(dest, Quarantine::DIRECTORY_FLAGS)
        from = File.open(base, Quarantine::DIRECTORY_FLAGS)
        file = File.join(dest, 'target.fixture')
        meta = File.join(dest, 'target.meta.json')
        attempt = lambda do
          Quarantine.with_metadata(pin, File.basename(meta), label: 'fixture') do
            Quarantine.move_exclusive(from, File.basename(original), pin, File.basename(file))
          end
          abort 'reported success on a collision'
        rescue Errno::EEXIST
        end

        Dir.mkdir(file)
        attempt.call
        abort 'moved into the conflicting directory' unless Dir.empty?(file)
        abort 'left metadata after directory conflict' if File.exist?(meta)
        Dir.rmdir(file)

        File.symlink(unrelated, file)
        attempt.call
        abort 'replaced the destination link' unless File.readlink(file) == unrelated
        abort 'left metadata after symlink conflict' if File.exist?(meta)
        File.unlink(file)

        File.symlink(unrelated, meta)
        attempt.call
        abort 'wrote through the metadata link' unless File.read(unrelated) == 'untouched'
        abort 'lost the source' unless File.read(original) == 'source' && !File.exist?(file)

        File.unlink(meta)
        Quarantine.with_metadata(pin, File.basename(meta), label: 'fixture') do
          Quarantine.move_exclusive(from, File.basename(original), pin, File.basename(file))
        end
        abort 'did not move the fixture' if File.exist?(original) || File.read(file) != 'source'
        abort 'missing sidecar' unless JSON.parse(File.read(meta))['label'] == 'fixture'
    "#,
    );
}

#[test]
fn complete_user_preview_runs_without_external_parameters() {
    let scratch = Scratch::new();
    let dir = scratch.0.join("Карантин 'quoted'");
    let source = scratch.0.join("Library/LaunchAgents/example.plist");
    let preview = command(&source, &dir, "local.$(false)", false).unwrap();
    // The source parent is intentionally absent. Neither authorization nor launchctl is reached.
    let output = Command::new("/bin/sh")
        .args(["-c", &preview])
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("No such file or directory"),
        "{error}"
    );
    assert!(error.contains("Library/LaunchAgents"), "{error}");
    assert!(dir.is_dir());
}
