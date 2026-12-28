#![cfg(target_os = "macos")]

use std::process::Command;

#[test]
fn session_worker_protocol_and_lifetime() {
    let output = Command::new("/usr/bin/ruby")
        .env_clear()
        .env("LC_ALL", "en_US.UTF-8")
        .args(["--disable-gems", "-e", CASES, "--", WORKER])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const WORKER: &str = concat!(
    include_str!("../src/quarantine_worker.rb"),
    "\n",
    include_str!("../src/session_worker.rb"),
);

const CASES: &str = r#"
require 'tmpdir'
require 'socket'
require 'timeout'
require 'json'

WORKER = ARGV.fetch(0)
def check(condition, message)
  raise message unless condition
end

def cleanup(pid)
  return if Process.waitpid(pid, Process::WNOHANG)
  Process.kill('KILL', pid)
  Process.wait(pid)
rescue Errno::ECHILD, Errno::ESRCH
  nil
end

def session(ttl, peer: Process.pid, dir_mode: 0o700, socket_mode: 0o600)
  Dir.mktmpdir('macpulse-session-', '/tmp') do |dir|
    path = File.join(dir, 'sock')
    UNIXServer.open(path) do |listener|
      File.chmod(dir_mode, dir)
      File.chmod(socket_mode, path)
      uid = Process.uid
      safe = dir_mode == 0o700 && socket_mode == 0o600
      trusted = safe && peer == Process.pid
      pid = Process.spawn('/usr/bin/ruby', '--disable-gems', '-e', WORKER, '--', path, uid.to_s, peer.to_s, ttl.to_s)
      if safe
        socket = Timeout.timeout(3) { listener.accept }
        hello = Timeout.timeout(3) { socket.gets }
        check(hello == (trusted ? "READY\n" : nil), 'incorrect handshake')
        yield socket, uid if trusted
      end
      status = Timeout.timeout(3) { Process.wait2(pid).last }
      check(status.success? == trusted, "unexpected worker status: #{status}")
      check(safe || !IO.select([listener], nil, nil, 0), 'connected to unsafe endpoint')
    ensure
      socket&.close unless socket&.closed?
      cleanup(pid) if pid
    end
  end
end

def reply(socket, request, timeout = 3)
  socket.puts(JSON.generate(request))
  JSON.parse(Timeout.timeout(timeout) { socket.gets })
end

session(60, peer: Process.pid + 1)
session(60, dir_mode: 0o755)
session(60, socket_mode: 0o666)
session(60) do |socket, uid|
  rejected = { 'ok' => false, 'error' => 'Unsupported operation' }
  check(reply(socket, { op: 'exec' }) == rejected, 'unknown operation accepted')
  socket.puts('{not json}')
  check(JSON.parse(Timeout.timeout(3) { socket.gets }) == rejected, 'invalid JSON accepted')
  check(reply(socket, { op: 'kill', pid: 1 })['ok'] == false, 'PID 1 accepted')
  protected = { op: 'quarantine', source: '/System/Library/LaunchDaemons/com.apple.test.plist',
                dir: '/tmp', label: 'com.apple.test', domain: 'gui', device: 0, inode: 0, uid: uid }
  check(reply(socket, protected)['ok'] == false, 'protected plist accepted')
  child = Process.spawn('/bin/sleep', '30')
  begin
    check(reply(socket, { op: 'kill', pid: child })['ok'], 'TERM rejected')
    status = Timeout.timeout(3) { Process.wait2(child).last }
    check(status.termsig == Signal.list['TERM'], 'child did not receive TERM')
  ensure
    cleanup(child)
  end
  socket.write("{\"op\":\"scan\"}\n{\"op\":\"close\"}\n")
  scan = JSON.parse(Timeout.timeout(15) { socket.gets })
  check(scan['ok'] && scan['data'].lines.grep(/^===/) == %W[===LSOF===\n ===UDP===\n ===LAUNCHCTL===\n ===NETTOP===\n], "scan failed: #{scan['error']}")
  close = JSON.parse(Timeout.timeout(3) { socket.gets })
  check(close == { 'ok' => true, 'data' => '' }, 'close failed')
end
session(0.25) { |_socket| }
session(0.25) { |socket| socket.write('{') }
session(60) { |socket| socket.close }
"#;
