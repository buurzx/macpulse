require 'socket'
require 'timeout'
require 'json'
require 'fiddle/import'

module SessionPeer
  extend Fiddle::Importer
  dlload Fiddle::Handle::DEFAULT
  extern 'int getpeereid(int, void *, void *)'
  extern 'int getsockopt(int, int, int, void *, void *)'

  def self.matches?(socket, uid, pid)
    user, group, peer = Array.new(3) { [0].pack('I') }
    size = [peer.bytesize].pack('I')
    fd = socket.fileno
    getpeereid(fd, user, group).zero? && user.unpack1('I') == uid &&
      getsockopt(fd, 0, 2, peer, size).zero? && # SOL_LOCAL, LOCAL_PEERPID
      size.unpack1('I') == peer.bytesize && peer.unpack1('i') == pid
  end
end

class SessionWorker
  class Expired < Exception; end
  class CommandTimeout < StandardError; end
  UNSUPPORTED = 'Unsupported operation'
  MAX_REQUEST = 65_536
  SCAN = {
    'LSOF' => %w[/usr/sbin/lsof -iTCP -sTCP:LISTEN -n -P],
    'UDP' => %w[/usr/sbin/lsof -iUDP -n -P],
    'LAUNCHCTL' => %w[/bin/launchctl print system],
    'NETTOP' => %w[/usr/bin/nettop -P -L 1 -J bytes_in,bytes_out]
  }.freeze

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def serve(path, uid, pid, ttl)
    dir, entry = [File.dirname(path), path].map { |name| File.lstat(name) }
    unless dir.directory? && entry.socket? && [dir, entry].all? { |s| s.uid == uid && (s.mode & 0o077).zero? }
      abort 'Unsafe session socket'
    end
    UNIXSocket.open(path) do |socket|
      abort 'Unexpected session peer' unless SessionPeer.matches?(socket, uid, pid)
      @socket, @uid, @deadline = socket, uid, now + ttl
      socket.sync = true
      socket.write("READY\n")
      loop do
        remaining = @deadline - now
        break unless remaining.positive? && IO.select([socket], nil, nil, remaining)
        line = within_deadline { socket.gets(MAX_REQUEST + 1) }
        break unless line
        op, request = decode(line)
        reply = respond(op, request)
        within_deadline { socket.puts(JSON.generate(reply)) }
        break if op == 'close' || line.bytesize > MAX_REQUEST
      end
    rescue Expired, Errno::EPIPE, Errno::ECONNRESET
      nil
    end
  end

  def decode(line)
    return if line.bytesize > MAX_REQUEST
    request = JSON.parse(line)
    [request['op'], request] if request.is_a?(Hash)
  rescue JSON::ParserError
    nil
  end

  def within_deadline
    remaining = @deadline - now
    raise Expired unless remaining.positive?
    Timeout.timeout(remaining, Expired) { yield }
  end

  def respond(op, request)
    data = case op
           when 'scan' then scan
           when 'kill' then terminate(request['pid'])
           when 'quarantine' then quarantine(request)
           when 'close' then ''
           else raise UNSUPPORTED
           end
    { ok: true, data: data }
  rescue StandardError => error
    { ok: false, error: error.message.encode('UTF-8', invalid: :replace, undef: :replace).scrub }
  end

  def scan
    SCAN.each_with_object(+'') do |(marker, command), output|
      output << "===#{marker}===\n" << capture(command, 3).first
      output << "\n" unless output.end_with?("\n")
    rescue CommandTimeout
      output << "Command timed out\n"
    end
  end

  def terminate(pid)
    raise 'Invalid PID' unless pid.is_a?(Integer) && pid.between?(2, 0x7fff_ffff)
    name, ok = capture(['/bin/ps', '-o', 'comm=', '-p', pid.to_s], 3, err: File::NULL)
    name.strip!
    raise 'Unknown or protected process' unless ok && !name.empty? && !name.start_with?('/System/')
    Process.kill('TERM', pid)
    ''
  end

  def quarantine(request)
    source, dir, label, domain, device, inode, uid = request.values_at('source', 'dir', 'label', 'domain', 'device', 'inode', 'uid')
    unless [source, dir, label].all? { |value| value.is_a?(String) } &&
           [device, inode, uid].all? { |value| value.is_a?(Integer) } && uid == @uid &&
           domain == (File.dirname(source) == '/Library/LaunchDaemons' ? 'system' : 'gui')
      raise 'Invalid quarantine request'
    end

    output, ok = capture { Quarantine.run(source, dir, label, domain, device, inode, uid) }
    raise output.strip unless ok
    output
  end

  def capture(command = nil, seconds = nil, err: nil)
    reader, writer = IO.pipe
    pid = if command
            Process.spawn(*command, in: File::NULL, out: writer, err: err || writer, pgroup: true)
          else
            fork do
              Process.setpgid(0, 0)
              @socket.close
              reader.close
              STDOUT.reopen(writer).sync = true
              STDERR.reopen(writer).sync = true
              writer.close
              yield
              exit! 0
            rescue StandardError => error
              warn error.message
              exit! 1
            end
          end
    writer.close
    limit = seconds ? [@deadline, now + seconds].min : @deadline
    output = ''.b
    watched = [reader, @socket]
    loop do
      time = now
      raise Expired if time >= @deadline
      raise CommandTimeout, 'Command timed out' if time >= limit

      draining = watched.include?(reader)
      if !draining && (result = Process.waitpid2(pid, Process::WNOHANG))
        pid = nil
        return [output.force_encoding('UTF-8').scrub, result.last.success?]
      end
      ready = IO.select(watched, nil, nil, draining ? limit - time : [limit - time, 0.01].min)&.first || []
      if ready.include?(@socket)
        raise Expired if @socket.eof? # Uses the same read buffer as gets.
        watched.delete(@socket) # Leave pipelined requests for the main loop.
      end
      if ready.include?(reader)
        chunk = reader.read_nonblock(16_384, exception: false)
        watched.delete(reader) if chunk.nil?
        output << chunk if chunk.is_a?(String)
      end
    end
  ensure
    if pid
      [-pid, pid].any? do |target|
        Process.kill('KILL', target)
      rescue Errno::ESRCH
        false
      end
      Process.detach(pid)
    end
    reader&.close
    writer&.close unless writer&.closed?
  end
end

path, uid, pid, seconds = ARGV
ttl = Float(seconds)
abort 'Invalid session TTL' unless ttl.finite?
SessionWorker.new.serve(path, Integer(uid, 10), Integer(pid, 10), ttl)
