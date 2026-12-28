require 'fiddle/import'

module QuarantineDirectory
  extend Fiddle::Importer
  dlload Fiddle::Handle::DEFAULT
  extern 'int mkdirat(int, const char *, unsigned short)'
  FLAGS = 0x20100000 # Darwin O_DIRECTORY | O_NOFOLLOW_ANY

  def self.open(path)
    File.open(path, FLAGS)
  rescue Errno::ENOENT
    File.open(File.dirname(path), FLAGS) do |parent|
      if mkdirat(parent.fileno, File.basename(path), 0700) != 0
        error = Fiddle.last_error
        raise SystemCallError.new('mkdirat', error) unless error == Errno::EEXIST::Errno
      end
    end
    File.open(path, FLAGS)
  end
end

# Only the fixed system interpreter and the embedded worker source cross this boundary.
APPLE_SCRIPT = <<~'APPLESCRIPT'
  on run argv
      set commandText to "/usr/bin/env -i LC_ALL=en_US.UTF-8 /usr/bin/ruby --disable-gems -e " & quoted form of (item 1 of argv) & " --"
      repeat with i from 2 to count of argv
          set commandText to commandText & " " & quoted form of (item i of argv)
      end repeat
      do shell script commandText with administrator privileges without altering line endings
  end run
APPLESCRIPT

source, directory, label, domain, admin, worker = ARGV
pin = QuarantineDirectory.open(directory)
begin
  stat = pin.stat
  uid = Process.uid
  abort 'Quarantine directory is not private / Каталог карантина доступен для записи другим пользователям' unless stat.uid == uid && (stat.mode & 022).zero?

  args = [source, directory, label, domain, stat.dev.to_s, stat.ino.to_s, uid.to_s]
  # Retain this descriptor across authorization. The worker must reopen exactly this inode.
  ok = if admin == 'admin'
         system('/usr/bin/osascript', '-e', APPLE_SCRIPT, '--', worker, *args)
       else
         system('/usr/bin/ruby', '--disable-gems', '-e', worker, '--', *args)
       end
ensure
  pin.close
end
exit(ok == true)
