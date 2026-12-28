require 'fiddle/import'
require 'json'

module Quarantine
  extend Fiddle::Importer
  dlload Fiddle::Handle::DEFAULT
  extern 'int fchdir(int)'
  extern 'int renameatx_np(int, const char *, int, const char *, unsigned int)'

  NOFOLLOW_ANY = 0x20000000
  DIRECTORY_FLAGS = NOFOLLOW_ANY | 0x00100000
  RENAME_EXCL = 4

  def self.checked_directory(path, device, inode, uid)
    pin = File.open(path, DIRECTORY_FLAGS)
    stat = pin.stat
    return pin if [stat.dev, stat.ino, stat.uid] == [device, inode, uid] && (stat.mode & 022).zero?

    pin.close
    raise 'Quarantine directory changed or is not private / Каталог карантина подменён или доступен для записи другим пользователям'
  end

  def self.move_exclusive(from, name, to, dest)
    result = renameatx_np(from.fileno, name, to.fileno, dest, RENAME_EXCL)
    raise SystemCallError.new('renameatx_np', Fiddle.last_error) unless result.zero?
  end

  def self.with_metadata(pin, name, data)
    # The worker is an isolated process. All relative writes are anchored to the verified inode.
    raise SystemCallError.new('fchdir', Fiddle.last_error) unless fchdir(pin.fileno).zero?

    created = moved = false
    File.open(name, File::WRONLY | File::CREAT | File::EXCL | NOFOLLOW_ANY, 0644) do |file|
      created = true
      file.write(JSON.generate(data))
      file.fsync
    end
    yield
    moved = true
  ensure
    File.unlink(name) if created && !moved
  end

  def self.run(source, directory, label, domain, device, inode, uid)
    uid = Integer(uid)
    parent = File.dirname(source)
    name = File.basename(source)
    classic = ['/Library/LaunchDaemons', '/Library/LaunchAgents'].include?(parent)
    unless source.start_with?('/') && !source.split('/').include?('..') &&
           (classic || (parent.end_with?('/Library/LaunchAgents') && !parent.start_with?('/System/'))) &&
           (Process.euid != 0 || uid == 0 || classic) && name.end_with?('.plist') &&
           !name.start_with?('com.apple.') && !label.start_with?('com.apple.')
      raise 'Invalid or protected launchd plist / Недопустимый или защищённый plist launchd'
    end

    from = File.open(parent, DIRECTORY_FLAGS)
    pin = checked_directory(directory, Integer(device), Integer(inode), uid)
    unless from.stat.dev == pin.stat.dev && File.lstat(source).file?
      raise 'Expected a regular plist on the quarantine volume / Нужен обычный plist на томе карантина'
    end
    actual = IO.popen(['/usr/bin/plutil', '-extract', 'Label', 'raw', '-o', '-', source], err: File::NULL, &:read)
    unless $?.success? && actual.delete_suffix("\n") == label
      raise 'The plist label changed / Метка plist изменилась'
    end

    dest = "#{Time.now.to_i}-#{name}"
    path = File.join(directory, dest)
    with_metadata(pin, "#{dest.delete_suffix('.plist')}.meta.json",
                  original_path: source, quarantined_path: path, label: label) do
      target = domain == 'system' ? 'system' : "gui/#{uid}"
      if system('/bin/launchctl', 'print', "#{target}/#{label}", out: File::NULL, err: File::NULL)
        unless system('/bin/launchctl', 'bootout', target, source)
          raise 'launchctl bootout failed / Не удалось выгрузить службу launchd'
        end
      end
      move_exclusive(from, name, pin, dest)
    end
    puts path
  ensure
    from&.close
    pin&.close
  end
end
