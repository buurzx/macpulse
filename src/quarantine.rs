use crate::actions::escape_posix_single;
use std::path::{Component, Path};

const DRIVER: &str = include_str!("quarantine_driver.rb");
pub(crate) const WORKER: &str = include_str!("quarantine_worker.rb");
const INVALID: &str =
    "Invalid or protected launchd plist / Недопустимый или защищённый plist launchd";

pub(crate) fn command(
    source: &Path,
    dir: &Path,
    label: &str,
    admin: bool,
) -> Result<String, String> {
    let path_text = |path: &Path| {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(INVALID.to_owned());
        }
        path.to_str()
            .filter(|s| !s.contains('\0'))
            .map(escape_posix_single)
            .ok_or_else(|| INVALID.into())
    };
    let parent = source.parent().ok_or(INVALID)?;
    let system = parent == Path::new("/Library/LaunchDaemons");
    let classic = system || parent == Path::new("/Library/LaunchAgents");
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(INVALID)?;
    if admin != classic
        || (!classic
            && (!parent.ends_with("Library/LaunchAgents") || parent.starts_with("/System")))
        || !name.ends_with(".plist")
        || name.starts_with("com.apple.")
        || label.is_empty()
        || label.starts_with("com.apple.")
        || label.contains('\0')
    {
        return Err(INVALID.into());
    }
    let source = path_text(source)?;
    let dir = path_text(dir)?;
    let label = escape_posix_single(label);
    let domain = if system { "system" } else { "gui" };
    let admin = if admin { "admin" } else { "user" };
    let driver = DRIVER.trim_end();
    let worker = WORKER.trim_end();
    // The preview is the command passed verbatim to /bin/sh. Both programs are compile-time
    // literals, not scripts reopened from the worktree or app bundle after authorization.
    Ok(format!(
        r#"/usr/bin/env -i LC_ALL=en_US.UTF-8 /usr/bin/ruby --disable-gems -e "$(/bin/cat <<'MACPULSE_DRIVER'
{driver}
MACPULSE_DRIVER
)" -- {source} {dir} {label} {domain} {admin} "$(/bin/cat <<'MACPULSE_WORKER'
{worker}
Quarantine.run(*ARGV)
MACPULSE_WORKER
)""#
    ))
}

#[cfg(test)]
#[path = "../tests/support/quarantine_cases.rs"]
mod tests;
