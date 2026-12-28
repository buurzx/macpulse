use crate::model::{Lang, ThemeId};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    pub lang: Lang,
    pub theme: ThemeId,
    pub trusted: HashMap<String, Option<String>>,
}

pub fn default_state_path() -> PathBuf {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    home.map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join(".config/macpulse/state.json")
}

pub fn load_state(path: &Path) -> AppState {
    File::open(path)
        .ok()
        .and_then(|file| serde_json::from_reader(io::BufReader::new(file)).ok())
        .unwrap_or_default()
}

pub fn save_state(path: &Path, state: &AppState) -> io::Result<()> {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let mut sequence = 0u64;
    loop {
        let temp = dir.join(format!(
            ".macpulse-state-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                sequence += 1;
                continue;
            }
            Err(err) => return Err(err),
        };
        let written = (|| {
            let mut writer = io::BufWriter::new(&mut file);
            serde_json::to_writer_pretty(&mut writer, state)?;
            writer.flush()
        })();
        drop(file);
        let result = written.and_then(|()| fs::rename(&temp, path));
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        return result;
    }
}
