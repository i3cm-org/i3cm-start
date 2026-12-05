//! The local copy of a list: the trusted metadata and target files, kept in a directory of the
//! controller (`ctl/trust/org/` or `ctl/trust/lists/<short>/`).
//!
//! Layout below that directory: `state/metadata/<n>.root.json` for each trusted root,
//! `state/metadata/{timestamp,snapshot,targets}.json`, `state/metadata/delegated/<role>.json`,
//! `state/targets/<target path>`, and `state/state.json`. A new state is written completely to
//! `state.new/` and then swapped in, so a crash leaves either the old or the new state.
//!
//! Nothing read from here is trusted as is: the client verifies every document again against
//! the anchor before using it, and only takes versions from it as floors.

use crate::{fail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The cached state of one list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cache {
    /// Every trusted root by version, from the anchor on.
    pub roots: BTreeMap<u64, Vec<u8>>,
    /// The last trusted `timestamp.json`.
    pub timestamp: Option<Vec<u8>>,
    /// The last trusted snapshot.
    pub snapshot: Option<Vec<u8>>,
    /// The last trusted `targets`.
    pub targets: Option<Vec<u8>>,
    /// The last trusted delegated roles, by name.
    pub delegated: BTreeMap<String, Vec<u8>>,
    /// Verified target files by target path.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Time of the last fully successful workflow, Unix seconds.
    pub last_success: Option<i64>,
    /// The root version the proxy confirmed in its last answer to a trust update.
    pub proxy_root_version: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StateFile {
    format: u32,
    last_success: Option<String>,
    proxy_root_version: Option<u64>,
}

const MAX_FILE: u64 = 16 * 1024 * 1024;

fn read_limited(p: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(p).map_err(|e| io_err(p, e))?;
    if meta.len() > MAX_FILE {
        return fail("cache.invalid", format!("{} is too large", p.display()));
    }
    fs::read(p).map_err(|e| io_err(p, e))
}

fn io_err(p: &Path, e: std::io::Error) -> crate::Error {
    crate::Error {
        code: "cache.io",
        detail: format!("{}: {e}", p.display()),
    }
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>> {
    if p.exists() {
        read_limited(p).map(Some)
    } else {
        Ok(None)
    }
}

/// A safe relative path: `/`-separated segments of `[A-Za-z0-9._@:-]`, no `.` or `..`.
pub(crate) fn is_safe_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 512
        && p.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@' | b':')
                })
        })
}

fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let ft = entry.file_type().map_err(|e| io_err(&entry.path(), e))?;
        if ft.is_dir() {
            walk(&entry.path(), &rel, out)?;
        } else if ft.is_file() && is_safe_path(&rel) {
            out.insert(rel, read_limited(&entry.path())?);
        }
    }
    Ok(())
}

impl Cache {
    /// Reads the cache below `dir`. A missing directory is an empty cache.
    pub fn load(dir: &Path) -> Result<Cache> {
        let mut state = dir.join("state");
        if !state.exists() {
            // A crash between the two renames of `save` leaves the old state here.
            let old = dir.join("state.old");
            if old.exists() {
                state = old;
            } else {
                return Ok(Cache::default());
            }
        }
        let meta = state.join("metadata");
        let mut c = Cache::default();
        if meta.exists() {
            for entry in fs::read_dir(&meta).map_err(|e| io_err(&meta, e))? {
                let entry = entry.map_err(|e| io_err(&meta, e))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(v) = name
                    .strip_suffix(".root.json")
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    c.roots.insert(v, read_limited(&entry.path())?);
                }
            }
        }
        c.timestamp = read_opt(&meta.join("timestamp.json"))?;
        c.snapshot = read_opt(&meta.join("snapshot.json"))?;
        c.targets = read_opt(&meta.join("targets.json"))?;
        let mut delegated = BTreeMap::new();
        walk(&meta.join("delegated"), "", &mut delegated)?;
        c.delegated = delegated
            .into_iter()
            .filter_map(|(k, v)| k.strip_suffix(".json").map(|n| (n.to_string(), v)))
            .collect();
        walk(&state.join("targets"), "", &mut c.files)?;
        if let Some(bytes) = read_opt(&state.join("state.json"))? {
            let s: StateFile =
                trustcheck::strict::from_slice(&bytes).map_err(|e| crate::Error {
                    code: "cache.invalid",
                    detail: format!("state.json: {e}"),
                })?;
            if s.format != 1 {
                return fail("cache.invalid", "state.json: format must be 1");
            }
            c.last_success = match s.last_success {
                Some(t) => Some(trustcheck::time::parse(&t).ok_or_else(|| crate::Error {
                    code: "cache.invalid",
                    detail: "state.json: lastSuccess is not a valid time".into(),
                })?),
                None => None,
            };
            c.proxy_root_version = s.proxy_root_version;
        }
        Ok(c)
    }

    /// Writes the cache below `dir` (directories 0700, files 0600), replacing the old state
    /// as a whole.
    pub fn save(&self, dir: &Path) -> Result<()> {
        mkdir(dir)?;
        // A crash between the two renames below left only `state.old`: put it back first,
        // so that a crash during this save cannot lose both states (and the floors in them).
        let cur = dir.join("state");
        let old = dir.join("state.old");
        if !cur.exists() && old.exists() {
            fs::rename(&old, &cur).map_err(|e| io_err(&old, e))?;
            sync_dir(dir)?;
        }
        let new = dir.join("state.new");
        if new.exists() {
            fs::remove_dir_all(&new).map_err(|e| io_err(&new, e))?;
        }
        let meta = new.join("metadata");
        mkdir(&new)?;
        mkdir(&meta)?;
        for (v, b) in &self.roots {
            write(&meta.join(format!("{v}.root.json")), b)?;
        }
        for (name, b) in [
            ("timestamp.json", &self.timestamp),
            ("snapshot.json", &self.snapshot),
            ("targets.json", &self.targets),
        ] {
            if let Some(b) = b {
                write(&meta.join(name), b)?;
            }
        }
        if !self.delegated.is_empty() {
            mkdir(&meta.join("delegated"))?;
            for (name, b) in &self.delegated {
                if !is_safe_path(name) || name.contains('/') {
                    return fail("cache.invalid", format!("invalid role name {name:?}"));
                }
                write(&meta.join("delegated").join(format!("{name}.json")), b)?;
            }
        }
        let targets = new.join("targets");
        mkdir(&targets)?;
        for (path, b) in &self.files {
            if !is_safe_path(path) {
                return fail("cache.invalid", format!("invalid target path {path:?}"));
            }
            let full = targets.join(path);
            let mut parent = PathBuf::from(&targets);
            let segments: Vec<&str> = path.split('/').collect();
            for seg in &segments[..segments.len() - 1] {
                parent.push(seg);
                mkdir(&parent)?;
            }
            write(&full, b)?;
        }
        let state = StateFile {
            format: 1,
            last_success: self.last_success.map(crate::format_time),
            proxy_root_version: self.proxy_root_version,
        };
        write(
            &new.join("state.json"),
            &serde_json::to_vec(&state).expect("JSON"),
        )?;
        sync_dir(&new)?;
        if old.exists() {
            fs::remove_dir_all(&old).map_err(|e| io_err(&old, e))?;
        }
        if cur.exists() {
            fs::rename(&cur, &old).map_err(|e| io_err(&cur, e))?;
        }
        fs::rename(&new, &cur).map_err(|e| io_err(&new, e))?;
        sync_dir(dir)?;
        if old.exists() {
            fs::remove_dir_all(&old).map_err(|e| io_err(&old, e))?;
        }
        Ok(())
    }
}

fn mkdir(p: &Path) -> Result<()> {
    if p.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| io_err(p, e))
}

fn write(p: &Path, b: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| io_err(p, e))?;
    f.write_all(b).map_err(|e| io_err(p, e))?;
    f.sync_all().map_err(|e| io_err(p, e))
}

fn sync_dir(p: &Path) -> Result<()> {
    fs::File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err(p, e))
}
