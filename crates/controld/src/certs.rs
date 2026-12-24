//! Lists of one's own on the controller's side: the checks of `add-cert` that need the
//! network (the list is fetched and verified with the given root), the files below
//! `ctl/trust/lists/<name>/`, the hand-over of a confirmed list to the proxy
//! (`trust-update`), and what `remove-cert` finds still depending on a list.
//!
//! What a list is trusted for is decided by the proxy alone (it holds the root, the prefixes
//! and the keys after `confirm-cert` at its admin socket); the controller cannot add trust.

use crate::files::{self, read_optional};
use crate::names::{FileName, ShortName};
use crate::run::Ctl;
use crate::stop::Stop;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tuf::lists::{AddCert, ListFile, OrgNames};

/// Largest root document accepted from stdin.
pub const MAX_ROOT: u64 = 1024 * 1024;

/// Exit code of a refused list, signature, digest or checksum.
const EXIT_REFUSED: i32 = 7;
/// Exit code of a call in the wrong form.
const EXIT_USAGE: i32 = 2;
/// Exit code of a missing prerequisite.
const EXIT_PREREQUISITE: i32 = 3;

/// What `add-cert` was given on the command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertArgs {
    /// `--name`.
    pub name: String,
    /// `--url`.
    pub url: String,
    /// `--registry`, one or more.
    pub registries: Vec<String>,
    /// `--module-prefix`.
    pub module_prefix: Option<String>,
    /// `--module-key`, zero or more.
    pub module_keys: Vec<String>,
    /// `--expect-sha256`.
    pub expect_sha256: String,
}

/// The result of `add-cert` on the controller's side.
#[derive(Debug, Clone, PartialEq)]
pub struct CertAdded {
    /// The list as noted.
    pub list: ListFile,
    /// Nothing changed (same data, same root).
    pub unchanged: bool,
    /// Expiry of the root (RFC 3339).
    pub root_expires: String,
    /// Keys the list names that were not given as `--module-key` (they do not count).
    pub unconfirmed_keys: Vec<String>,
    /// The body for `POST /admin/cert-add`.
    pub admin_body: Value,
}

fn tuf_failed(e: tuf::Error) -> Stop {
    // Form of the call: 2; the root, the checksum or the list refused: 7.
    let exit = match e.code {
        "cert.name" | "cert.url" | "cert.registry" | "cert.module_prefix" | "cert.module_key" => {
            EXIT_USAGE
        }
        "list.unreachable" | "list.offline" => EXIT_PREREQUISITE,
        _ => EXIT_REFUSED,
    };
    Stop::failed_with(e.code, e.detail, exit)
}

/// What a list names: address, registries, module prefix, module keys, checksum of the root.
type Values<'a> = (&'a str, &'a [String], &'a str, &'a [String], &'a str);

fn values(l: &ListFile) -> Values<'_> {
    (
        &l.url,
        &l.registries,
        &l.module_prefix,
        &l.module_keys,
        &l.root_sha256,
    )
}

/// Whether two lists name the same thing (the dates of entering and confirming aside).
fn same_list(a: &ListFile, b: &ListFile) -> bool {
    values(a) == values(b)
}

/// The values of a list as a person was shown them (from the entry of the proxy), handed over
/// by the `exec` side of `confirm-cert`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Shown {
    url: String,
    registries: Vec<String>,
    module_prefix: String,
    module_keys: Vec<String>,
    root_sha256: String,
}

impl Shown {
    /// Reads the hand-over strictly; without it the call is in the wrong form.
    pub fn parse(s: Option<&str>) -> Result<Shown, Stop> {
        let bad = |d: String| Stop::failed_with("call.invalid", d, EXIT_USAGE);
        let s = s.ok_or_else(|| bad("the values shown are missing".into()))?;
        trustcheck::strict::from_slice(s.as_bytes())
            .map_err(|e| bad(format!("the values shown: {e}")))
    }

    /// Whether the controller holds exactly these values.
    pub fn is(&self, l: &ListFile) -> bool {
        let shown: Values<'_> = (
            &self.url,
            &self.registries,
            &self.module_prefix,
            &self.module_keys,
            &self.root_sha256,
        );
        shown == values(l)
    }
}

impl Ctl {
    /// The directory of a list of one's own.
    /// The name must have the form of a short name (exit 2 otherwise): it is joined onto a
    /// directory.
    pub fn list_dir(&self, name: &str) -> Result<PathBuf, Stop> {
        Ok(self.cfg.paths.list_dir(&ShortName::new(name)?))
    }

    /// One list of one's own with its root, as `ctl/` holds it (`cert.unknown` without it).
    pub fn own_list(&self, name: &str) -> Result<(ListFile, Vec<u8>), Stop> {
        tuf::lists::load_list(&self.list_dir(name)?).map_err(|e| {
            Stop::failed_with("cert.unknown", format!("no list {name}: {e}"), EXIT_USAGE)
        })
    }

    /// The lists of one's own below `ctl/trust/lists/`, read strictly.
    pub fn own_lists(&self) -> Result<Vec<ListFile>, Stop> {
        let dir = self.cfg.paths.trust_lists();
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Ok(out);
        };
        let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        for p in names.into_iter().filter(|p| p.is_dir()) {
            let (l, _) = tuf::lists::load_list(&p).map_err(|e| files::unknown_format(&p, e))?;
            out.push(l);
        }
        Ok(out)
    }

    /// The names the list of i3cm-org reserves and names, from the verified state.
    fn org_names(&self) -> Result<OrgNames, Stop> {
        self.org
            .clone()
            .ok_or_else(|| Stop::failed("list.unreachable", "the list of i3cm-org is not read yet"))
    }

    /// `add-cert`: checks, fetches and verifies the list with the given root, and notes it as
    /// pending below `ctl/trust/lists/<name>/`. The same data with the same root again
    /// changes nothing; other data under the same name is the case `cert.name_taken`.
    pub fn cert_add(&mut self, a: &CertArgs, root: &[u8]) -> Result<CertAdded, Stop> {
        let mut others = self.own_lists()?;
        let existing = others.iter().position(|l| l.name == a.name);
        let existing = existing.map(|i| others.remove(i));
        let org = self.org_names()?;
        let now = self.cfg.now();
        let (list, trusted_root) = tuf::lists::check_add_cert(
            &AddCert {
                name: &a.name,
                url: &a.url,
                registries: a.registries.clone(),
                module_prefix: a.module_prefix.clone(),
                module_keys: a.module_keys.clone(),
                expect_sha256: &a.expect_sha256,
                root,
            },
            &org,
            &others,
            now,
        )
        .map_err(tuf_failed)?;
        // `cert.name_taken` refuses the command (exit 3); the controller goes on.
        if let Some(old) = &existing {
            if !same_list(old, &list) {
                return Err(Stop::failed_with(
                    "cert.name_taken",
                    format!("a list named {} exists with other data", a.name),
                    EXIT_PREREQUISITE,
                ));
            }
        }
        // Fetch and verify with the given root as anchor.
        let dir = self.list_dir(&a.name)?;
        let cache_dir = dir.join("cache");
        let mut cache = if existing.is_some() {
            tuf::Cache::load(&cache_dir).map_err(|e| files::unknown_format(&cache_dir, e))?
        } else {
            tuf::Cache::default()
        };
        let cfg = tuf::ListConfig {
            short: a.name.clone(),
            anchor_root: root.to_vec(),
            kind: tuf::ListKind::Own(list.clone()),
        };
        let fetch = self.cfg.sources.own_list(&a.url).map_err(|e| {
            Stop::failed_with(
                "list.unreachable",
                format!("{}: {e}", a.url),
                EXIT_PREREQUISITE,
            )
        })?;
        let highest = read_optional(&self.cfg.paths.ctl_file("clock.json"))?
            .and_then(|b| tuf::clock::parse(&b).ok());
        let check = tuf::clock::check(now, highest);
        let outcome = tuf::refresh(&cfg, fetch.as_ref(), &mut cache, check);
        if let Some(e) = outcome.error.clone() {
            return Err(tuf_failed(e));
        }
        let Some(view) = outcome.view.clone() else {
            return Err(Stop::failed_with(
                "list.unreachable",
                format!("the list {} gave no trusted state", a.name),
                EXIT_PREREQUISITE,
            ));
        };
        tuf::lists::check_fetched_list(&list, &view).map_err(tuf_failed)?;
        let named: Vec<String> = view
            .files
            .iter()
            .filter(|(p, _)| p.starts_with("keys/wasm-") && p.ends_with(".pub"))
            .map(|(_, b)| String::from_utf8_lossy(b).trim().to_string())
            .filter(|k| !list.module_keys.contains(k))
            .collect();
        let unchanged = existing.is_some();
        let list = existing.unwrap_or(list);
        if !unchanged {
            tuf::lists::save_list(&dir, &list, root)
                .map_err(|e| files::write_failed(&dir, std::io::Error::other(e.to_string())))?;
            cache.save(&cache_dir).map_err(|e| {
                files::write_failed(&cache_dir, std::io::Error::other(e.to_string()))
            })?;
        }
        let admin_body = json!({
            "name": list.name,
            "url": list.url,
            "registries": list.registries,
            "modulePrefix": list.module_prefix,
            "moduleKeys": list.module_keys,
            "root": String::from_utf8_lossy(root),
        });
        Ok(CertAdded {
            root_expires: files::format_time(trusted_root.expires),
            list,
            unchanged,
            unconfirmed_keys: named,
            admin_body,
        })
    }

    /// Whether the proxy trusts the list (it is confirmed at the admin socket).
    fn proxy_trusts(&self, name: &str) -> Result<bool, Stop> {
        let pt = self.proxy.trust()?;
        Ok(pt.root_version(name).is_ok())
    }

    /// Takes back a pending list whose entry the proxy refused.
    pub fn cert_rollback(&self, name: &str) -> Result<(), Stop> {
        let dir = self.list_dir(name)?;
        match tuf::lists::load_list(&dir) {
            Ok((l, _)) if l.pending => remove_dir(&dir),
            _ => Ok(()),
        }
    }

    /// After `cert-confirm` at the proxy: the list is trusted, its state is handed to the
    /// proxy, and `trusted-keys` for the kernel is written anew (it takes effect with the
    /// next restart of the kernel). `None`: `ctl/` holds other values than were shown, and
    /// nothing was changed.
    pub fn cert_confirmed(
        &mut self,
        name: &str,
        shown: Option<&str>,
    ) -> Result<Option<Vec<String>>, Stop> {
        // Only what the proxy trusts counts as confirmed (a call that skipped the admin
        // socket changes nothing).
        if !self.proxy_trusts(name)? {
            return Err(Stop::failed_with(
                "admin.not_approved",
                format!("the proxy does not trust the list {name}; nothing was changed"),
                EXIT_PREREQUISITE,
            ));
        }
        let dir = self.list_dir(name)?;
        let (mut list, root) = self.own_list(name)?;
        if !Shown::parse(shown)?.is(&list) {
            return Ok(None);
        }
        if list.pending {
            list.pending = false;
            list.confirmed = Some(files::format_time(self.cfg.now()));
            tuf::lists::save_list(&dir, &list, &root)
                .map_err(|e| files::write_failed(&dir, std::io::Error::other(e.to_string())))?;
        }
        let reports = self.refresh_own(&list, &root)?;
        self.write_trusted_keys()?;
        Ok(Some(reports))
    }

    /// Fetches a confirmed list of one's own and hands it to the proxy; returns the notices
    /// (entries dropped by the namespace rules, expiry).
    pub fn refresh_own(&mut self, list: &ListFile, root: &[u8]) -> Result<Vec<String>, Stop> {
        let dir = self.list_dir(&list.name)?;
        let cache_dir = dir.join("cache");
        let mut cache =
            tuf::Cache::load(&cache_dir).map_err(|e| files::unknown_format(&cache_dir, e))?;
        let cfg = tuf::ListConfig {
            short: list.name.clone(),
            anchor_root: root.to_vec(),
            kind: tuf::ListKind::Own(list.clone()),
        };
        let highest = read_optional(&self.cfg.paths.ctl_file("clock.json"))?
            .and_then(|b| tuf::clock::parse(&b).ok());
        let check = tuf::clock::check(self.cfg.now(), highest);
        let outcome = match self.cfg.sources.own_list(&list.url) {
            Ok(f) => tuf::refresh(&cfg, f.as_ref(), &mut cache, check),
            Err(e) => {
                let off = tuf::MemoryRepo::new();
                off.set_offline(true);
                self.cfg
                    .out
                    .notice("list.unreachable", &format!("{}: {e}", list.name));
                tuf::refresh(&cfg, &off, &mut cache, check)
            }
        };
        cache
            .save(&cache_dir)
            .map_err(|e| files::write_failed(&cache_dir, std::io::Error::other(e.to_string())))?;
        let mut notes: Vec<String> = outcome
            .reports
            .iter()
            .map(|r| format!("{} {}", r.code, r.detail))
            .collect();
        let Some(view) = outcome.view.clone() else {
            let e = outcome.error.clone().unwrap_or(tuf::Error {
                code: "list.unreachable",
                detail: format!("no trusted state of the list {}", list.name),
            });
            return Err(tuf_failed(e));
        };
        let org = self.org_names()?;
        let pt = self.proxy.trust()?;
        let root_version = pt.root_version(&list.name).map_err(tuf_failed)?;
        let (body, dropped) =
            tuf::trust_update_body(&list.name, Some(list), &cache, &view, &org, root_version)
                .map_err(tuf_failed)?;
        notes.extend(dropped.iter().map(|r| format!("{} {}", r.code, r.detail)));
        let r = self.proxy.trust_update(&body)?;
        if !r.ok() {
            return Err(crate::runtime::Proxy::refused("trust-update", &r));
        }
        if let Some(v) = r.json() {
            for d in v["dropped"].as_array().into_iter().flatten() {
                notes.push(format!(
                    "{} {}",
                    d["code"].as_str().unwrap_or("list.dropped"),
                    d["path"].as_str().unwrap_or("")
                ));
            }
        }
        for n in &notes {
            let (code, text) = n.split_once(' ').unwrap_or((n.as_str(), ""));
            self.cfg.out.notice(notice_code(code), text);
        }
        Ok(notes)
    }

    /// Fetches every confirmed list of one's own (start and hourly). A failure of one list
    /// holds only that list; it is reported and the rest goes on.
    pub fn refresh_own_lists(&mut self) -> Result<(), Stop> {
        for list in self.own_lists()?.into_iter().filter(|l| !l.pending) {
            let dir = self.list_dir(&list.name)?;
            let root = match std::fs::read(dir.join("root.json")) {
                Ok(r) => r,
                Err(e) => return Err(files::write_failed(&dir, e)),
            };
            if let Err(e) = self.refresh_own(&list, &root) {
                if matches!(e, Stop::Halt { .. }) {
                    return Err(e);
                }
                self.cfg
                    .out
                    .notice(e.code(), &format!("list {}: {}", list.name, e.detail()));
            }
        }
        Ok(())
    }

    /// `trusted-keys` for the kernel, written by the proxy from the keys it trusts.
    pub fn write_trusted_keys(&self) -> Result<(), Stop> {
        let helper = self.with_base(|b| b.pkg_helper())?;
        self.with_helper(
            helper,
            policy::archive::ArchiveTarget::Pkg,
            &[(policy::archive::TRUSTED_KEYS, 0o444, 0, b"")],
        )
    }

    /// What still depends on a list of one's own: its entries (images, modules, workers) in
    /// the last verified state, which the catalog shows.
    // ASSUMPTION: without deployments in this build, "something still depends on it" means
    // the list carries images or packages in its last verified state.
    pub fn cert_dependants(&self, name: &str) -> Result<Vec<String>, Stop> {
        let cache_dir = self.list_dir(name)?.join("cache");
        if !cache_dir.exists() {
            return Ok(Vec::new());
        }
        let cache =
            tuf::Cache::load(&cache_dir).map_err(|e| files::unknown_format(&cache_dir, e))?;
        Ok(cache
            .files
            .keys()
            .filter(|p| {
                ["images/", "modules/", "workers/"]
                    .iter()
                    .any(|t| p.starts_with(t))
            })
            .cloned()
            .collect())
    }

    /// After `cert-remove` at the proxy: the files of the list go, `trusted-keys` is written
    /// anew.
    pub fn cert_removed(&self, name: &str) -> Result<(), Stop> {
        // A pending entry at the proxy grants nothing; a trusted one must go first.
        if self.proxy_trusts(name)? {
            return Err(Stop::failed_with(
                "admin.not_approved",
                format!("the proxy still holds the list {name}; nothing was removed"),
                EXIT_PREREQUISITE,
            ));
        }
        let dir = self.list_dir(name)?;
        if dir.exists() {
            remove_dir(&dir)?;
        }
        self.write_trusted_keys()
    }
}

/// Codes of the notices about a list are stable codes; anything else is shown as
/// `list.notice`.
fn notice_code(code: &str) -> &'static str {
    const KNOWN: [&str; 10] = [
        "list.out_of_namespace",
        "list.invalid_entry",
        "list.shadowed",
        "list.expiring",
        "list.root_expiring",
        "list.expired",
        "list.root_replaced",
        "list.key_unconfirmed",
        "list.wasm_key_unknown",
        "list.unreachable",
    ];
    KNOWN
        .iter()
        .copied()
        .find(|k| *k == code)
        .unwrap_or("list.notice")
}

/// Removes the directory of a list of one's own: only a direct child of `ctl/trust/lists/`
/// that is a real directory (not a link) holding `list.json`.
fn remove_dir(dir: &Path) -> Result<(), Stop> {
    let is_list_dir = dir.parent().is_some_and(|p| p.ends_with("trust/lists"))
        && dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(crate::names::is_short_name)
        && std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        && dir.join("list.json").is_file();
    if !is_list_dir {
        return Err(Stop::failed(
            "cert.not_a_list",
            format!("{} is not the directory of a list", dir.display()),
        ));
    }
    std::fs::remove_dir_all(dir).map_err(|e| files::write_failed(dir, e))
}

// ASSUMPTION: input larger than a command request (a root, a package) is copied by the
// `exec` side as the controller's user into `ctl/incoming/` on the state volume (never a
// shared temporary directory) and removed once read; the start removes leftovers.
/// Removes a handed-over file that will not be used.
pub fn discard_incoming(paths: &crate::config::Paths, name: &str) {
    if let Ok(f) = FileName::new(name) {
        let _ = std::fs::remove_file(paths.incoming_file(&f));
    }
}

/// Reads a file handed over in `ctl/incoming/` (at most `max` bytes) and removes it. The
/// name is a plain file name made by the `exec` side.
pub fn take_incoming(paths: &crate::config::Paths, name: &str, max: u64) -> Result<Vec<u8>, Stop> {
    let path = paths.incoming_file(&FileName::new(name)?);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| Stop::failed_with("call.invalid", format!("{name}: {e}"), EXIT_USAGE))?;
    if !meta.is_file() || meta.len() > max {
        let _ = std::fs::remove_file(&path);
        return Err(Stop::failed_with(
            "call.invalid",
            format!("{name} is not a file of at most {max} bytes"),
            EXIT_USAGE,
        ));
    }
    // Opened without following a link and without blocking; only the file checked above.
    let b = files::read_regular(&path, max).map_err(|e| {
        let _ = std::fs::remove_file(&path);
        Stop::failed_with("call.invalid", format!("{name}: {e}"), EXIT_USAGE)
    })?;
    let _ = std::fs::remove_file(&path);
    Ok(b)
}

// ------------------------------------------------------------ development packages

/// `ctl/dev-installed.json`: the development packages installed on this instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevInstalled {
    /// Always 1.
    pub format: u32,
    /// One entry per file name; a new content replaces the entry.
    pub packages: Vec<DevPackage>,
}

/// One installed development package.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevPackage {
    /// `<name>-<version>.tar.gz`.
    pub file: String,
    /// SHA-256 of the content.
    pub sha256: String,
    /// Length in bytes.
    pub size: u64,
    /// Time of the installation (RFC 3339).
    pub installed: String,
    /// `false` between the installation in the kernel and the end of the restart of the
    /// kernel that makes it take effect; the next `dev-install` of the same file finishes it.
    #[serde(rename = "kernelRestarted", default = "restarted_default")]
    pub kernel_restarted: bool,
}

fn restarted_default() -> bool {
    true
}

impl DevInstalled {
    /// Reads the file strictly; a missing file is an empty list.
    pub fn read(path: &Path) -> Result<DevInstalled, Stop> {
        Ok(files::read_json(path)?.unwrap_or(DevInstalled {
            format: 1,
            packages: vec![],
        }))
    }

    /// Writes the file (temporary name, fsync, rename; mode 0600).
    pub fn write(&self, path: &Path) -> Result<(), Stop> {
        files::write_state(path, &files::to_json(self), 0o600)
    }

    /// Whether exactly this content is installed under this name.
    pub fn has(&self, file: &str, sha256: &str) -> bool {
        self.packages
            .iter()
            .any(|p| p.file == file && p.sha256 == sha256)
    }
}

impl Ctl {
    /// `dev-install` on the controller's side, after the proxy approved the file once: the
    /// package goes into the package volume, the kernel installs it and restarts.
    pub fn dev_install(
        &mut self,
        file: &str,
        sha256: &str,
        content: &[u8],
    ) -> Result<DevPackage, Stop> {
        if files::sha256_hex(content) != sha256 {
            return Err(Stop::failed_with(
                "dev.sha256",
                format!("{file}: the handed-over content changed"),
                EXIT_REFUSED,
            ));
        }
        let path = self.cfg.paths.ctl_file("dev-installed.json");
        let mut installed = DevInstalled::read(&path)?;
        let helper = self.with_base(|b| b.pkg_helper())?;
        self.with_helper(
            helper,
            policy::archive::ArchiveTarget::Pkg,
            &[(file, 0o444, 0, content)],
        )?;
        let args = vec![
            "module".to_string(),
            "install".into(),
            format!("{}/{file}", policy::commands::PKG_DIR),
        ];
        let cli = self.with_base(|b| b.kernel_cli(args))?;
        let (code, out) = self.one_shot(cli)?;
        if code != 0 {
            let text: String = String::from_utf8_lossy(&out).chars().take(300).collect();
            return Err(Stop::failed(
                "package.install_failed",
                format!("module install {file} ended with {code}: {text}"),
            ));
        }
        let entry = DevPackage {
            file: file.to_string(),
            sha256: sha256.to_string(),
            size: content.len() as u64,
            installed: files::format_time(self.cfg.now()),
            kernel_restarted: false,
        };
        installed.packages.retain(|p| p.file != file);
        installed.packages.push(entry.clone());
        installed.write(&path)?;
        self.finish_dev_install(file)
    }

    /// Restarts the kernel for an installed development package and records that it took
    /// effect. A failed restart leaves the entry marked as waiting for it.
    pub fn finish_dev_install(&mut self, file: &str) -> Result<DevPackage, Stop> {
        // A restart left open by a failed attempt is finished, not begun again.
        if !self.continue_kernel_restart()? {
            self.restart_kernel()?;
        }
        let path = self.cfg.paths.ctl_file("dev-installed.json");
        let mut installed = DevInstalled::read(&path)?;
        let entry = installed
            .packages
            .iter_mut()
            .find(|p| p.file == file)
            .ok_or_else(|| Stop::failed("dev.unknown", format!("{file} is not recorded")))?;
        entry.kernel_restarted = true;
        let done = entry.clone();
        installed.write(&path)?;
        Ok(done)
    }
}
