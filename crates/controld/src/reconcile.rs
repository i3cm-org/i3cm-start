//! The reconcile of the base set after "ready": every five minutes the members of the base
//! set are rendered with their hash and compared with the containers the proxy shows.
//! Missing members are created, stopped ones started, drift is reported and left alone
//! (`repair` replaces it). Nothing is done while `stop-all` is in force or while `op.json`
//! names an open operation. Each pass that touched the base set then removes the images
//! this instance pulled and no longer needs.

use crate::run::{Ctl, Ensured, DATA_VOLUMES};
use crate::state::{Operation, StartYaml};
use crate::stop::Stop;

/// What one pass did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pass {
    /// Why the base set was not touched, if it was not.
    pub skipped: Option<&'static str>,
    /// Members created.
    pub created: Vec<String>,
    /// Members started (they were there, but not running).
    pub started: Vec<String>,
    /// Members with drift.
    pub drift: Vec<String>,
    /// Images removed (references).
    pub images_removed: Vec<String>,
}

impl Ctl {
    fn create_missing_of_repair(&mut self) -> Result<(), Stop> {
        let op_path = self.cfg.paths.ctl_file("op.json");
        let Some(op) = Operation::read(&op_path)?.filter(|o| o.op == "repair") else {
            return Ok(());
        };
        let prefix = self.prefix();
        let names = crate::run::repair_names(&op);
        let members = self.with_base(|b| b.members())?;
        if !members.iter().any(|m| names.contains(&m.name(&prefix))) {
            return Ok(());
        }
        let present: Vec<String> = self
            .proxy
            .containers()?
            .into_iter()
            .map(|c| c.name)
            .collect();
        for m in members {
            let name = m.name(&prefix);
            if !names.contains(&name) || present.contains(&name) {
                continue;
            }
            if let Err(e) = self.ensure_member(m) {
                if matches!(e, Stop::Halt { .. }) {
                    return Err(e);
                }
                let text = format!(
                    "{name} could not be created anew ({}: {})",
                    e.code(),
                    e.detail()
                );
                if self.skip_reported.as_deref() != Some(text.as_str()) {
                    self.cfg.out.emit(
                        crate::out::Event::Waiting,
                        "repair.incomplete",
                        &format!("{text}; tried again in every pass"),
                    );
                    self.skip_reported = Some(text);
                }
                return Ok(());
            }
            self.cfg
                .out
                .notice("repair.continued", &format!("created {name} anew"));
        }
        Operation::clear(&op_path)?;
        Ok(())
    }
}

/// How long an image pulled by this instance stays after no desired state named it.
pub const IMAGE_KEEP: i64 = 7 * 86_400;

impl Ctl {
    /// One pass of the reconcile.
    pub fn reconcile(&mut self) -> Result<Pass, Stop> {
        let paths = self.cfg.paths.clone();
        // Commands change start.yaml (stop-all, start-all) and op.json between passes.
        if let Some(y) = StartYaml::read(&paths.ctl_file("start.yaml"))? {
            self.yaml = Some(y);
        }
        // A begun reset-state is checked first, in every pass.
        self.check_reset_incomplete()?;
        let mut pass = Pass::default();
        // The list, hourly. A named case halts; anything else is reported and the base set
        // keeps running with the trusted state it has.
        if let Err(e) = self.refresh_list() {
            if matches!(e, Stop::Halt { .. }) {
                return Err(e);
            }
            self.cfg.out.notice(e.code(), e.detail());
        }
        // An open restart of the kernel is finished here as in S0 (not while stopped).
        if !self.yaml.as_ref().is_some_and(|y| y.stopped) && self.continue_kernel_restart()? {
            self.cfg.out.notice(
                "kernel_restart.continued",
                "finished the open restart of the kernel",
            );
        }
        // An open repair whose create the runtime refused: the missing containers it names
        // are created in every pass; once none is missing, op.json is cleared.
        if self.choice.is_some() && !self.images.kernel.is_empty() {
            self.create_missing_of_repair()?;
        }
        let reason = match Operation::read(&paths.ctl_file("op.json"))? {
            Some(op) => Some(format!("operation {}", op.op)),
            None if self.yaml.as_ref().is_some_and(|y| y.stopped) => Some("stopped".into()),
            None => None,
        };
        if let Some(reason) = reason {
            pass.skipped = Some(if reason == "stopped" {
                "stopped"
            } else {
                "operation"
            });
            // Once per reason, not every five minutes.
            if self.skip_reported.as_deref() != Some(reason.as_str()) {
                self.cfg.out.notice(
                    "reconcile.skipped",
                    &format!("the base set is left alone: {reason}"),
                );
                self.skip_reported = Some(reason);
            }
            return Ok(pass);
        }
        self.skip_reported = None;
        let prefix = self.prefix();
        let volumes = self.proxy.volumes()?;
        self.data_case(
            DATA_VOLUMES
                .iter()
                .filter(|s| !volumes.iter().any(|v| v.name == format!("{prefix}{s}")))
                .count(),
        )?;
        // Nothing is created or started before the stages of this process verified the list
        // and handed the choice to the proxy (S1) and took the images (S2): a member
        // rendered without them would look like drift or be created wrongly.
        if self.choice.is_none() || self.view.is_none() || self.images.kernel.is_empty() {
            pass.skipped = Some("stages");
            return Ok(pass);
        }
        // The connection to P-ctl belongs to the running container; it is renewed whenever
        // the kernel does not answer (and networks or volumes that went missing come back).
        if !self.kernel().healthy() {
            self.ensure_objects()?;
        }
        // One-shot containers and helpers that do not run are left-overs: deleted, never
        // started.
        for c in self.proxy.containers()? {
            if crate::basis::is_one_shot(&prefix, &c.name) && c.state != "running" {
                self.proxy.remove(&c.name)?;
            }
        }
        let before: Vec<(String, String)> = self
            .proxy
            .containers()?
            .into_iter()
            .map(|c| (c.name, c.state))
            .collect();
        let members = self.with_base(|b| b.members())?;
        for m in members {
            let name = m.name(&prefix);
            match self.ensure_member(m)? {
                Ensured::Created => pass.created.push(name),
                Ensured::Drift => {
                    if self.drift_seen.insert(name.clone()) {
                        self.drift_notice(m);
                    }
                    pass.drift.push(name.clone());
                    if before.iter().any(|(n, s)| *n == name && s != "running") {
                        pass.started.push(name);
                    }
                }
                Ensured::Present => {
                    if before.iter().any(|(n, s)| *n == name && s != "running") {
                        pass.started.push(name);
                    }
                }
            }
        }
        if !pass.created.is_empty() || !pass.started.is_empty() {
            self.cfg.out.notice(
                "basis.restored",
                &format!(
                    "created: {}; started: {}",
                    list(&pass.created),
                    list(&pass.started)
                ),
            );
        }
        // The kernel may have been restarted by hand, past the controller.
        self.renew_ui();
        // A member that is no longer drift may be reported again later.
        self.drift_seen.retain(|n| pass.drift.contains(n));
        pass.images_removed = self.clean_images()?;
        Ok(pass)
    }

    /// The images the current desired state names: those of the base set from the chosen
    /// release (the pulled references of the start), and every image the choice and the
    /// previous choice of the proxy name.
    pub fn wanted_images(&self) -> Vec<String> {
        let i = &self.images;
        let mut wanted: Vec<String> = [Some(&i.db), Some(&i.kernel), i.ui.as_ref(), Some(&i.drone)]
            .into_iter()
            .flatten()
            .filter(|r| !r.is_empty())
            .cloned()
            .collect();
        if wanted.is_empty() {
            return wanted;
        }
        for c in [&self.choice, &self.previous_choice].into_iter().flatten() {
            for r in c.images.values() {
                if !wanted.contains(r) {
                    wanted.push(r.clone());
                }
            }
        }
        wanted
    }

    /// The cleanup of images: only images in `ctl/images.json` (this instance pulled them),
    /// that no desired state named for seven days, are removed, by digest and without
    /// `force`; an image a container uses stays (the runtime refuses it). The images the
    /// desired state names get a new `lastWanted`.
    // ASSUMPTION: the free space of the host is not visible through the proxy, so the rules
    // "below 20 % at once" and "below 10 % pull nothing" are not applied in this build.
    pub fn clean_images(&mut self) -> Result<Vec<String>, Stop> {
        let mut wanted = self.wanted_images();
        // The images of the previous release stay as well.
        if let Some(p) = self.yaml.as_ref().and_then(|y| y.previous_release.as_ref()) {
            wanted.extend(p.images.iter().cloned());
        }
        let path = self.cfg.paths.ctl_file("images.json");
        let Some(bytes) = crate::files::read_optional(&path)? else {
            return Ok(vec![]);
        };
        let mut file = tuf::images::ImagesFile::parse(&bytes)
            .map_err(|e| crate::files::unknown_format(&path, e))?;
        // Without the references of the start nothing is known to be unneeded.
        if wanted.is_empty() {
            return Ok(vec![]);
        }
        let now = self.cfg.now();
        for r in &wanted {
            file.mark_wanted(r, now);
        }
        let mut removed = Vec::new();
        let mut keep = Vec::new();
        for e in std::mem::take(&mut file.images) {
            let since = trustcheck::time::parse(&e.last_wanted);
            let old = since.is_some_and(|t| now - t >= IMAGE_KEEP);
            let digest_only = e.reference.contains("@sha256:");
            if wanted.contains(&e.reference) || !old || !digest_only {
                keep.push(e);
                continue;
            }
            match self.proxy.remove_image(&e.reference)? {
                crate::runtime::ImageRemoval::Removed | crate::runtime::ImageRemoval::Gone => {
                    removed.push(e.reference.clone());
                }
                crate::runtime::ImageRemoval::InUse => keep.push(e),
                crate::runtime::ImageRemoval::Refused(s) => {
                    self.cfg.out.notice(s.code(), s.detail());
                    keep.push(e);
                }
            }
        }
        file.images = keep;
        if !removed.is_empty() {
            self.cfg.out.notice(
                "image.removed",
                &format!("no longer needed: {}", removed.join(", ")),
            );
        }
        let out = file.render();
        if out != bytes {
            crate::files::write_state(&path, &out, 0o600)?;
        }
        Ok(removed)
    }
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}
