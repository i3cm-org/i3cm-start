//! The reconcile of the base set after "ready": every five minutes the members of the base
//! set are rendered with their hash and compared with the containers the proxy shows.
//! Missing members are created, stopped ones started, drift is reported and left alone
//! (`repair` replaces it). Nothing is done while `stop-all` is in force or while `op.json`
//! names an open operation.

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
}

impl Ctl {
    /// One pass of the reconcile.
    pub fn reconcile(&mut self) -> Result<Pass, Stop> {
        let paths = self.cfg.paths.clone();
        // Commands change start.yaml (stop-all, start-all) and op.json between passes.
        if let Some(y) = StartYaml::read(&paths.ctl_file("start.yaml"))? {
            self.yaml = Some(y);
        }
        let mut pass = Pass::default();
        // The list, hourly. A named case halts; anything else is reported and the base set
        // keeps running with the trusted state it has.
        if let Err(e) = self.refresh_list() {
            if matches!(e, Stop::Halt { .. }) {
                return Err(e);
            }
            self.cfg.out.notice(e.code(), e.detail());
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
        if DATA_VOLUMES
            .iter()
            .any(|s| !volumes.iter().any(|v| v.name == format!("{prefix}{s}")))
        {
            return Err(Stop::halt(
                "state.state_without_data",
                "data volumes of the instance are missing",
                "restore the volumes with `restore`, or reset the state with `reset-state --confirm`",
            ));
        }
        // The connection to P-ctl belongs to the running container; it is renewed whenever
        // the kernel does not answer (and networks or volumes that went missing come back).
        if !self.kernel().healthy() {
            self.ensure_objects()?;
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
        // A member that is no longer drift may be reported again later.
        self.drift_seen.retain(|n| pass.drift.contains(n));
        Ok(pass)
    }
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}
