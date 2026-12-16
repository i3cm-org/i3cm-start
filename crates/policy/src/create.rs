//! Checks of `POST /containers/create`.
//!
//! Order: hard rules that hold for every role (with precise reasons), then labels, name and
//! role, then each free value by its own rule, then binding of volumes and networks to the
//! instance and deployment, and finally a comparison of the whole request with the template
//! rendered from the free values. Only the rendered template is forwarded.

use crate::commands::{
    check_kernel_command, is_time_zone, parse_kernel_command, BackupAccess, DbCommand, BACKUP_DIR,
};
use crate::image::parse_pinned;
use crate::json;
use crate::names::{
    check_label_keys, classify_network, classify_volume, is_fqdn, is_lower_hex, is_tool_name,
    parse_block, Deployment, DeploymentId, NetworkKind, VolumeKind, LABEL_BLOCK, LABEL_DEPLOYMENT,
    LABEL_HOST, LABEL_INSTANCE, LABEL_ROLE, LABEL_SPEC,
};
use crate::role::Role;
use crate::spec::{ContainerSpec, HostConfig};
use crate::state::{Mode, ProxyState, RuntimeView, Source};
use crate::template::{
    render, userns_value, FreeValues, SizeClass, VolumeChoice, ASSETS_DIR, DRONE_DATA_DIR,
    KERNEL_PORT, OUT_DIR, RUNNER_DIR, TARGET_DIR, UI_CONTAINER_PORT, UNPRIVILEGED_PORT_SYSCTL,
};
use crate::{deny, Check, Verdict};
use serde_json::Value;

/// Environment variables that are never set: each would be a second way to install
/// packages or act as operator past the signed list.
pub const FORBIDDEN_ENV: [&str; 4] = [
    "I3CM_OPERATOR_TOKEN",
    "I3CM_REGISTRY",
    "I3CM_REGISTRY_TOKEN",
    "I3CM_TRUSTED_KEYS",
];

/// Highest number of `ExtraHosts` entries and of egress targets (10 fixed + 20 per deployment).
pub const MAX_EGRESS_TARGETS: usize = 30;
/// Highest number of tool containers per deployment.
pub const MAX_TOOLS: usize = 4;
/// Ports the egress gateway may forward.
pub const EGRESS_PORTS: [u16; 3] = [443, 465, 993];

/// Checks a create request given as neutral spec. Same verdict as through
/// [`crate::check_request`] for the equivalent HTTP request.
pub fn check_container_spec(
    state: &ProxyState,
    view: &RuntimeView,
    name: &str,
    spec: &ContainerSpec,
) -> Verdict {
    check_create(state, view, name, spec).map(|_| ()).into()
}

/// Checks a create request and returns the spec to forward (the rendered template).
pub fn check_create(
    state: &ProxyState,
    view: &RuntimeView,
    name: &str,
    spec: &ContainerSpec,
) -> Check<ContainerSpec> {
    let hc = spec.host();
    hard_rules(state, spec, &hc)?;

    // Labels.
    let Some(labels) = &spec.labels else {
        return deny("label.missing", "the container carries no labels");
    };
    check_label_keys(
        labels,
        &[
            LABEL_INSTANCE,
            LABEL_HOST,
            LABEL_DEPLOYMENT,
            LABEL_ROLE,
            LABEL_SPEC,
            LABEL_BLOCK,
        ],
        &[],
    )?;
    if labels[LABEL_INSTANCE] != state.instance.as_str() {
        return deny(
            "label.instance",
            "the instance label names another instance",
        );
    }
    if labels[LABEL_HOST] != state.host_label() {
        return deny("label.host", "the host label does not match the host");
    }
    let Some(deployment) = Deployment::parse(&labels[LABEL_DEPLOYMENT]) else {
        return deny("label.deployment", "invalid deployment label");
    };
    let Some(role) = Role::parse(&labels[LABEL_ROLE]) else {
        return deny("label.role", "unknown role");
    };
    if !is_lower_hex(&labels[LABEL_SPEC], 64) {
        return deny(
            "label.spec",
            "the spec label must be 64 lowercase hex digits",
        );
    }
    let Some(block) = parse_block(&labels[LABEL_BLOCK]) else {
        return deny("label.block", "invalid block label");
    };

    match &deployment {
        Deployment::Basis if !role.allowed_in_basis() => {
            return deny("role.deployment", format!("role {role} needs a deployment"));
        }
        Deployment::Id(_) if !role.allowed_in_deployment() => {
            return deny(
                "role.deployment",
                format!("role {role} belongs to the base set"),
            );
        }
        _ => {}
    }
    role_available(state, role)?;
    let tool_alias = check_name(state, &deployment, role, name)?;
    check_counts(state, view, &deployment, role)?;

    // Image decides the role.
    let image = check_image(state, spec, role)?;

    // UID block.
    check_block(state, view, &deployment, role, block, &hc)?;

    // Size class.
    let class = SizeClass::from_memory(hc.memory.unwrap_or(0)).ok_or_else(|| crate::Denial {
        code: "limits.class",
        detail: "memory limit is not one of the size classes".into(),
    })?;

    check_sysctls(role, &hc)?;
    let publish = check_ports(state, spec, &hc, role)?;
    let env = check_env(state, view, spec, role)?;
    let cmd = check_cmd(state, spec, role)?;
    let extra_hosts = check_extra_hosts(state, view, &deployment, role, &hc)?;
    let volumes = check_mounts(state, view, &deployment, role, block, &image, &hc, &cmd)?;
    check_networks(state, view, &deployment, role, spec)?;

    let free = FreeValues {
        role,
        deployment,
        spec_hash: labels[LABEL_SPEC].clone(),
        block,
        image: image.reference(),
        class,
        env,
        cmd,
        extra_hosts,
        publish,
        volumes,
        tool_alias,
    };
    let expected = render(state, &free)?;
    let got = spec.normalized();
    let want = expected.normalized();
    if let Some(path) = json::first_difference(&got, &want) {
        return deny(
            "template.mismatch",
            format!("{path} differs from the template of role {role}"),
        );
    }
    if free.spec_hash != crate::template::spec_hash(state, &free)? {
        return deny(
            "label.spec",
            "the spec label is not the hash of the filled-in template",
        );
    }
    Ok(expected)
}

fn non_empty(v: &Option<Value>) -> bool {
    v.as_ref().is_some_and(|v| !json::is_empty(v))
}

fn foreign_namespace(mode: &Option<String>) -> bool {
    mode.as_deref()
        .is_some_and(|m| m == "host" || m.starts_with("container:") || m.starts_with("ns:"))
}

/// Rules that hold for every role.
fn hard_rules(state: &ProxyState, spec: &ContainerSpec, hc: &HostConfig) -> Check {
    if spec.host_config.is_none() {
        return deny("limits.missing", "the container has no host config");
    }
    if hc.privileged == Some(true) {
        return deny("spec.privileged", "privileged containers are never allowed");
    }
    if non_empty(&hc.binds) {
        return deny("mount.bind", "host directories (Binds) are never allowed");
    }
    if non_empty(&hc.devices)
        || non_empty(&hc.device_requests)
        || non_empty(&hc.device_cgroup_rules)
    {
        return deny("spec.devices", "devices are never allowed");
    }
    if non_empty(&hc.dns) || non_empty(&hc.dns_options) || non_empty(&hc.dns_search) {
        return deny("spec.dns", "own DNS settings are never allowed");
    }
    if hc.publish_all_ports == Some(true) {
        return deny("port.publish_all", "PublishAllPorts is never allowed");
    }
    if hc.network_mode.as_deref() == Some("host")
        || hc
            .network_mode
            .as_deref()
            .is_some_and(|m| m.starts_with("container:") || m.starts_with("ns:"))
    {
        return deny(
            "network.host",
            "host or foreign network namespaces are never allowed",
        );
    }
    for (field, mode) in [
        ("PidMode", &hc.pid_mode),
        ("IpcMode", &hc.ipc_mode),
        ("UTSMode", &hc.uts_mode),
        ("UsernsMode", &hc.userns_mode),
        ("CgroupnsMode", &hc.cgroupns_mode),
    ] {
        if foreign_namespace(mode) {
            return deny(
                "namespace.host",
                format!("{field}: host or foreign namespaces are never allowed"),
            );
        }
    }
    let forbidden: [(&str, &Option<Value>); 21] = [
        ("VolumesFrom", &hc.volumes_from),
        ("Links", &hc.links),
        ("VolumeDriver", &hc.volume_driver),
        ("GroupAdd", &hc.group_add),
        ("OomScoreAdj", &hc.oom_score_adj),
        ("OomKillDisable", &hc.oom_kill_disable),
        ("StorageOpt", &hc.storage_opt),
        ("Runtime", &hc.runtime),
        ("Isolation", &hc.isolation),
        ("MaskedPaths", &hc.masked_paths),
        ("ReadonlyPaths", &hc.readonly_paths),
        ("ShmSize", &hc.shm_size),
        ("CgroupParent", &hc.cgroup_parent),
        ("Volumes", &spec.volumes),
        ("NetworkDisabled", &spec.network_disabled),
        ("MacAddress", &spec.mac_address),
        ("OnBuild", &spec.on_build),
        ("StopSignal", &spec.stop_signal),
        ("StopTimeout", &spec.stop_timeout),
        ("Shell", &spec.shell),
        ("Healthcheck", &spec.healthcheck),
    ];
    for (field, v) in forbidden {
        if non_empty(v) {
            return deny("spec.forbidden_field", format!("{field} must be empty"));
        }
    }
    if hc.cgroup.as_deref().is_some_and(|c| !c.is_empty()) {
        return deny("spec.forbidden_field", "Cgroup must be empty");
    }
    // Mounts: named volumes only, no options, never the runtime socket.
    for m in hc.mounts.iter().flatten() {
        let src = m.source.as_deref().unwrap_or("");
        let dst = m.target.as_deref().unwrap_or("");
        if [src, dst].iter().any(|p| {
            p.contains(".sock") || p.starts_with("/run/i3cm") || p.starts_with("/var/run/docker")
        }) {
            return deny("mount.socket", "the runtime socket is never mounted");
        }
        match m.r#type.as_deref() {
            Some("volume") => {}
            Some("bind") => {
                return deny("mount.bind", "bind mounts from the host are never allowed")
            }
            other => {
                return deny(
                    "mount.type",
                    format!("mount type {other:?} is not allowed (only named volumes)"),
                )
            }
        }
        if non_empty(&m.bind_options)
            || non_empty(&m.volume_options)
            || non_empty(&m.tmpfs_options)
            || non_empty(&m.consistency)
        {
            return deny("mount.options", "mount options are not allowed");
        }
        if src.contains('/') || src.contains(':') {
            return deny("mount.bind", "the source of a mount must be a volume name");
        }
    }
    for (target, opts) in hc.tmpfs.iter().flatten() {
        for opt in opts.split(',') {
            if matches!(opt, "exec" | "suid" | "dev") {
                return deny(
                    "tmpfs.options",
                    format!("tmpfs {target}: option {opt} is not allowed"),
                );
            }
        }
    }
    match &hc.security_opt {
        Some(opts) if opts.iter().any(|o| o == "no-new-privileges") => {
            if let Some(o) = opts.iter().find(|o| *o != "no-new-privileges") {
                return deny(
                    "security.opt",
                    format!("SecurityOpt {o:?} is not allowed; only no-new-privileges"),
                );
            }
        }
        _ => {
            return deny(
                "security.no_new_privileges",
                "SecurityOpt must be exactly no-new-privileges",
            )
        }
    }
    match hc.log_config.as_ref().and_then(|l| l.r#type.as_deref()) {
        Some("journald") => {
            return deny("log.journald", "the journald log driver is never allowed")
        }
        Some(t) if t == state.runtime.log_driver() => {}
        other => {
            return deny(
                "log.driver",
                format!(
                    "log driver {other:?} is not allowed; only {}",
                    state.runtime.log_driver()
                ),
            )
        }
    }
    if hc.readonly_rootfs != Some(true) {
        return deny(
            "spec.readonly_rootfs",
            "the root file system must be read-only",
        );
    }
    if hc.cap_drop.as_deref() != Some(&["ALL".to_string()][..]) {
        return deny("cap.drop", "CapDrop must be exactly ALL");
    }
    if hc.memory.unwrap_or(0) <= 0
        || hc.memory_swap.unwrap_or(0) <= 0
        || hc.nano_cpus.unwrap_or(0) <= 0
        || hc.pids_limit.unwrap_or(0) <= 0
        || hc.ulimits.as_ref().is_none_or(|u| u.is_empty())
    {
        return deny(
            "limits.missing",
            "memory, swap, CPU, process and file limits are required",
        );
    }
    if let Some(user) = &spec.user {
        if user.is_empty() {
            return deny("spec.user", "the user must be set");
        }
    } else {
        return deny("spec.user", "the user must be set");
    }
    Ok(())
}

fn role_available(state: &ProxyState, role: Role) -> Check {
    match role {
        Role::Proxy if !state.has_mode(Mode::Backend) || state.behind_proxy => deny(
            "role.not_in_mode",
            "the reverse proxy exists only in a backend without --behind-proxy",
        ),
        Role::Proxy if state.public_name.is_none() => {
            deny("role.not_in_mode", "the reverse proxy needs a public name")
        }
        Role::Ui if state.features.kernel_serves_ui => deny(
            "role.not_in_mode",
            "there is no ui container when the kernel serves the UI",
        ),
        Role::Assets if !state.features.assets => deny(
            "role.assets_open",
            "asset volumes are not decided yet; the role assets is not available",
        ),
        Role::Tool if !state.userns_blocks => deny(
            "role.no_isolation",
            "no tool container without a UID block per deployment",
        ),
        _ => Ok(()),
    }
}

/// Checks the name against the one name the labels imply; returns the alias of a tool.
fn check_name(
    state: &ProxyState,
    deployment: &Deployment,
    role: Role,
    name: &str,
) -> Check<Option<String>> {
    let p = state.prefix();
    let mismatch = || {
        deny(
            "name.mismatch",
            format!("container name {name:?} does not match its labels"),
        )
    };
    let one_shot = |base: String| -> bool {
        name.strip_prefix(&base)
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(|hex| is_lower_hex(hex, 8))
    };
    match (deployment, role) {
        (Deployment::Basis, r) if r.singleton_in_basis() => {
            if name == format!("{p}-basis-{r}") {
                Ok(None)
            } else {
                mismatch()
            }
        }
        // One-shot containers and helpers of the base set: `P-basis-<role>-<8 hex>`.
        (Deployment::Basis, r) => {
            if one_shot(format!("{p}-basis-{r}")) {
                Ok(None)
            } else {
                mismatch()
            }
        }
        // The secret helper of a deployment: `P-E-secret-<8 hex>`.
        (Deployment::Id(e), Role::Secret) => {
            if one_shot(format!("{p}-{}-secret", e.as_str())) {
                Ok(None)
            } else {
                mismatch()
            }
        }
        (Deployment::Id(e), Role::Tool) => {
            let Some(rest) = name.strip_prefix(&format!("{p}-{}-tool-", e.as_str())) else {
                return mismatch();
            };
            if is_tool_name(rest) {
                return Ok(Some(rest.to_string()));
            }
            if let Some((tool, n)) = rest.rsplit_once('-') {
                if is_tool_name(tool) && matches!(n, "1" | "2" | "3" | "4") {
                    return Ok(Some(rest.to_string()));
                }
            }
            mismatch()
        }
        (Deployment::Id(e), r) => {
            if name == format!("{p}-{}-{r}", e.as_str()) {
                Ok(None)
            } else {
                mismatch()
            }
        }
    }
}

fn check_counts(
    state: &ProxyState,
    view: &RuntimeView,
    deployment: &Deployment,
    role: Role,
) -> Check {
    let existing = view
        .containers
        .iter()
        .filter(|c| state.owns(&c.labels))
        .filter(|c| c.deployment() == Some(deployment.as_str()) && c.role() == Some(role))
        .count();
    let max = match (deployment, role) {
        (Deployment::Basis, r) if r.singleton_in_basis() => 1,
        (Deployment::Id(_), Role::Drone | Role::Egress | Role::Relay) => 1,
        (Deployment::Id(_), Role::Tool) => MAX_TOOLS,
        _ => usize::MAX,
    };
    if existing >= max {
        return deny(
            "role.exists",
            format!("role {role} already has {existing} container(s), at most {max}"),
        );
    }
    Ok(())
}

/// The image must lie under a trusted prefix and carry a digest that a verified list
/// releases for exactly this name.
pub(crate) fn check_released<'s>(
    state: &'s ProxyState,
    image: &crate::image::PinnedImage,
) -> Check<(
    &'s crate::state::TrustedRegistry,
    &'s crate::state::ImageRule,
)> {
    let Some(reg) = state.registry_for(&image.name) else {
        return deny(
            "image.untrusted_registry",
            format!("{} is not under a trusted registry prefix", image.name),
        );
    };
    let rule = match state.image_rule(&image.name, &image.digest) {
        Ok(rule) => rule,
        Err(false) => {
            return deny(
                "image.unknown",
                format!("{} is not in a verified list", image.name),
            )
        }
        Err(true) => {
            return deny(
                "image.digest",
                format!(
                    "this digest of {} is not released in a verified list",
                    image.name
                ),
            )
        }
    };
    if !state.list_current(&rule.source) {
        return deny(
            "list.expired",
            format!(
                "the list {} that releases {} is expired",
                rule.source.list_name(),
                image.name
            ),
        );
    }
    if rule.source != reg.source {
        return deny(
            "image.untrusted_registry",
            format!(
                "{} is released by a list that does not own its registry",
                image.name
            ),
        );
    }
    Ok((reg, rule))
}

/// Whether the choice or the previous choice of the state names this image (name and
/// digest, for any role).
pub(crate) fn in_choice(state: &ProxyState, image: &crate::image::PinnedImage) -> bool {
    state.release_images.as_ref().is_some_and(|v| {
        v.iter()
            .any(|r| r.name == image.name && r.digest == image.digest)
    })
}

/// An image of the choice or the previous choice holds on its own: the table of the list,
/// a withdrawn digest or set and an expired list do not touch it. Still checked: its
/// registry against the trusted prefixes.
pub(crate) fn check_chosen(state: &ProxyState, image: &crate::image::PinnedImage) -> Check {
    if state.registry_for(&image.name).is_none() {
        return deny(
            "image.untrusted_registry",
            format!("{} is not under a trusted registry prefix", image.name),
        );
    }
    Ok(())
}

/// The image of a container for a role: an image of the choice by the choice (role from
/// the choice), any other by the verified lists and the rule for the role.
pub(crate) fn check_pinned_for_role(
    state: &ProxyState,
    role: Role,
    image: &crate::image::PinnedImage,
) -> Check {
    if in_choice(state, image) {
        check_chosen(state, image)?;
        return check_role_image(state, role, image);
    }
    let (reg, rule) = check_released(state, image)?;
    let allowed = match &reg.source {
        Source::List(_) => role.allowed_for_own_list() && role != Role::Assets,
        Source::Org => true,
    } && rule.roles.contains(&role);
    if !allowed {
        return deny(
            "image.role",
            format!("image {} may not take the role {role}", image.name),
        );
    }
    check_role_image(state, role, image)
}

fn check_image(
    state: &ProxyState,
    spec: &ContainerSpec,
    role: Role,
) -> Check<crate::image::PinnedImage> {
    let Some(reference) = &spec.image else {
        return deny("image.missing", "no image");
    };
    let image = parse_pinned(reference)?;
    if in_choice(state, &image) {
        check_chosen(state, &image)?;
        check_role_image(state, role, &image)?;
        return Ok(image);
    }
    let (reg, rule) = check_released(state, &image)?;
    let allowed = match &reg.source {
        // Until asset volumes are decided, an image of a list of one's own never takes the
        // role `assets`.
        Source::List(_) => role.allowed_for_own_list() && role != Role::Assets,
        Source::Org => true,
    } && rule.roles.contains(&role);
    if !allowed {
        return deny(
            "image.role",
            format!("image {} may not take the role {role}", image.name),
        );
    }
    check_role_image(state, role, &image)?;
    Ok(image)
}

/// The roles a release names take only the image of the chosen release or of the previous
/// choice, not any image of the list with that role.
pub(crate) fn check_role_image(
    state: &ProxyState,
    role: Role,
    image: &crate::image::PinnedImage,
) -> Check {
    // The helpers take the image the choice names for the role they run with: kernel-cli
    // and pkg that of kernel, db-cli that of db, secret and relay that of drone, egress its
    // own entry if the release names one, otherwise that of drone. Without images in the
    // state of the proxy no image of these roles is allowed. (`None` is the controller's
    // mirror for rendering, which checks no release.)
    let Some(named) = state.release_images.as_ref() else {
        return Ok(());
    };
    let wanted = match role {
        Role::Db | Role::Kernel | Role::Ui | Role::Proxy | Role::Drone | Role::Runner => role,
        Role::KernelCli | Role::Pkg => Role::Kernel,
        Role::DbCli => Role::Db,
        Role::Secret | Role::Relay => Role::Drone,
        Role::Egress if named.iter().any(|r| r.role == Role::Egress) => Role::Egress,
        Role::Egress => Role::Drone,
        Role::Tool | Role::Assets => return Ok(()),
    };
    if !named
        .iter()
        .any(|r| r.role == wanted && r.name == image.name && r.digest == image.digest)
    {
        return deny(
            "image.not_in_release",
            format!(
                "neither the chosen nor the previous release names {} for the role {role}",
                image.name
            ),
        );
    }
    Ok(())
}

/// What the proxy read with `inspect` before a start.
#[derive(Debug, Clone, Default)]
pub struct StartFacts {
    /// `State.StartedAt` is the zero time (or missing).
    pub never_started: bool,
    /// `State.Status`.
    pub status: String,
    /// `Config.Image`, the reference given at the create.
    pub image: String,
    /// `Config.Cmd`.
    pub cmd: Vec<String>,
    /// Volume mounts: source, target, read only.
    pub mounts: Vec<(String, String, bool)>,
}

/// The check of a start (`POST /containers/{id}/start`), after the request rules: for every
/// role the image against the choice and the previous choice; for one-shot roles also never
/// started (`start.once`) and the checks of the create against the state of now (command and
/// pair, writable backup volume).
pub fn check_start(state: &ProxyState, role: Role, facts: &StartFacts) -> Check {
    if role.once()
        && !(facts.never_started && (facts.status == "created" || facts.status == "configured"))
    {
        return deny(
            "start.once",
            format!("a container of role {role} starts only once"),
        );
    }
    let image = parse_pinned(&facts.image)?;
    check_pinned_for_role(state, role, &image)?;
    match role {
        Role::KernelCli => {
            let parsed = parse_kernel_command(&facts.cmd)?;
            check_kernel_command(state, &parsed)?;
        }
        Role::DbCli => {
            let p = state.prefix();
            let Some(cmd) = DbCommand::from_argv(&p, &facts.cmd) else {
                return deny(
                    "cli.command_not_allowed",
                    "db-cli command is not in the fixed list",
                );
            };
            for (src, _, _) in &facts.mounts {
                if let Some(VolumeKind::Backup(_)) = classify_volume(&p, src) {
                    if cmd.backup_access() == BackupAccess::Write
                        && state.backup_open.as_deref() != Some(src.as_str())
                    {
                        return deny(
                            "backup.not_open",
                            "only the open backup volume may be written",
                        );
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Block 0 carries the base set; block 1 the fillers `runner` and `assets`.
fn basis_block(role: Role) -> u32 {
    match role {
        Role::Runner | Role::Assets => FILLER_BLOCK,
        _ => 0,
    }
}

/// Block of the fillers `runner` and `assets` (deployment `basis`).
pub const FILLER_BLOCK: u32 = 1;
/// Lowest block of a deployment.
pub const FIRST_DEPLOYMENT_BLOCK: u32 = 2;

fn check_block(
    state: &ProxyState,
    view: &RuntimeView,
    deployment: &Deployment,
    role: Role,
    block: u32,
    hc: &HostConfig,
) -> Check {
    if block > state.block_limit {
        return deny(
            "block.out_of_range",
            "block number exceeds the host's range",
        );
    }
    match deployment {
        Deployment::Basis => {
            let want = basis_block(role);
            if block != want {
                return deny(
                    "block.mismatch",
                    format!("role {role} of the base set uses block {want}"),
                );
            }
        }
        Deployment::Id(e) => {
            let Some(known) = state.block_of(e) else {
                return deny(
                    "deployment.unknown",
                    "the deployment is not known to the proxy",
                );
            };
            if block < FIRST_DEPLOYMENT_BLOCK || block != known {
                return deny(
                    "block.mismatch",
                    "the block does not belong to this deployment",
                );
            }
            let clash = view.containers.iter().any(|c| {
                c.labels.get(LABEL_BLOCK).and_then(|b| parse_block(b)) == Some(block)
                    && (c.labels.get(LABEL_INSTANCE).map(String::as_str)
                        != Some(state.instance.as_str())
                        || c.deployment() != Some(e.as_str()))
            });
            if clash {
                return deny(
                    "block.in_use",
                    "another deployment of this runtime carries the same block",
                );
            }
        }
    }
    let mode = hc.userns_mode.as_deref().unwrap_or("");
    if state.userns_blocks {
        if mode != userns_value(block) {
            return deny(
                "userns.mismatch",
                "UsernsMode must be the block of the deployment",
            );
        }
    } else if !mode.is_empty() {
        return deny(
            "userns.unsupported",
            "UsernsMode is not used on this runtime",
        );
    }
    Ok(())
}

/// Exactly two sysctls exist: `ip_unprivileged_port_start=80` for `proxy` and `=443` for
/// `egress`, each alone. Everything else is denied.
fn check_sysctls(role: Role, hc: &HostConfig) -> Check {
    let Some(s) = &hc.sysctls else { return Ok(()) };
    if s.is_empty() {
        return Ok(());
    }
    let want = match role {
        Role::Proxy => Some("80"),
        Role::Egress => Some("443"),
        _ => None,
    };
    let ok = want.is_some_and(|w| {
        s.len() == 1 && s.get(UNPRIVILEGED_PORT_SYSCTL).map(String::as_str) == Some(w)
    });
    if ok {
        Ok(())
    } else {
        deny(
            "sysctl.not_allowed",
            format!("sysctls are not allowed for role {role} (only the port sysctl for proxy and egress)"),
        )
    }
}

/// Whether the role may publish the local UI port in at least one of the current modes.
fn may_publish_local(state: &ProxyState, role: Role) -> bool {
    let local_mode =
        state.has_mode(Mode::Single) || (state.has_mode(Mode::Backend) && state.behind_proxy);
    match role {
        Role::Kernel => local_mode && state.features.kernel_serves_ui,
        Role::Ui => local_mode && !state.features.kernel_serves_ui,
        _ => false,
    }
}

/// The `HostIp` of the entrance's ports: empty with `backend` among the modes and not behind a
/// proxy, otherwise `127.0.0.1`.
pub fn proxy_host_ip(state: &ProxyState) -> &'static str {
    if state.has_mode(Mode::Backend) && !state.behind_proxy {
        ""
    } else {
        "127.0.0.1"
    }
}

fn check_ports(
    state: &ProxyState,
    spec: &ContainerSpec,
    hc: &HostConfig,
    role: Role,
) -> Check<bool> {
    let bindings: Vec<(&String, &crate::spec::PortBinding)> = hc
        .port_bindings
        .iter()
        .flatten()
        .flat_map(|(k, v)| v.iter().map(move |b| (k, b)))
        .collect();
    let exposed = spec.exposed_ports.as_ref().is_some_and(|e| !e.is_empty());
    if bindings.is_empty() {
        if exposed && role != Role::Kernel && role != Role::Ui {
            return deny("port.not_allowed", format!("role {role} exposes no ports"));
        }
        return Ok(false);
    }
    match role {
        Role::Kernel | Role::Ui => {
            if !may_publish_local(state, role) {
                return deny(
                    "port.not_allowed",
                    format!("role {role} publishes no port in this mode"),
                );
            }
            let cport = if role == Role::Kernel {
                KERNEL_PORT
            } else {
                UI_CONTAINER_PORT
            };
            let ok = bindings.len() == 1 && *bindings[0].0 == format!("{cport}/tcp");
            if !ok {
                return deny("port.not_allowed", "only the UI port may be published");
            }
            let b = bindings[0].1;
            if b.host_ip.as_deref() != Some("127.0.0.1") {
                return deny("port.host_ip", "the UI port is published on 127.0.0.1 only");
            }
            if b.host_port.as_deref() != Some(state.port.to_string().as_str()) {
                return deny("port.not_allowed", "port outside the selection");
            }
            Ok(true)
        }
        Role::Proxy => {
            // `HostIp` is mandatory: empty (every address) only for a public entrance
            // (`backend` among the modes, not behind a proxy), otherwise `127.0.0.1`.
            let public = state.has_mode(Mode::Backend) && !state.behind_proxy;
            let wanted = proxy_host_ip(state);
            for (_, b) in &bindings {
                match b.host_ip.as_deref() {
                    Some(ip) if ip == wanted => {}
                    _ => {
                        return deny(
                            "port.host_ip",
                            if public {
                                "the entrance is published with an empty HostIp"
                            } else {
                                "the entrance is published on 127.0.0.1 only"
                            },
                        )
                    }
                }
                let p = b.host_port.as_deref().unwrap_or("");
                if p != state.http_port.to_string() && p != state.https_port.to_string() {
                    return deny("port.not_allowed", "port outside the selection");
                }
            }
            Ok(false)
        }
        _ => deny("port.not_allowed", format!("role {role} publishes no port")),
    }
}

/// Free environment keys of `kernel` and `kernel-cli`.
const KERNEL_FREE_ENV: [&str; 5] = [
    "I3CM_DATABASE_URL",
    "I3CM_PUBLIC_URL",
    "I3CM_TRUSTED_PROXIES",
    "I3CM_SOLO_PEERS",
    "I3CM_TIMEZONE",
];

/// The free environment value of the reverse proxy: its public name.
const PROXY_NAME_ENV: &str = "I3CM_PUBLIC_NAME";

fn check_env(
    state: &ProxyState,
    view: &RuntimeView,
    spec: &ContainerSpec,
    role: Role,
) -> Check<Vec<String>> {
    let env = spec.env.clone().unwrap_or_default();
    let mut keys = std::collections::HashSet::new();
    for entry in &env {
        let Some((k, _)) = entry.split_once('=') else {
            return deny("env.invalid", "environment entries must be KEY=value");
        };
        if !keys.insert(k.to_string()) {
            return deny("env.duplicate", format!("{k} is set twice"));
        }
        if FORBIDDEN_ENV.contains(&k) {
            return deny("env.forbidden", format!("{k} is never set"));
        }
        if (k == "I3CM_ALLOW_DEVELOPMENT" || k == "I3CM_DEV_HTTP") && !state.development {
            return deny(
                "env.development",
                format!("{k} is only allowed on a development instance"),
            );
        }
    }
    let mut free = Vec::new();
    match role {
        Role::Kernel | Role::KernelCli => {
            for key in KERNEL_FREE_ENV {
                let Some(value) = spec.env_var(key) else {
                    let required = key == "I3CM_DATABASE_URL"
                        || (key == "I3CM_PUBLIC_URL" && role == Role::Kernel);
                    if required {
                        return deny("env.missing", format!("{key} is required"));
                    }
                    continue;
                };
                match key {
                    "I3CM_DATABASE_URL" => check_database_url(state, value)?,
                    "I3CM_PUBLIC_URL" => check_public_url(state, value)?,
                    "I3CM_TRUSTED_PROXIES" => check_basis_subnet(state, view, key, value)?,
                    "I3CM_SOLO_PEERS" => {
                        if !state.modes.contains(&crate::state::Mode::Single) {
                            return deny(
                                "env.solo_peers",
                                "I3CM_SOLO_PEERS belongs to the profile single only",
                            );
                        }
                        check_basis_subnet(state, view, key, value)?
                    }
                    "I3CM_TIMEZONE" => {
                        if !is_time_zone(value) {
                            return deny("env.timezone", "invalid time zone");
                        }
                    }
                    _ => unreachable!(),
                }
                free.push(format!("{key}={value}"));
            }
        }
        Role::Proxy => {
            let public = state.public_name.as_deref().unwrap_or("");
            match spec.env_var(PROXY_NAME_ENV) {
                Some(v) if v == public => free.push(format!("{PROXY_NAME_ENV}={v}")),
                _ => {
                    return deny(
                        "env.public_name",
                        "the public name must match the proxy state",
                    )
                }
            }
        }
        _ => {}
    }
    Ok(free)
}

/// `postgresql://i3cm:<32 [A-Za-z0-9]>@P-basis-db:5432/i3cm`.
fn check_database_url(state: &ProxyState, value: &str) -> Check {
    let p = state.prefix();
    let ok = value
        .strip_prefix("postgresql://i3cm:")
        .and_then(|r| r.strip_suffix(&format!("@{p}-basis-db:5432/i3cm")))
        .is_some_and(|pw| pw.len() == 32 && pw.bytes().all(|c| c.is_ascii_alphanumeric()));
    if ok {
        Ok(())
    } else {
        deny(
            "env.database_url",
            "I3CM_DATABASE_URL does not have the fixed form",
        )
    }
}

// `http://localhost:<port>` only while `single` is one of the modes; `https://<publicName>`
// only when a public name is set (build rules of the specification).
fn check_public_url(state: &ProxyState, value: &str) -> Check {
    let local = format!("http://localhost:{}", state.port);
    if state.has_mode(Mode::Single) && value == local {
        return Ok(());
    }
    if let Some(public) = &state.public_name {
        if value == format!("https://{public}") {
            return Ok(());
        }
    }
    deny(
        "env.public_url",
        "I3CM_PUBLIC_URL is not one of the allowed values",
    )
}

/// `I3CM_TRUSTED_PROXIES` and `I3CM_SOLO_PEERS`: exactly the subnet of the instance's own
/// `P-basis`, as the runtime reports it. Only `kernel`, `proxy` and `ui` are ever attached to
/// that network (see `check_networks`), so the subnet names the entrance and the gateway of
/// the host, never a deployment or a one-shot container. Not an address: the address of the
/// entrance is known only after it runs, while the kernel needs the value when it is created.
fn check_basis_subnet(state: &ProxyState, view: &RuntimeView, key: &str, value: &str) -> Check {
    let basis = format!("{}-basis", state.prefix());
    let subnet = view
        .network(&basis)
        .filter(|n| state.owns(&n.labels) && n.name == basis)
        .and_then(|n| n.subnet.clone());
    match subnet {
        Some(sn) if sn == value => Ok(()),
        _ => deny(
            if key == "I3CM_SOLO_PEERS" {
                "env.solo_peers"
            } else {
                "env.trusted_proxies"
            },
            format!("{key} is not the subnet of the network {basis}"),
        ),
    }
}

fn check_cmd(state: &ProxyState, spec: &ContainerSpec, role: Role) -> Check<Vec<String>> {
    let cmd = spec.cmd.clone().unwrap_or_default();
    match role {
        Role::KernelCli => {
            let parsed = parse_kernel_command(&cmd)?;
            check_kernel_command(state, &parsed)?;
            Ok(cmd)
        }
        Role::DbCli => {
            if DbCommand::from_argv(&state.prefix(), &cmd).is_none() {
                return deny(
                    "cli.command_not_allowed",
                    "db-cli command is not in the fixed list",
                );
            }
            Ok(cmd)
        }
        Role::Egress => {
            check_egress_cmd(&cmd)?;
            Ok(cmd)
        }
        Role::Relay => {
            let expected = format!("{}-basis-kernel:{KERNEL_PORT}", state.prefix());
            let to = cmd
                .iter()
                .position(|a| a == "--to")
                .and_then(|i| cmd.get(i + 1));
            if to.map(String::as_str) != Some(expected.as_str()) {
                return deny("relay.target", "the relay forwards only to the kernel");
            }
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

/// `egress --allow <name>:<port> ...`, at most 30 targets, ports 443/465/993.
// One `--allow` per target (build rules of the specification).
fn check_egress_cmd(cmd: &[String]) -> Check {
    let Some((first, rest)) = cmd.split_first() else {
        return deny("egress.target", "egress command missing");
    };
    if first != "egress" || !rest.len().is_multiple_of(2) {
        return deny(
            "egress.target",
            "egress command must be: egress --allow <name>:<port> ...",
        );
    }
    let mut seen = std::collections::HashSet::new();
    for pair in rest.chunks(2) {
        if pair[0] != "--allow" {
            return deny("egress.target", "only --allow is accepted");
        }
        let Some((host, port)) = pair[1].rsplit_once(':') else {
            return deny("egress.target", "target must be <name>:<port>");
        };
        if !is_fqdn(host) {
            return deny("egress.target", format!("{host:?} is not a full host name"));
        }
        let ok_port = port
            .parse::<u16>()
            .ok()
            .filter(|p| port.bytes().all(|c| c.is_ascii_digit()) && EGRESS_PORTS.contains(p));
        if ok_port.is_none() {
            return deny("egress.target", "egress ports are 443, 465 and 993 only");
        }
        if !seen.insert(pair[1].clone()) {
            return deny("egress.target", "duplicate egress target");
        }
    }
    if seen.len() > MAX_EGRESS_TARGETS {
        return deny("egress.too_many", "at most 30 egress targets");
    }
    Ok(())
}

fn check_extra_hosts(
    state: &ProxyState,
    view: &RuntimeView,
    deployment: &Deployment,
    role: Role,
    hc: &HostConfig,
) -> Check<Vec<String>> {
    let hosts = hc.extra_hosts.clone().unwrap_or_default();
    if hosts.is_empty() {
        return Ok(hosts);
    }
    let Deployment::Id(e) = deployment else {
        return deny(
            "extra_hosts.not_allowed",
            format!("role {role} has no ExtraHosts"),
        );
    };
    if !matches!(role, Role::Drone | Role::Tool) {
        return deny(
            "extra_hosts.not_allowed",
            format!("role {role} has no ExtraHosts"),
        );
    }
    if hosts.len() > MAX_EGRESS_TARGETS {
        return deny("extra_hosts.too_many", "at most 30 ExtraHosts entries");
    }
    let inner = format!("{}-{}-innen", state.prefix(), e.as_str());
    let egress_ip = view
        .containers
        .iter()
        .filter(|c| state.owns(&c.labels))
        .find(|c| c.deployment() == Some(e.as_str()) && c.role() == Some(Role::Egress))
        .and_then(|c| c.addresses.get(&inner));
    let Some(egress_ip) = egress_ip else {
        return deny(
            "extra_hosts.target",
            "no egress container of this deployment to point at",
        );
    };
    for h in &hosts {
        let Some((name, ip)) = h.split_once(':') else {
            return deny(
                "extra_hosts.invalid",
                "ExtraHosts entries must be <name>:<address>",
            );
        };
        if !is_fqdn(name) {
            return deny(
                "extra_hosts.invalid",
                format!("{name:?} is not a full host name"),
            );
        }
        if ip != egress_ip {
            return deny(
                "extra_hosts.target",
                "ExtraHosts may only point at the egress container of the same deployment",
            );
        }
    }
    Ok(hosts)
}

#[allow(clippy::too_many_arguments)]
fn check_mounts(
    state: &ProxyState,
    view: &RuntimeView,
    deployment: &Deployment,
    role: Role,
    block: u32,
    image: &crate::image::PinnedImage,
    hc: &HostConfig,
    cmd: &[String],
) -> Check<Vec<VolumeChoice>> {
    let p = state.prefix();
    let mut choices = Vec::new();
    for m in hc.mounts.iter().flatten() {
        let src = m.source.as_deref().unwrap_or("");
        let target = m.target.as_deref().unwrap_or("");
        let read_only = m.read_only.unwrap_or(false);
        let Some(v) = view.volume(src).filter(|v| state.owns(&v.labels)) else {
            return deny(
                "mount.foreign",
                format!("volume {src:?} does not belong to this instance"),
            );
        };
        let Some(kind) = classify_volume(&p, src) else {
            return deny(
                "mount.foreign",
                format!("volume {src:?} is not a volume of this instance"),
            );
        };
        let owner = kind.owner();
        if v.labels.get(LABEL_DEPLOYMENT).map(String::as_str) != Some(owner.as_str()) {
            return deny(
                "mount.foreign",
                format!("volume {src:?} carries another deployment"),
            );
        }
        if let Deployment::Id(_) = owner {
            if &owner != deployment {
                return deny(
                    "mount.foreign",
                    format!("volume {src:?} belongs to another deployment"),
                );
            }
            if v.labels.get(LABEL_BLOCK).and_then(|b| parse_block(b)) != Some(block) {
                return deny(
                    "mount.foreign",
                    format!("volume {src:?} carries another block"),
                );
            }
        }
        let e: Option<&DeploymentId> = match deployment {
            Deployment::Id(e) => Some(e),
            Deployment::Basis => None,
        };
        let allowed = match (role, &kind) {
            (Role::Db, VolumeKind::PgData | VolumeKind::BasisSecret) => true,
            (Role::Kernel, VolumeKind::Modules | VolumeKind::Data | VolumeKind::Pkg) => true,
            (Role::KernelCli, VolumeKind::Modules | VolumeKind::Data | VolumeKind::Pkg) => true,
            (Role::KernelCli, VolumeKind::BasisOut) => state.features.cli_out && target == OUT_DIR,
            (Role::Proxy, VolumeKind::Certs) => true,
            (Role::DbCli, VolumeKind::BasisSecret | VolumeKind::Data | VolumeKind::Modules) => true,
            (Role::DbCli, VolumeKind::Backup(_)) => target == BACKUP_DIR,
            (Role::Pkg, VolumeKind::Pkg) => true,
            (Role::Secret, VolumeKind::BasisSecret) => e.is_none(),
            (Role::Secret, VolumeKind::DeploymentSecret(x)) => Some(x) == e,
            (Role::Runner, VolumeKind::Runner(h)) | (Role::Assets, VolumeKind::Assets(h)) => {
                target == TARGET_DIR && image.digest.starts_with(h.as_str())
            }
            (Role::Drone, VolumeKind::DeploymentSecret(x) | VolumeKind::DeploymentData(x)) => {
                Some(x) == e
            }
            (Role::Tool, VolumeKind::Runner(_)) => target == RUNNER_DIR,
            (Role::Tool, VolumeKind::Assets(_)) => {
                state.features.assets
                    && target
                        .strip_prefix(&format!("{ASSETS_DIR}/"))
                        .is_some_and(|n| {
                            is_tool_name(n) || n.bytes().all(|c| c.is_ascii_lowercase())
                        })
            }
            _ => false,
        };
        if !allowed {
            return deny(
                "mount.not_allowed",
                format!("volume {src:?} may not be mounted in role {role}"),
            );
        }
        if matches!(kind, VolumeKind::Runner(_) | VolumeKind::Assets(_))
            && role == Role::Tool
            && !read_only
        {
            return deny(
                "mount.writable",
                "runner and asset volumes are read-only in a tool",
            );
        }
        if let VolumeKind::Backup(_) = kind {
            let access = DbCommand::from_argv(&p, cmd)
                .map(|c| c.backup_access())
                .unwrap_or(BackupAccess::None);
            if access == BackupAccess::Write && state.backup_open.as_deref() != Some(src) {
                return deny(
                    "backup.not_open",
                    "only the open backup volume may be written",
                );
            }
        }
        let choosable = match role {
            Role::KernelCli => target == OUT_DIR,
            Role::DbCli => target == BACKUP_DIR,
            Role::Runner | Role::Assets => target == TARGET_DIR,
            Role::Drone => target == DRONE_DATA_DIR,
            Role::Tool => true,
            _ => false,
        };
        if choosable {
            choices.push(VolumeChoice {
                source: src.to_string(),
                target: target.to_string(),
            });
        }
    }
    Ok(choices)
}

fn check_networks(
    state: &ProxyState,
    view: &RuntimeView,
    deployment: &Deployment,
    role: Role,
    spec: &ContainerSpec,
) -> Check {
    let p = state.prefix();
    for name in spec.network_names().into_iter().filter(|n| n != "none") {
        let Some(n) = view.network(&name).filter(|n| state.owns(&n.labels)) else {
            return deny(
                "network.foreign",
                format!("network {name:?} does not belong to this instance"),
            );
        };
        let Some(kind) = classify_network(&p, &n.name) else {
            return deny(
                "network.foreign",
                format!("network {name:?} is not a network of this instance"),
            );
        };
        if n.name != name {
            return deny("network.foreign", "networks are named, not given by id");
        }
        let owner = kind.owner();
        if n.labels.get(LABEL_DEPLOYMENT).map(String::as_str) != Some(owner.as_str()) {
            return deny(
                "network.foreign",
                format!("network {name:?} carries another deployment"),
            );
        }
        if let Deployment::Id(_) = owner {
            if &owner != deployment {
                return deny(
                    "network.foreign",
                    format!("network {name:?} belongs to another deployment"),
                );
            }
        }
        let allowed = matches!(
            (role, &kind),
            (Role::Db, NetworkKind::Db)
                | (
                    Role::Kernel,
                    NetworkKind::Db | NetworkKind::Basis | NetworkKind::Ctl | NetworkKind::Relay
                )
                | (Role::KernelCli | Role::DbCli, NetworkKind::Db)
                | (Role::Proxy | Role::Ui, NetworkKind::Basis)
                | (Role::Drone | Role::Tool, NetworkKind::Inner(_))
                | (Role::Egress, NetworkKind::Inner(_) | NetworkKind::Outer(_))
                | (Role::Relay, NetworkKind::Inner(_) | NetworkKind::Relay)
        );
        if !allowed {
            return deny(
                "network.not_allowed",
                format!("network {name:?} is not allowed for role {role}"),
            );
        }
    }
    Ok(())
}
