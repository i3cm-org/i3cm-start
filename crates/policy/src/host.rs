//! What the host's container runtime must offer: containers without root, or root only inside
//! the VM of Docker Desktop or of a podman machine.
//!
//! The rule is one function, the same in the starter and in the controller. It sees only the
//! runtime's socket and what the runtime says there about itself, never the person's operating
//! system. So it does not ask "is there a VM?" (every rented server has one), but: is the
//! runtime rootless, or does it identify itself as one of two named products whose VM serves
//! only to run containers? Three inputs, read in this order and no further than needed:
//!
//! 1. `/version` (the kind): Podman when `Components` names `Podman Engine`, else Docker.
//! 2. The compatible `/info`: `SecurityOptions`, `OperatingSystem`, `Name`, `OSType`.
//! 3. Only for Podman without `name=rootless`: `host.distribution` of `GET /v1.44/libpod/info`
//!    (`distribution` and `variant`), read by the proxy and handed on as two strings.
//!
//! Anything half, contradictory or unreadable counts as root on the host and is refused. The
//! check rests on what the runtime says about itself: it protects the host from a mistake,
//! not from a runtime that lies.

use serde_json::Value;

/// The two runtimes whose root stays inside their own VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vm {
    /// Docker Desktop (macOS, Windows, Linux): its daemon runs as root inside its VM.
    DockerDesktop,
    /// Podman in rootful mode inside a podman machine whose image says
    /// `variant: podman-machine-os`.
    PodmanMachine,
}

impl Vm {
    /// The name of the product in the report.
    pub fn product(self) -> &'static str {
        match self {
            Vm::DockerDesktop => "docker-desktop",
            Vm::PodmanMachine => "podman-machine",
        }
    }
}

/// Why a runtime counts as root on the host; the fields carry the values the message names
/// (already cut and cleaned with [`shown`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// Docker as root that does not identify itself as Docker Desktop.
    Docker {
        /// `OperatingSystem`, as shown.
        operating_system: String,
        /// `Name`, as shown.
        name: String,
    },
    /// Docker whose answer is half Docker Desktop: one field matches, another does not.
    DockerContradictory {
        /// The field that matches and its value, as shown.
        matching: (&'static str, String),
        /// The field that does not match and its value, as shown.
        other: (&'static str, String),
        /// What Docker Desktop says in the field that does not match.
        expected: &'static str,
    },
    /// Docker that says `OSType: windows`: it runs Windows containers.
    WindowsContainers,
    /// Podman in rootful mode that does not identify itself as a podman machine.
    Podman {
        /// `host.distribution.distribution`, as shown.
        distribution: String,
        /// `host.distribution.variant`, as shown.
        variant: String,
    },
    /// Podman in rootful mode whose distribution could not be read (the code of the proxy, or
    /// what went wrong).
    PodmanUnreadable(String),
}

/// How the runtime runs, as far as the rule cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeClass {
    /// Without root (Podman or Docker): allowed.
    Rootless,
    /// With root, but only inside the VM of one of the two named products: allowed, with the
    /// notice `runtime.root_in_vm`.
    RootInVm(Vm),
    /// With root on the host, or not known to be otherwise: refused (`runtime.root_socket`).
    Root(Why),
}

/// What the proxy hands on from `host.distribution` of `GET /v1.44/libpod/info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    /// `ID` of `/etc/os-release` where Podman runs (`fedora`).
    pub distribution: String,
    /// `VARIANT_ID` (`podman-machine-os`); `""` when the answer names none.
    pub variant: String,
}

/// The one path of the libpod API the proxy reads itself, always with the version prefix
/// (without it the path does not exist on Podman).
pub const LIBPOD_INFO: &str = "/v1.44/libpod/info";

/// Longest value of the runtime that is handed on or shown.
pub const MAX_VALUE: usize = 64;

/// The code of the refusal.
pub const ROOT_SOCKET: &str = "runtime.root_socket";

/// The code of the notice for a runtime with root inside a VM.
pub const ROOT_IN_VM: &str = "runtime.root_in_vm";

/// The code of the notice for Docker: the runtime checks no signatures.
pub const NO_SIGNATURE_CHECK: &str = "runtime.no_signature_check";

/// The proxy's answer to `GET /i3cm/runtime-distribution` on a runtime that is not Podman.
pub const NOT_PODMAN: &str = "runtime.not_podman";

/// The proxy's answer when `GET /v1.44/libpod/info` gave nothing readable.
pub const DISTRIBUTION_UNREADABLE: &str = "runtime.distribution_unreadable";

/// The proxy's answer to `GET /i3cm/runtime-ids` when the answer named no ID mappings.
pub const IDS_UNREADABLE: &str = "runtime.ids_unreadable";

/// The code of the wait for too few subordinate IDs.
pub const SUBORDINATE_IDS: &str = "runtime.subordinate_ids";

/// Subordinate UIDs, and as many GIDs, the base set needs: one block.
pub const IDS_NEEDED: u64 = 65_536;

/// How many subordinate IDs a rootless Podman can map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubordinateIds {
    /// UIDs beyond the user's own.
    pub uids: u64,
    /// GIDs beyond the user's own.
    pub gids: u64,
}

impl SubordinateIds {
    /// Whether the base set can start.
    pub fn enough(&self) -> bool {
        self.uids >= IDS_NEEDED && self.gids >= IDS_NEEDED
    }

    /// What is missing.
    pub fn detail(&self) -> String {
        format!(
            "the user of the runtime has {} subordinate UIDs and {} subordinate GIDs; the base \
             set needs {IDS_NEEDED} of each, otherwise no container starts",
            self.uids, self.gids
        )
    }
}

/// The next step of [`SUBORDINATE_IDS`].
pub fn subordinate_ids_next() -> String {
    "as root on the host, give the user a further range: usermod --add-subuids <first>-<last> \
     --add-subgids <first>-<last> <user> (not overlapping the range of any other user; in an LXC \
     container the host must hand in a larger range first); then as the user podman system \
     migrate, restart the service behind the socket (systemctl --user restart podman.socket \
     podman.service), and start i3cm-start again"
        .into()
}

/// Reads `host.idMappings` of `GET /v1.44/libpod/info`: the sizes of `uidmap` and `gidmap`
/// without container id 0, which is the user itself. Anything but two lists of entries with
/// `container_id` and `size` as numbers is unreadable.
pub fn subordinate_ids_from_libpod(v: &Value) -> Result<SubordinateIds, String> {
    let count = |name: &str| -> Result<u64, String> {
        let unreadable = || format!("host.idMappings.{name} is not a list of ID ranges");
        let mut total = 0u64;
        let list = v["host"]["idMappings"][name]
            .as_array()
            .filter(|l| !l.is_empty())
            .ok_or_else(unreadable)?;
        for e in list {
            let first = e["container_id"].as_u64().ok_or_else(unreadable)?;
            let size = e["size"].as_u64().ok_or_else(unreadable)?;
            total = total.saturating_add(size.saturating_sub(u64::from(first == 0)));
        }
        Ok(total)
    };
    Ok(SubordinateIds {
        uids: count("uidmap")?,
        gids: count("gidmap")?,
    })
}

/// Whether `SecurityOptions` of the compatible `/info` has an entry whose first field (up to
/// the first comma) is exactly `name=rootless`. Anything else (no list, another type,
/// `rootless` elsewhere in the answer) means no.
pub fn reports_rootless(info: &Value) -> bool {
    info["SecurityOptions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|o| o.split(',').next() == Some("name=rootless"))
}

/// Cuts a value of the runtime to its first [`MAX_VALUE`] characters (the reading of the
/// proxy: a longer value is cut, not refused).
pub fn cut(v: &str) -> String {
    v.chars().take(MAX_VALUE).collect()
}

/// A value of the runtime as it may appear in an output line: at most [`MAX_VALUE`]
/// characters, and every character outside `[A-Za-z0-9 ._()/-]` becomes `?` (a line stays one
/// line, no control character passes).
pub fn shown(v: &str) -> String {
    v.chars()
        .take(MAX_VALUE)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '(' | ')' | '/' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// A field of an answer for the message: the shown string in quotes, or what it is instead.
fn field(v: &Value) -> String {
    match v {
        Value::String(s) => format!("\"{}\"", shown(s)),
        Value::Null => "(missing)".into(),
        _ => "(not a string)".into(),
    }
}

/// Reads `host.distribution` of `GET /v1.44/libpod/info` strictly by type: `host.distribution`
/// is an object, `distribution` a string, `variant` a string or absent (then `""`). A number,
/// an object or `null` in one of these places is unreadable. Both values are cut to
/// [`MAX_VALUE`] characters. Nothing else of the answer is read.
pub fn distribution_from_libpod(v: &Value) -> Result<Distribution, String> {
    let Some(d) = v
        .get("host")
        .and_then(|h| h.get("distribution"))
        .and_then(Value::as_object)
    else {
        return Err("host.distribution is not an object".into());
    };
    let Some(distribution) = d.get("distribution").and_then(Value::as_str) else {
        return Err("host.distribution.distribution is not a string".into());
    };
    let variant = match d.get("variant") {
        None => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("host.distribution.variant is not a string".into()),
    };
    Ok(Distribution {
        distribution: cut(distribution),
        variant: cut(variant),
    })
}

/// The class of the runtime. `podman` comes from `/version`, `info` is the compatible
/// `/info`, and `distribution` is asked only for Podman without `name=rootless` (the code of
/// the proxy, or what went wrong, when it could not be read). Steps, in this order:
///
/// 1. `name=rootless` in `SecurityOptions`: [`RuntimeClass::Rootless`]; nothing else is read.
/// 2. Docker, and exactly `OperatingSystem: "Docker Desktop"`, `Name: "docker-desktop"`,
///    `OSType: "linux"` (no trimming, no folding of case): Docker Desktop.
/// 3. Podman, and exactly `distribution: "fedora"`, `variant: "podman-machine-os"`: a podman
///    machine.
/// 4. Anything else: root on the host.
pub fn runtime_class(
    podman: bool,
    info: &Value,
    distribution: impl FnOnce() -> Result<Distribution, String>,
) -> RuntimeClass {
    if reports_rootless(info) {
        return RuntimeClass::Rootless;
    }
    if podman {
        return match distribution() {
            Ok(d) if d.distribution == "fedora" && d.variant == "podman-machine-os" => {
                RuntimeClass::RootInVm(Vm::PodmanMachine)
            }
            Ok(d) => RuntimeClass::Root(Why::Podman {
                distribution: shown(&d.distribution),
                variant: shown(&d.variant),
            }),
            Err(e) => RuntimeClass::Root(Why::PodmanUnreadable(shown(&e))),
        };
    }
    let os = &info["OperatingSystem"];
    let name = &info["Name"];
    let os_type = &info["OSType"];
    if os_type.as_str() == Some("windows") {
        return RuntimeClass::Root(Why::WindowsContainers);
    }
    let os_ok = os.as_str() == Some("Docker Desktop");
    let name_ok = name.as_str() == Some("docker-desktop");
    match (os_ok, name_ok) {
        (true, true) if os_type.as_str() == Some("linux") => {
            RuntimeClass::RootInVm(Vm::DockerDesktop)
        }
        (true, true) => RuntimeClass::Root(Why::DockerContradictory {
            matching: ("OperatingSystem", field(os)),
            other: ("OSType", field(os_type)),
            expected: "linux",
        }),
        (true, false) => RuntimeClass::Root(Why::DockerContradictory {
            matching: ("OperatingSystem", field(os)),
            other: ("Name", field(name)),
            expected: "docker-desktop",
        }),
        (false, true) => RuntimeClass::Root(Why::DockerContradictory {
            matching: ("Name", field(name)),
            other: ("OperatingSystem", field(os)),
            expected: "Docker Desktop",
        }),
        (false, false) => RuntimeClass::Root(Why::Docker {
            operating_system: field(os),
            name: field(name),
        }),
    }
}

const RUNS_WITHOUT_ROOT: &str =
    "i3cm runs without root, or with root only inside the VM of Docker Desktop or of a podman \
     machine";

/// What the refusal says happened, with the field and value that decided it.
pub fn root_socket_detail(why: &Why) -> String {
    const DOCKER: &str = "the runtime is Docker with a daemon running as root, and it does not \
                          identify itself as Docker Desktop";
    const PODMAN: &str = "the runtime is Podman in rootful mode, and it does not identify \
                          itself as a podman machine";
    match why {
        Why::Docker {
            operating_system,
            name,
        } => format!(
            "{DOCKER} (OperatingSystem {operating_system}, Name {name}). {RUNS_WITHOUT_ROOT}"
        ),
        Why::DockerContradictory {
            matching,
            other,
            expected,
        } => format!(
            "{DOCKER}: its answer is contradictory: {} {}, but {} {} (Docker Desktop says \
             \"{expected}\"). {RUNS_WITHOUT_ROOT}",
            matching.0, matching.1, other.0, other.1
        ),
        Why::WindowsContainers => "the runtime is Docker and says OSType \"windows\": it runs \
                                   Windows containers (Docker Desktop does so in Windows \
                                   containers mode). i3cm needs Linux containers"
            .into(),
        Why::Podman {
            distribution,
            variant,
        } => format!(
            "{PODMAN} (distribution \"{distribution}\", variant \"{variant}\"; a podman machine \
             in rootful mode is accepted only if its image says variant \"podman-machine-os\", \
             older machine images do not). {RUNS_WITHOUT_ROOT}"
        ),
        Why::PodmanUnreadable(e) => format!(
            "{PODMAN} (the distribution could not be read from {LIBPOD_INFO}: {e}). \
             {RUNS_WITHOUT_ROOT}"
        ),
    }
}

/// The next step of the refusal. Neither the starter nor the controller sees the person's
/// operating system, only the runtime; so the line names every way out for this kind of
/// runtime, with its platform or case, and only ways that exist. No text names a version of
/// Podman: the person sees the variant with `podman info`.
pub fn root_socket_next(why: &Why) -> String {
    match why {
        Why::Podman { .. } | Why::PodmanUnreadable(_) => {
            "if this is a podman machine: run podman machine set --rootful=false and restart \
             it (rootless is the default), or recreate it with podman machine init and a \
             current image. If this is Podman in your own WSL distribution or on a Linux \
             computer: run Podman rootless under a normal user and mount the socket of that \
             user ($XDG_RUNTIME_DIR/podman/podman.sock). Or use Docker Desktop. macOS and \
             Windows are not tested yet"
                .into()
        }
        Why::WindowsContainers => "if this is Docker Desktop, switch Docker Desktop to Linux \
                                   containers and start again; otherwise use a runtime for \
                                   Linux containers"
            .into(),
        Why::Docker { .. } | Why::DockerContradictory { .. } => {
            "on Linux: Docker rootless or Podman rootless (the socket of your user, \
             $XDG_RUNTIME_DIR/podman/podman.sock). With Docker Desktop on Linux mount its own \
             socket, ~/.docker/desktop/docker.sock; /var/run/docker.sock there belongs to a \
             Docker Engine installed next to it. On macOS and Windows: Docker Desktop, or \
             podman machine (rootless by default). Other runtimes that run in a VM (Colima, \
             Lima, Rancher Desktop, OrbStack) are not recognised and start only without root. \
             macOS and Windows are not tested yet"
                .into()
        }
    }
}

/// The way back, appended by the controller (never by the starter, which leaves no container)
/// to every next step of `runtime.root_socket` it gives: in S0 and in the point
/// `runtime.rootless` of `check`, as `root_socket_next(why)`, `. `, this sentence. The
/// waiting container keeps the socket it was created with and cannot follow the person to
/// another runtime; after `podman machine set --rootful=false` it is out of reach, so it goes
/// first.
pub const ROOT_SOCKET_WAY_BACK: &str = "First, before you change the runtime, remove this \
    container on the runtime it runs on: it keeps the socket it was created with and does not \
    go on by itself. Afterwards run the start command again with the new socket";

/// The next step of `runtime.root_socket` as the controller gives it: the step of
/// [`root_socket_next`] and the way back ([`ROOT_SOCKET_WAY_BACK`]).
pub fn root_socket_next_in_container(why: &Why) -> String {
    format!("{}. {ROOT_SOCKET_WAY_BACK}", root_socket_next(why))
}

/// The text of the notice `runtime.root_in_vm`.
pub fn root_in_vm_text(vm: Vm) -> String {
    match vm {
        Vm::DockerDesktop => {
            "the runtime is Docker Desktop: its daemon runs as root, but only inside the VM of \
             Docker Desktop, not on this computer. Whoever holds its socket is root in that VM \
             and reaches every container and volume there and every folder shared with it. \
             Recognised by what the runtime says about itself (OperatingSystem \"Docker \
             Desktop\", Name \"docker-desktop\"); not tested yet"
                .into()
        }
        Vm::PodmanMachine => {
            "the runtime is Podman in rootful mode inside a podman machine: it runs as root, \
             but only inside that VM, not on this computer. Whoever holds its socket is root in \
             that VM and reaches every container and volume there and every folder shared \
             with it. Recognised by what the runtime says about itself (distribution \
             \"fedora\", variant \"podman-machine-os\"); rootless is the default of podman \
             machine and recommended (podman machine set --rootful=false); not tested yet"
                .into()
        }
    }
}

/// The text of the notice for every Docker (rootless and Docker Desktop).
pub fn no_signature_check_text() -> String {
    "the runtime is Docker: it checks no image signatures itself; i3cm-start checks the list \
     and the digests, and Podman rootless is the recommended runtime"
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn unreachable_distribution() -> Result<Distribution, String> {
        panic!("the distribution must not be asked")
    }

    #[test]
    fn only_name_rootless_in_the_security_options_counts() {
        for (info, want) in [
            (
                json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]}),
                true,
            ),
            (
                json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"]}),
                true,
            ),
            (
                json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]}),
                false,
            ),
            (json!({}), false),
            (json!({"SecurityOptions": "name=rootless"}), false),
            (json!({"SecurityOptions": [{"name": "rootless"}]}), false),
            (json!({"SecurityOptions": ["name=rootlessx"]}), false),
            (json!({"SecurityOptions": ["x,name=rootless"]}), false),
            (json!({"Rootless": true, "rootless": true}), false),
        ] {
            assert_eq!(reports_rootless(&info), want, "{info}");
        }
    }

    #[test]
    fn rootless_wins_and_asks_nothing_more() {
        let info = json!({"SecurityOptions": ["name=rootless"],
            "OperatingSystem": "Docker Desktop", "Name": "docker-desktop", "OSType": "linux"});
        for podman in [false, true] {
            assert_eq!(
                runtime_class(podman, &info, unreachable_distribution),
                RuntimeClass::Rootless
            );
        }
    }

    #[test]
    fn docker_desktop_says_the_same_on_every_platform() {
        let info = json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
            "OperatingSystem": "Docker Desktop", "Name": "docker-desktop", "OSType": "linux"});
        assert_eq!(
            runtime_class(false, &info, unreachable_distribution),
            RuntimeClass::RootInVm(Vm::DockerDesktop)
        );
    }

    #[test]
    fn values_are_cut_and_cleaned() {
        assert_eq!(shown("a\nb\u{1b}[31m"), "a?b??31m");
        assert_eq!(shown(&"x".repeat(300)).len(), MAX_VALUE);
        assert_eq!(
            shown("Ubuntu 24.04.1 LTS (x)/y_z-1"),
            "Ubuntu 24.04.1 LTS (x)/y_z-1"
        );
        assert_eq!(cut(&"é".repeat(70)).chars().count(), MAX_VALUE);
    }

    #[test]
    fn the_distribution_is_read_by_type() {
        let ok = |v: Value| distribution_from_libpod(&v);
        assert_eq!(
            ok(json!({"host": {"distribution": {"distribution": "fedora",
                "variant": "podman-machine-os", "version": "44"}}})),
            Ok(Distribution {
                distribution: "fedora".into(),
                variant: "podman-machine-os".into()
            })
        );
        assert_eq!(
            ok(json!({"host": {"distribution": {"distribution": "debian"}}}))
                .unwrap()
                .variant,
            ""
        );
        for bad in [
            json!({}),
            json!({"host": {}}),
            json!({"host": {"distribution": "fedora"}}),
            json!({"host": {"distribution": {"variant": "podman-machine-os"}}}),
            json!({"host": {"distribution": {"distribution": 1, "variant": "x"}}}),
            json!({"host": {"distribution": {"distribution": "fedora", "variant": 6}}}),
            json!({"host": {"distribution": {"distribution": "fedora", "variant": null}}}),
            json!({"host": {"distribution": {"distribution": "fedora", "variant": {}}}}),
            json!({"host": {"distribution": {"distribution": null}}}),
        ] {
            assert!(ok(bad.clone()).is_err(), "{bad}");
        }
        let long = ok(json!({"host": {"distribution": {"distribution": "f".repeat(300)}}}));
        assert_eq!(long.unwrap().distribution.len(), MAX_VALUE);
    }

    #[test]
    fn the_texts_name_the_ways_out() {
        let podman = Why::Podman {
            distribution: "fedora".into(),
            variant: "container".into(),
        };
        for why in [podman.clone(), Why::PodmanUnreadable("x".into())] {
            let n = root_socket_next(&why);
            for w in [
                "podman machine set --rootful=false",
                "recreate it",
                "$XDG_RUNTIME_DIR/podman/podman.sock",
                "Docker Desktop",
                "not tested yet",
            ] {
                assert!(n.contains(w), "{w}: {n}");
            }
        }
        let docker = Why::Docker {
            operating_system: "\"Debian\"".into(),
            name: "\"h\"".into(),
        };
        let n = root_socket_next(&docker);
        for w in [
            "Docker rootless",
            "Podman rootless",
            "~/.docker/desktop/docker.sock",
            "podman machine",
            "Colima",
            "Lima",
            "Rancher Desktop",
            "OrbStack",
            "not tested yet",
        ] {
            assert!(n.contains(w), "{w}: {n}");
        }
        let d = root_socket_detail(&Why::WindowsContainers);
        assert!(d.contains("Windows containers"), "{d}");
        assert!(!d.contains("contradictory"), "{d}");
        assert!(root_socket_next(&Why::WindowsContainers)
            .contains("switch Docker Desktop to Linux containers"));
        // No text names a version of Podman.
        let all = [
            root_socket_detail(&podman),
            root_socket_next(&podman),
            root_socket_detail(&docker),
            root_socket_next(&docker),
            root_socket_detail(&Why::PodmanUnreadable("x".into())),
            root_socket_next(&Why::WindowsContainers),
            root_in_vm_text(Vm::DockerDesktop),
            root_in_vm_text(Vm::PodmanMachine),
            no_signature_check_text(),
        ];
        for t in &all {
            assert!(!t.contains("6.0") && !t.contains("5.x"), "{t}");
            assert!(!t.contains('\n'), "{t}");
        }
        // Docker Desktop is no longer named as refused.
        assert!(!root_socket_detail(&docker).contains("Docker Desktop is one"));
        assert!(root_in_vm_text(Vm::DockerDesktop).contains("Docker Desktop"));
        assert!(root_in_vm_text(Vm::PodmanMachine).contains("podman machine"));
    }

    #[test]
    fn subordinate_ids_are_counted_without_the_user() {
        let info = |uid: Value, gid: Value| json!({"host": {"idMappings": {"uidmap": uid, "gidmap": gid}}});
        let own = json!({"container_id": 0, "host_id": 1000, "size": 1});
        let range = |first: u64, size: u64| json!({"container_id": first, "host_id": 100_000, "size": size});
        let ids = |v: &Value| subordinate_ids_from_libpod(v).unwrap();
        let full = ids(&info(
            json!([own, range(1, 65_536)]),
            json!([own, range(1, 65_536)]),
        ));
        assert_eq!((full.uids, full.gids), (65_536, 65_536));
        assert!(full.enough());
        // Two ranges count together; too few GIDs alone are too few.
        let two = json!([own, range(1, 40_000), range(40_001, 30_000)]);
        assert!(ids(&info(two.clone(), two.clone())).enough());
        assert!(!ids(&info(two, json!([own, range(1, 65_535)]))).enough());
        // A user without any range.
        assert_eq!(ids(&info(json!([own]), json!([own]))).uids, 0);
        for bad in [
            json!({}),
            info(json!(null), json!([own])),
            info(json!([]), json!([own])),
            info(json!([own]), json!([{"container_id": "1", "size": 5}])),
            info(json!([{"container_id": 1, "size": -5}]), json!([own])),
        ] {
            assert!(subordinate_ids_from_libpod(&bad).is_err(), "{bad}");
        }
    }
}
