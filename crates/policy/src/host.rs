//! What the host's container runtime must offer: containers without root.
//!
//! The rule is one check, the same in the starter and in the controller: the answer of the
//! compatible `GET /info` must list `name=rootless` in `SecurityOptions`. Docker rootless and
//! Podman rootless both do. A runtime whose answer lacks it counts as running with root: a
//! Docker daemon as root (also Docker Desktop, whose daemon is root inside its VM) and Podman
//! in rootful mode (on the host or in `podman machine --rootful`). There is no exception for a
//! runtime inside a VM, and the check does not ask whether there is one. If a rootless runtime
//! ever answered without the entry, it would be refused: the check errs to the safe side.

use serde_json::Value;

/// How the runtime runs, as far as the rule cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeRoot {
    /// Rootless (Podman or Docker): allowed.
    Rootless,
    /// With root, or not known to be without: refused (`runtime.root_socket`).
    Root,
}

/// Reads the compatible `/info` answer. Only an entry of `SecurityOptions` whose first field
/// is exactly `name=rootless` counts; anything else (no list, another type, `rootless`
/// elsewhere in the answer) means [`RuntimeRoot::Root`].
pub fn runtime_root(info: &Value) -> RuntimeRoot {
    let rootless = info["SecurityOptions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|o| o.split(',').next() == Some("name=rootless"));
    if rootless {
        RuntimeRoot::Rootless
    } else {
        RuntimeRoot::Root
    }
}

/// The code of the refusal.
pub const ROOT_SOCKET: &str = "runtime.root_socket";

/// The code of the notice for Docker rootless: the runtime checks no signatures.
pub const NO_SIGNATURE_CHECK: &str = "runtime.no_signature_check";

/// What the refusal says happened.
pub fn root_socket_detail(podman: bool) -> String {
    let which = if podman {
        "Podman in rootful mode"
    } else {
        "a Docker daemon running as root (Docker Desktop is one)"
    };
    format!(
        "the container runtime does not report itself as rootless (no name=rootless in the \
         security options of /info); found {which}. i3cm runs only on a runtime without root"
    )
}

/// The next step of the refusal. Neither the starter nor the controller sees the person's
/// operating system, only the runtime, so the line names every way with its platform, and
/// only ways that exist.
pub fn root_socket_next() -> String {
    "use a container runtime without root and mount its socket: on Linux, Podman rootless \
     (the socket of your user, $XDG_RUNTIME_DIR/podman/podman.sock) or Docker rootless; on \
     macOS, podman machine without --rootful (podman machine set --rootful=false), not tested \
     yet; on Windows, Podman Desktop or podman machine without --rootful, not tested yet"
        .into()
}

/// The text of the notice for Docker rootless.
pub fn no_signature_check_text() -> String {
    "the runtime is Docker rootless: it checks no image signatures itself; i3cm-start checks \
     the list and the digests, and Podman rootless is the recommended runtime"
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_name_rootless_in_the_security_options_counts() {
        for (info, want) in [
            // Podman 5.4 rootless, compatible /info.
            (
                json!({"SecurityOptions": ["name=seccomp,profile=default", "name=rootless"]}),
                RuntimeRoot::Rootless,
            ),
            // Docker rootless.
            (
                json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless", "name=cgroupns"]}),
                RuntimeRoot::Rootless,
            ),
            // Docker with a daemon as root; Docker Desktop says the same.
            (
                json!({"SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
                       "OperatingSystem": "Docker Desktop"}),
                RuntimeRoot::Root,
            ),
            // Podman rootful.
            (
                json!({"SecurityOptions": ["name=seccomp,profile=default", "name=selinux"]}),
                RuntimeRoot::Root,
            ),
            (json!({}), RuntimeRoot::Root),
            (
                json!({"SecurityOptions": "name=rootless"}),
                RuntimeRoot::Root,
            ),
            (
                json!({"SecurityOptions": [{"name": "rootless"}]}),
                RuntimeRoot::Root,
            ),
            (
                json!({"SecurityOptions": ["name=rootlessx"]}),
                RuntimeRoot::Root,
            ),
            (
                json!({"SecurityOptions": ["x,name=rootless"]}),
                RuntimeRoot::Root,
            ),
            (
                json!({"Rootless": true, "rootless": true}),
                RuntimeRoot::Root,
            ),
        ] {
            assert_eq!(runtime_root(&info), want, "{info}");
        }
    }

    #[test]
    fn the_next_step_names_every_platform() {
        let n = root_socket_next();
        for w in [
            "Linux",
            "macOS",
            "Windows",
            "Podman rootless",
            "Docker rootless",
            "--rootful",
        ] {
            assert!(n.contains(w), "{w}");
        }
        assert!(root_socket_detail(true).contains("rootful"));
        assert!(root_socket_detail(false).contains("Docker Desktop"));
    }
}
