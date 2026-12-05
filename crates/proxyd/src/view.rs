//! What the proxy reads from the runtime before a decision: all containers, volumes and
//! networks (of every instance; the policy filters by label itself).

use crate::runtime::{call, RuntimeError};
use policy::state::{ContainerInfo, Ipv4Net, NetworkInfo, RuntimeView, VolumeInfo};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

fn get_json(socket: &Path, target: &str) -> Result<Value, RuntimeError> {
    let r = call(socket, "GET", target, b"", "application/json")?;
    if r.status != 200 {
        return Err(RuntimeError(format!("{target}: status {}", r.status)));
    }
    serde_json::from_slice(&r.body).map_err(|e| RuntimeError(format!("{target}: {e}")))
}

fn labels(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// Parses `GET /containers/json?all=1`.
pub fn parse_containers(v: &Value) -> Vec<ContainerInfo> {
    let mut out = Vec::new();
    for c in v.as_array().into_iter().flatten() {
        let name = c["Names"]
            .as_array()
            .and_then(|n| n.first())
            .map(s)
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string();
        let mut mounts = BTreeMap::new();
        for m in c["Mounts"].as_array().into_iter().flatten() {
            if m["Type"].as_str() == Some("volume") {
                let rw = m["RW"].as_bool().unwrap_or(false);
                mounts.insert(s(&m["Destination"]), (s(&m["Name"]), !rw));
            }
        }
        let mut addresses = BTreeMap::new();
        if let Some(nets) = c["NetworkSettings"]["Networks"].as_object() {
            for (n, e) in nets {
                addresses.insert(n.clone(), s(&e["IPAddress"]));
            }
        }
        out.push(ContainerInfo {
            id: s(&c["Id"]),
            name,
            labels: labels(&c["Labels"]),
            never_started: c["State"].as_str() == Some("created"),
            logs_taken: false,
            addresses,
            mounts,
        });
    }
    out
}

/// Parses `GET /volumes`.
pub fn parse_volumes(v: &Value) -> Vec<VolumeInfo> {
    v["Volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| VolumeInfo {
            name: s(&x["Name"]),
            labels: labels(&x["Labels"]),
        })
        .collect()
}

/// Parses `GET /networks`, and collects their subnets.
pub fn parse_networks(v: &Value) -> (Vec<NetworkInfo>, Vec<Ipv4Net>) {
    let mut nets = Vec::new();
    let mut subnets = Vec::new();
    for n in v.as_array().into_iter().flatten() {
        let mut gateway = None;
        for c in n["IPAM"]["Config"].as_array().into_iter().flatten() {
            if let Some(net) = c["Subnet"].as_str().and_then(Ipv4Net::parse) {
                subnets.push(net);
            }
            if gateway.is_none() {
                gateway = c["Gateway"].as_str().map(str::to_string);
            }
        }
        nets.push(NetworkInfo {
            id: s(&n["Id"]),
            name: s(&n["Name"]),
            labels: labels(&n["Labels"]),
            internal: n["Internal"].as_bool().unwrap_or(false),
            gateway,
        });
    }
    (nets, subnets)
}

/// Reads the whole view; also returns the subnets of every network of the runtime.
pub fn read_view(socket: &Path) -> Result<(RuntimeView, Vec<Ipv4Net>), RuntimeError> {
    let containers = parse_containers(&get_json(socket, "/v1.44/containers/json?all=1")?);
    let volumes = parse_volumes(&get_json(socket, "/v1.44/volumes")?);
    let (networks, subnets) = parse_networks(&get_json(socket, "/v1.44/networks")?);
    Ok((
        RuntimeView {
            containers,
            volumes,
            networks,
            out_file_ready: false,
        },
        subnets,
    ))
}

/// Digests of the images present in the runtime (`RepoDigests`), as 64 hex digits.
// ASSUMPTION: "images this instance pulled" is read from the runtime (repository digests of
// present images) instead of being recorded; an image id alone never counts.
pub fn read_image_digests(socket: &Path) -> Result<Vec<String>, RuntimeError> {
    let v = get_json(socket, "/v1.44/images/json")?;
    let mut out = Vec::new();
    for i in v.as_array().into_iter().flatten() {
        for d in i["RepoDigests"].as_array().into_iter().flatten() {
            if let Some((_, hex)) = d.as_str().and_then(|d| d.split_once("@sha256:")) {
                out.push(hex.to_string());
            }
        }
    }
    Ok(out)
}
