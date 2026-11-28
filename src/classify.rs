use hyper::Method;

use crate::config::{ACTIONS, Resource};
use crate::policy::Request;

#[derive(Debug)]
pub enum Classified {
    /// Always allowed, no rule check (`_ping`, `version`).
    Open,
    /// No known endpoint: always denied.
    Unknown,
    Checked(Request),
}

pub fn classify(method: &Method, path: &str, query: Option<&str>) -> Classified {
    // The daemon decodes the path, so `deployment%2Dx` would dodge name rules. Docker names never need it.
    if path.contains('%') {
        return Classified::Unknown;
    }
    let segs: Vec<&str> = strip_version(path)
        .trim_start_matches('/')
        .split('/')
        .collect();
    let checked = |resource, action, target: Option<&str>| {
        Classified::Checked(Request {
            resource,
            action,
            target: target.map(String::from),
        })
    };
    match (method.as_str(), segs.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) | ("GET", ["version"]) => Classified::Open,
        ("GET", ["containers", "json"]) => checked(Resource::Container, "list", None),
        ("GET", ["containers", id, "json"]) => checked(Resource::Container, "inspect", Some(id)),
        // A create names something that doesn't exist yet, so its target is checked as written.
        ("POST", ["containers", "create"]) => match name_param(query) {
            Ok(name) => checked(Resource::Container, "create", name),
            Err(()) => Classified::Unknown,
        },
        ("DELETE", ["containers", id]) => checked(Resource::Container, "delete", Some(id)),
        (
            "POST",
            [
                "containers",
                id,
                action @ ("start" | "stop" | "restart" | "kill" | "pause" | "unpause" | "update"),
            ],
        )
        | ("GET", ["containers", id, action @ ("top" | "stats")]) => ACTIONS
            .iter()
            .find(|a| *a == action)
            .map_or(Classified::Unknown, |a| {
                checked(Resource::Container, a, Some(id))
            }),
        _ => Classified::Unknown,
    }
}

/// The `name` query param. `Err` when a key is encoded, `name` is repeated, or its value is not a
/// plain Docker name, since the daemon could then read a different name than the rules saw.
fn name_param(query: Option<&str>) -> Result<Option<&str>, ()> {
    let mut found = None;
    for pair in query.unwrap_or("").split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.contains(['%', '+']) {
            return Err(());
        }
        if k == "name" {
            let plain = v
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-/".contains(&c));
            if found.is_some() || !plain {
                return Err(());
            }
            found = Some(v);
        }
    }
    Ok(found)
}

/// Drops an API version prefix like `/v1.45`.
fn strip_version(path: &str) -> &str {
    let is_version = |v: &str| {
        v.split_once('.').is_some_and(|(a, b)| {
            [a, b]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
        })
    };
    match path
        .strip_prefix("/v")
        .and_then(|rest| rest.split_once('/'))
    {
        Some((v, _)) if is_version(v) => &path[v.len() + 2..],
        _ => path,
    }
}
