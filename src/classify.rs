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
    /// Container create: the name is in `target`, the labels come from the request body.
    Create(Request),
    /// Every request must be allowed, e.g. rename needs `rename` on the old name and `create` on the new one.
    All(Vec<Request>),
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
    let request = |resource, action, target: Option<&str>| Request {
        resource,
        action,
        target: target.map(String::from),
    };
    let checked = |resource, action, target| Classified::Checked(request(resource, action, target));
    match (method.as_str(), segs.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) | ("GET", ["version"]) => Classified::Open,
        ("GET", ["containers", "json"]) => checked(Resource::Container, "list", None),
        ("GET", ["containers", id, "json"]) => checked(Resource::Container, "inspect", Some(id)),
        ("POST", ["containers", "create"]) => match name_param(query) {
            Ok(name) => Classified::Create(request(Resource::Container, "create", name)),
            Err(()) => Classified::Unknown,
        },
        ("POST", ["containers", id, "rename"]) => match name_param(query) {
            Ok(Some(new)) => Classified::All(vec![
                request(Resource::Container, "rename", Some(id)),
                request(Resource::Container, "create", Some(new)),
            ]),
            _ => Classified::Unknown,
        },
        ("DELETE", ["containers", id]) => checked(Resource::Container, "delete", Some(id)),
        (
            "POST",
            [
                "containers",
                id,
                action @ ("start" | "stop" | "restart" | "kill" | "pause" | "unpause" | "update"
                | "wait"),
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
