use hyper::Method;

use crate::config::Resource;
use crate::policy::Request;

#[derive(Debug)]
pub enum Classified {
    /// Always allowed, no rule check (`_ping`, `version`).
    Open,
    /// No known endpoint: always denied.
    Unknown,
    Checked(Request),
}

pub fn classify(method: &Method, path: &str) -> Classified {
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
        ("DELETE", ["containers", id]) => checked(Resource::Container, "delete", Some(id)),
        // Exec follow-ups by exec ID: the exec was checked when it was created.
        ("POST", ["exec", _, "start" | "resize"]) | ("GET", ["exec", _, "json"]) => {
            Classified::Open
        }
        ("POST", ["containers", id, "exec"]) => checked(Resource::Container, "exec", Some(id)),
        // resize comes with attach (and run -it) when the client has a TTY
        ("POST", ["containers", id, "attach" | "resize"]) => {
            checked(Resource::Container, "attach", Some(id))
        }
        ("GET", ["containers", id, "logs"]) => checked(Resource::Container, "logs", Some(id)),
        // HEAD stats a path, which docker cp does before copying in either direction.
        // export returns the whole filesystem, so it reads like cp out.
        ("GET" | "HEAD", ["containers", id, "archive"]) | ("GET", ["containers", id, "export"]) => {
            checked(Resource::Container, "archive-read", Some(id))
        }
        ("PUT", ["containers", id, "archive"]) => {
            checked(Resource::Container, "archive-write", Some(id))
        }
        _ => Classified::Unknown,
    }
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
