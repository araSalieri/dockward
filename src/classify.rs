use std::collections::HashMap;

use hyper::Method;
use serde_json::Value;

use crate::config::{ACTIONS, BindPath, Resource};
use crate::guard::{create, exec, field, has_opts, parse};
use crate::policy::{Request, Target};

#[derive(Debug)]
pub enum Classified {
    /// Always allowed, no rule check (`_ping`, `version`).
    Open,
    /// No known endpoint: always denied.
    Unknown,
    /// Swarm and other APIs the proxy does not check: always denied, whatever the rules say.
    Blocked,
    Checked(Request),
    /// Needs the JSON body for more targets: see [`body_checks`].
    WithBody(Request),
    /// Every check must allow. A `Some` target is checked as given, `None` means look it up.
    /// Rename needs `rename` on the current name and `create` on the new one.
    All(Vec<(Request, Option<Target>)>),
    /// Always denied, with this reason.
    Denied(String),
}

pub fn classify(method: &Method, path: &str, query: Option<&str>) -> Classified {
    // The daemon decodes the path, so `deployment%2Dx` would dodge name rules. Docker names never need it.
    // The daemon redirects `//`, `/./` and `/../` to the cleaned path, which the classifier never saw.
    if path.contains('%') || path.contains("//") || path.split('/').any(|s| s == "." || s == "..") {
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
    let with_body =
        |resource, action, target| Classified::WithBody(request(resource, action, target));
    let Some(q) = params(query.unwrap_or("")) else {
        return Classified::Unknown;
    };
    let get = |k: &str| {
        q.iter()
            .find(|(key, _)| key == k)
            .map_or("", |(_, v)| v.as_str())
    };
    // A name the request creates (pull, build, a new tag) is checked as written.
    let as_written = |resource, action, name: Option<String>| {
        (
            request(resource, action, name.as_deref()),
            name.as_deref().map(Target::named),
        )
    };
    match (method.as_str(), segs.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) | ("GET", ["version"]) => Classified::Open,
        ("GET", ["containers", "json"]) => checked(Resource::Container, "list", None),
        ("POST", ["containers", "prune"]) => checked(Resource::Container, "prune", None),
        ("GET", ["containers", id, "json"]) => checked(Resource::Container, "inspect", Some(id)),
        ("DELETE", ["containers", id]) => checked(Resource::Container, "delete", Some(id)),
        // The name is in the query, the labels in the body.
        ("POST", ["containers", "create"]) => match name_param(query) {
            Ok(name) => with_body(Resource::Container, "create", name),
            Err(()) => Classified::Unknown,
        },
        ("POST", ["containers", id, "rename"]) => match name_param(query) {
            Ok(Some(new)) => Classified::All(vec![
                (request(Resource::Container, "rename", Some(id)), None),
                (
                    request(Resource::Container, "create", Some(new)),
                    Some(Target::named(new)),
                ),
            ]),
            _ => Classified::Unknown,
        },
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
        // Exec follow-ups by exec ID: the exec was checked when it was created.
        ("POST", ["exec", _, "start" | "resize"]) | ("GET", ["exec", _, "json"]) => {
            Classified::Open
        }
        ("POST", ["containers", id, "exec"]) => with_body(Resource::Container, "exec", Some(id)),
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
        ("GET", ["images", "json"]) => checked(Resource::Image, "list", None),
        ("POST", ["images", "prune"]) => checked(Resource::Image, "prune", None),
        ("GET", ["images", name @ .., "json"]) if !name.is_empty() => {
            checked(Resource::Image, "inspect", Some(&name.join("/")))
        }
        ("DELETE", ["images", name @ ..]) if !name.is_empty() => {
            checked(Resource::Image, "delete", Some(&name.join("/")))
        }
        // A repository and tag in the query name one image. `None` (both carry a tag) is denied.
        ("POST", ["images", "create"]) => match tagged(get("fromImage"), get("tag")) {
            // shortcut: `fromSrc` imports (docker import) are denied, map them to an action if a client needs them.
            _ if get("fromImage").is_empty() => Classified::Unknown,
            Some(name) if has_tag(&name) => Classified::All(vec![as_written(
                Resource::Image,
                "pull",
                Some(image_ref(&name)),
            )]),
            Some(_) => Classified::Denied(
                "denied: pulling every tag of a repository is not supported".into(),
            ),
            None => Classified::Unknown,
        },
        ("POST", ["images", name @ .., "tag"]) if !name.is_empty() => {
            match tagged(get("repo"), get("tag")) {
                Some(new) if !new.is_empty() => Classified::All(vec![
                    (request(Resource::Image, "tag", Some(&name.join("/"))), None),
                    as_written(Resource::Image, "tag", Some(image_ref(&new))),
                ]),
                _ => Classified::Unknown,
            }
        }
        ("POST", ["images", name @ .., "push"]) if !name.is_empty() => {
            match tagged(&name.join("/"), get("tag")) {
                Some(name) if has_tag(&name) => {
                    checked(Resource::Image, "push", Some(&image_ref(&name)))
                }
                Some(_) => Classified::Denied(
                    "denied: pushing every tag of a repository is not supported".into(),
                ),
                None => Classified::Unknown,
            }
        }
        // Commit copies the container's filesystem like export, so it needs `archive-read`.
        ("POST", ["commit"]) if !get("container").is_empty() => {
            match tagged(get("repo"), get("tag")) {
                Some(new) => Classified::All(vec![
                    (
                        request(Resource::Container, "archive-read", Some(get("container"))),
                        None,
                    ),
                    as_written(
                        Resource::Image,
                        "create",
                        (!new.is_empty()).then(|| image_ref(&new)),
                    ),
                ]),
                None => Classified::Unknown,
            }
        }
        // host, another container's network or a named network reach more than the default bridge
        ("POST", ["build"])
            if !matches!(get("networkmode"), "" | "default" | "bridge" | "none") =>
        {
            Classified::Denied(format!(
                "denied: build with networkmode={} is never allowed",
                get("networkmode")
            ))
        }
        ("POST", ["build"]) => {
            let tags: Vec<_> = q
                .iter()
                .filter(|(k, _)| k == "t")
                .map(|(_, t)| as_written(Resource::Image, "build", Some(image_ref(t))))
                .collect();
            if tags.is_empty() {
                Classified::All(vec![as_written(Resource::Image, "build", None)])
            } else {
                Classified::All(tags)
            }
        }
        ("GET", ["volumes"]) => checked(Resource::Volume, "list", None),
        ("POST", ["volumes", "create"]) => with_body(Resource::Volume, "create", None),
        ("POST", ["volumes", "prune"]) => checked(Resource::Volume, "prune", None),
        ("GET", ["volumes", id]) => checked(Resource::Volume, "inspect", Some(id)),
        ("DELETE", ["volumes", id]) => checked(Resource::Volume, "delete", Some(id)),
        ("GET", ["networks"]) => checked(Resource::Network, "list", None),
        ("POST", ["networks", "create"]) => with_body(Resource::Network, "create", None),
        ("POST", ["networks", "prune"]) => checked(Resource::Network, "prune", None),
        ("GET", ["networks", id]) => checked(Resource::Network, "inspect", Some(id)),
        ("DELETE", ["networks", id]) => checked(Resource::Network, "delete", Some(id)),
        ("POST", ["networks", id, "connect"]) => with_body(Resource::Network, "connect", Some(id)),
        ("POST", ["networks", id, "disconnect"]) => {
            with_body(Resource::Network, "disconnect", Some(id))
        }
        ("GET", ["info"]) => checked(Resource::System, "info", None),
        ("GET", ["events"]) => checked(Resource::System, "events", None),
        ("GET", ["system", "df"]) => checked(Resource::System, "df", None),
        (
            _,
            [
                "swarm" | "services" | "nodes" | "tasks" | "plugins" | "secrets" | "configs"
                | "session" | "grpc",
                ..,
            ],
        ) => Classified::Blocked,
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

/// Decoded query pairs, in order. `None` if malformed: the daemon skips bad pairs,
/// so a value other than the one checked could take effect.
fn params(query: &str) -> Option<Vec<(String, String)>> {
    let decode = |s: &str| {
        let mut out = Vec::new();
        let mut bytes = s.bytes();
        while let Some(b) = bytes.next() {
            out.push(match b {
                b'+' => b' ',
                b'%' => {
                    let hex = [bytes.next()?, bytes.next()?];
                    u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
                }
                b => b,
            });
        }
        String::from_utf8(out).ok()
    };
    if query.contains(';') {
        return None;
    }
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((decode(k)?, decode(v)?))
        })
        .collect()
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

/// Docker's short form of an image reference: `docker.io/library/app:1` becomes `app:1`,
/// the way the daemon writes RepoTags. Without a tag or digest, `:latest` is added.
pub fn image_ref(r: &str) -> String {
    let r = ["docker.io/", "index.docker.io/"]
        .iter()
        .find_map(|d| r.strip_prefix(d))
        .unwrap_or(r);
    let r = match r.strip_prefix("library/") {
        Some(rest) if !rest.contains('/') => rest,
        _ => r,
    };
    if has_tag(r) {
        r.to_string()
    } else {
        format!("{r}:latest")
    }
}

/// `repo` with `tag` (or digest) added. `None` if both carry one.
fn tagged(repo: &str, tag: &str) -> Option<String> {
    match tag {
        "" => Some(repo.to_string()),
        _ if has_tag(repo) => None,
        t if t.contains(':') => Some(format!("{repo}@{t}")),
        t => Some(format!("{repo}:{t}")),
    }
}

/// True when the reference names a tag or digest, not a whole repository.
fn has_tag(r: &str) -> bool {
    r.contains('@') || r.rsplit('/').next().is_some_and(|last| last.contains(':'))
}

/// The checks a [`Classified::WithBody`] request needs, given its body.
/// A `Some` target is checked as given, `None` means look up the request's target on the daemon.
/// Exec is checked on its container once the body passes the exec guard.
/// Create checks the name (`Name` in the body, or the `name` query param for containers) and `Labels`; network connect and disconnect also check `Container`.
/// Container create also checks volume `create` on each named volume it mounts, since mounting a missing one creates it.
pub fn body_checks(
    r: Request,
    body: &[u8],
    bind_paths: &[BindPath],
) -> Result<Vec<(Request, Option<Target>)>, String> {
    let v = parse(body)?;
    let volumes = match (r.resource, r.action) {
        (Resource::Container, "create") => create(&v, bind_paths)?,
        (Resource::Container, "exec") => {
            exec(&v)?;
            return Ok(vec![(r, None)]);
        }
        _ => Vec::new(),
    };
    if r.action == "create" {
        // Local opts `type=none,o=bind,device=/` make a host bind. shortcut: denies any opts, allowlist them if a client needs some.
        if r.resource == Resource::Volume && has_opts(field(&v, "DriverOpts")?) {
            return Err("volume DriverOpts are always denied".into());
        }
        // macvlan, ipvlan and other drivers can reach the host's network
        let driver = field(&v, "Driver")?.and_then(Value::as_str).unwrap_or("");
        if r.resource == Resource::Network && !["", "bridge"].contains(&driver) {
            return Err(format!("network Driver {driver} is never allowed"));
        }
        let name = match field(&v, "Name")? {
            _ if r.resource == Resource::Container => r.target.as_deref().unwrap_or(""),
            None => "",
            Some(n) => n.as_str().ok_or("Name is not a string")?,
        };
        let labels: HashMap<String, String> = match field(&v, "Labels")? {
            None | Some(Value::Null) => HashMap::new(),
            Some(l) => serde_json::from_value(l.clone()).map_err(|e| format!("bad Labels: {e}"))?,
        };
        let target = Target {
            name: name.to_string(),
            labels,
        };
        let r = Request {
            target: Some(target.name.clone()),
            ..r
        };
        let volumes = volumes.into_iter().map(|name| {
            let r = Request {
                resource: Resource::Volume,
                action: "create",
                target: Some(name),
            };
            (r, None)
        });
        return Ok([(r, Some(target))].into_iter().chain(volumes).collect());
    }
    let container = field(&v, "Container")?
        .and_then(Value::as_str)
        .ok_or("Container is missing or not a string")?;
    let c = Request {
        resource: Resource::Container,
        action: r.action,
        target: Some(container.to_string()),
    };
    Ok(vec![(r, None), (c, None)])
}
