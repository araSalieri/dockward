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
    /// Every check must allow.
    All(Vec<Check>),
    /// Always denied, with this reason.
    Denied(String),
}

#[derive(Debug)]
pub enum Check {
    /// The target is looked up on the daemon first.
    Resolve(Request),
    /// The target is checked as written: a name that the request creates (pull, build, a new tag).
    AsWritten(Request),
}

pub fn classify(method: &Method, path: &str, query: &str) -> Classified {
    // The daemon decodes the path, so `deployment%2Dx` would dodge name rules. Docker names never need it.
    if path.contains('%') {
        return Classified::Unknown;
    }
    let Some(q) = params(query) else {
        return Classified::Unknown;
    };
    let get = |k: &str| {
        q.iter()
            .find(|(key, _)| key == k)
            .map_or("", |(_, v)| v.as_str())
    };
    let resolved = |resource, action, target| {
        Check::Resolve(Request {
            resource,
            action,
            target: Some(target),
        })
    };
    let as_written = |resource, action, target| {
        Check::AsWritten(Request {
            resource,
            action,
            target,
        })
    };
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
        // Image names contain slashes (`ghcr.io/x/y:1`), so they span several segments.
        (_, ["images", name @ ..]) if name.iter().any(|s| matches!(*s, "" | "." | "..")) => {
            Classified::Unknown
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
            // `fromSrc` imports are not covered.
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
                    resolved(Resource::Image, "tag", name.join("/")),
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
        // Commit reads the container and creates an image.
        ("POST", ["commit"]) if !get("container").is_empty() => {
            match tagged(get("repo"), get("tag")) {
                Some(new) => Classified::All(vec![
                    resolved(Resource::Container, "commit", get("container").to_string()),
                    as_written(
                        Resource::Image,
                        "create",
                        (!new.is_empty()).then(|| image_ref(&new)),
                    ),
                ]),
                None => Classified::Unknown,
            }
        }
        ("POST", ["build"]) if get("networkmode") == "host" => {
            Classified::Denied("denied: build with networkmode=host is never allowed".into())
        }
        ("POST", ["build"]) => {
            let tags: Vec<Check> = q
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
        _ => Classified::Unknown,
    }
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
