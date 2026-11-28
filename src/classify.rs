use std::collections::HashMap;

use hyper::Method;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::config::{ACTIONS, Resource};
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
    match (method.as_str(), segs.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) | ("GET", ["version"]) => Classified::Open,
        ("GET", ["containers", "json"]) => checked(Resource::Container, "list", None),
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
                    Some(Target {
                        name: new.into(),
                        labels: HashMap::new(),
                    }),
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

/// The checks a [`Classified::WithBody`] request needs, given its body.
/// A `Some` target is checked as given, `None` means look up the request's target on the daemon.
/// Create checks the name (`Name` in the body, or the `name` query param for containers) and `Labels`; network connect and disconnect also check `Container`.
pub fn body_checks(r: Request, body: &[u8]) -> Result<Vec<(Request, Option<Target>)>, String> {
    let Strict(v) = serde_json::from_slice(body).map_err(|e| format!("bad request body: {e}"))?;
    if r.action == "create" {
        // Local opts `type=none,o=bind,device=/` make a host bind. shortcut: denies any opts, allowlist them if a client needs some.
        let opts = field(&v, "DriverOpts")?;
        if r.resource == Resource::Volume
            && opts.is_some_and(|o| !o.is_null() && o != &Value::Object(Map::new()))
        {
            return Err("volume DriverOpts are always denied".into());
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
        return Ok(vec![(r, Some(target))]);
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

/// Docker decodes JSON keys case-insensitively, so `name` would also set `Name`.
/// Only the exact spelling is accepted, so the proxy and the daemon read the same field.
fn field<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    let obj = v.as_object().ok_or("request body is not a JSON object")?;
    // Go folds Unicode too: the Kelvin sign lowercases to `k`, long s uppercases to `S`.
    let folds =
        |k: &str| k.to_lowercase() == key.to_lowercase() || k.to_uppercase() == key.to_uppercase();
    match obj.keys().find(|k| *k != key && folds(k)) {
        Some(k) => Err(format!("body field {k:?} must be spelled {key:?}")),
        None => Ok(obj.get(key)),
    }
}

/// Whether Go's JSON decoder treats two keys as the same field.
/// Go folds Unicode too: the Kelvin sign lowercases to `k`, long s uppercases to `S`.
fn folds(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase() || a.to_uppercase() == b.to_uppercase()
}

/// A JSON value with no object holding two keys that fold to the same name.
/// Go merges repeated objects (`"Labels": {...}, "Labels": {}` keeps the first labels),
/// while serde keeps only the last, so the proxy would check something else than the daemon gets.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(Strict(Value::Array(items)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut obj = Map::new();
        while let Some((k, Strict(v))) = map.next_entry::<String, Strict>()? {
            if obj.keys().any(|seen| folds(seen, &k)) {
                return Err(A::Error::custom(format!("repeated key {k:?}")));
            }
            obj.insert(k, v);
        }
        Ok(Strict(Value::Object(obj)))
    }
}
