use std::collections::HashSet;
use std::fmt;

use crate::config::BindPath;
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Rejects an exec create body that asks for `Privileged`, whatever the rules say.
pub fn exec(v: &Value) -> Result<(), String> {
    if field(v, "Privileged")?.is_some_and(|p| !matches!(p, Value::Bool(false) | Value::Null)) {
        return Err("privileged exec is never allowed".into());
    }
    Ok(())
}

/// Rejects a container create body that escapes to the host, whatever the rules say.
/// The error names the field that caused it. Returns the named volumes it mounts.
pub fn create(v: &Value, bind_paths: &[BindPath]) -> Result<Vec<String>, String> {
    let Some(hc) = field(v, "HostConfig")?.filter(|hc| !hc.is_null()) else {
        return Ok(Vec::new());
    };
    let mut volumes = Vec::new();
    let never = |f: &str| Err(format!("HostConfig.{f} is never allowed"));
    // null, false and empty are what the CLI sends when a flag is not used
    let set = |v: &Value| match v {
        Value::Null | Value::Bool(false) => false,
        Value::Array(a) => !a.is_empty(),
        _ => true,
    };
    // VolumesFrom mounts everything another container has, which may be the docker socket
    for f in [
        "Privileged",
        "CapAdd",
        "Devices",
        "DeviceCgroupRules",
        "DeviceRequests",
        "VolumesFrom",
    ] {
        if field(hc, f)?.is_some_and(set) {
            return never(f);
        }
    }
    // `--security-opt systempaths=unconfined` sends them empty, which unmasks /proc and /sys
    for f in ["MaskedPaths", "ReadonlyPaths"] {
        if field(hc, f)?.is_some_and(|v| !v.is_null()) {
            return never(f);
        }
    }
    // `container:<x>` joins another container's namespaces, which gets around exec rules
    for f in [
        "PidMode",
        "IpcMode",
        "NetworkMode",
        "UTSMode",
        "CgroupnsMode",
        "UsernsMode",
    ] {
        let mode = field(hc, f)?.and_then(Value::as_str).unwrap_or("");
        let m = mode.to_ascii_lowercase();
        if m == "host" || m.starts_with("container:") {
            return never(&format!("{f} {mode}"));
        }
    }
    // Every other option can loosen confinement: a seccomp profile, an apparmor profile, label=disable.
    // The daemon still takes the old `key:value` form.
    for opt in strings(field(hc, "SecurityOpt")?, "SecurityOpt")? {
        if ![
            "no-new-privileges",
            "no-new-privileges:true",
            "no-new-privileges=true",
        ]
        .contains(&opt)
        {
            return never(&format!("SecurityOpt {opt}"));
        }
    }
    let bind = |src: &str, ro: bool, f: &str| {
        // the daemon cleans the path before it mounts it
        let clean = clean(src);
        let matching = bind_paths.iter().filter(|b| b.path.is_match(&clean));
        match matching.map(|b| b.rw).max() {
            Some(rw) if src.starts_with('/') && (ro || rw) => Ok(()),
            Some(_) if src.starts_with('/') => Err(format!(
                "HostConfig.{f} source {src} is only allowed read-only"
            )),
            _ => Err(format!("HostConfig.{f} source {src} is not in bind_paths")),
        }
    };
    for b in strings(field(hc, "Binds")?, "Binds")? {
        // `src:dst[:opts]`. A source with a `/` is a host path, volume names can't have one.
        let mut parts = b.split(':');
        let src = parts.next().unwrap_or("");
        let ro = parts
            .nth(1)
            .is_some_and(|o| o.split(',').any(|o| o == "ro"));
        if src.contains('/') {
            bind(src, ro, "Binds")?;
        } else if !src.is_empty() {
            volumes.push(src.to_string());
        }
    }
    for m in field(hc, "Mounts")?
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let source = field(m, "Source")?.and_then(Value::as_str).unwrap_or("");
        match field(m, "Type")?.and_then(Value::as_str).unwrap_or("") {
            "bind" => {
                let ro = field(m, "ReadOnly")? == Some(&Value::Bool(true));
                bind(source, ro, "Mounts")?
            }
            "tmpfs" => {}
            // Local driver opts `type=none,o=bind,device=/` make a host bind.
            // shortcut: denies any driver options, allowlist them if a client needs some.
            "volume" => {
                let opts = match field(m, "VolumeOptions")? {
                    Some(vo) if !vo.is_null() => match field(vo, "DriverConfig")? {
                        Some(dc) if !dc.is_null() => field(dc, "Options")?,
                        _ => None,
                    },
                    _ => None,
                };
                if has_opts(opts) {
                    return never("Mounts volume DriverConfig.Options");
                }
                // no source is an anonymous volume
                if !source.is_empty() {
                    volumes.push(source.to_string());
                }
            }
            t => return never(&format!("Mounts type {t:?}")),
        }
    }
    Ok(volumes)
}

/// True when a driver options field is set to something other than null or `{}`.
pub fn has_opts(opts: Option<&Value>) -> bool {
    opts.is_some_and(|o| !o.is_null() && o != &Value::Object(Map::new()))
}

/// Lexically cleans an absolute path like Go's `path.Clean`.
fn clean(path: &str) -> String {
    let mut parts = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A string array field, or no strings when it is missing or null.
fn strings<'a>(v: Option<&'a Value>, name: &str) -> Result<Vec<&'a str>, String> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|s| s.as_str().ok_or(format!("{name} has a non-string entry")))
            .collect(),
        Some(_) => Err(format!("{name} is not an array")),
    }
}

/// Parses a JSON body the way the daemon reads it. Go matches keys case-insensitively, keeps the
/// last duplicate and merges repeated objects, while serde keeps only the last, so the proxy would
/// check something else than the daemon gets. A body with keys that fold to the same name, at any
/// level, is refused.
pub fn parse(body: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<NoDup>(body)
        .map(|v| v.0)
        .map_err(|e| format!("bad request body: {e}"))
}

/// Looks up `key` in a [`parse`]d object. Only the exact spelling is accepted, so the proxy and
/// the daemon read the same field: `labels` would also set `Labels`.
pub fn field<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    let obj = v.as_object().ok_or("request body is not a JSON object")?;
    match obj.keys().find(|k| *k != key && fold(k) == fold(key)) {
        Some(k) => Err(format!("body field {k:?} must be spelled {key:?}")),
        None => Ok(obj.get(key)),
    }
}

/// Folds a key the way Go's encoding/json matches it to a field. Beyond ASCII case, Unicode
/// simple folding maps only the Kelvin sign (to k) and the long s (to s) onto ASCII letters.
fn fold(key: &str) -> String {
    key.to_lowercase().replace('\u{17F}', "s")
}

struct NoDup(Value);

impl<'de> Deserialize<'de> for NoDup {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDup;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<NoDup, E> {
        Ok(NoDup(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<NoDup, E> {
        Ok(NoDup(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<NoDup, E> {
        Ok(NoDup(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<NoDup, E> {
        Ok(NoDup(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<NoDup, E> {
        Ok(NoDup(v.into()))
    }
    fn visit_unit<E>(self) -> Result<NoDup, E> {
        Ok(NoDup(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoDup, A::Error> {
        let mut items = Vec::new();
        while let Some(NoDup(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(NoDup(Value::Array(items)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoDup, A::Error> {
        let (mut seen, mut fields) = (HashSet::new(), Map::new());
        while let Some((k, NoDup(v))) = map.next_entry::<String, NoDup>()? {
            if !seen.insert(fold(&k)) {
                return Err(de::Error::custom(format!("duplicate key {k:?}")));
            }
            fields.insert(k, v);
        }
        Ok(NoDup(Value::Object(fields)))
    }
}
