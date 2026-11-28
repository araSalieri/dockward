use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Rejects an exec create body that asks for `Privileged`, whatever the rules say.
pub fn exec(body: &[u8]) -> Result<(), String> {
    let v = parse(body)?;
    if field(&v, "Privileged")?.is_some_and(|p| !matches!(p, Value::Bool(false) | Value::Null)) {
        return Err("privileged exec is never allowed".into());
    }
    Ok(())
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
                return Err(de::Error::custom(format!("repeated key {k:?}")));
            }
            fields.insert(k, v);
        }
        Ok(NoDup(Value::Object(fields)))
    }
}
