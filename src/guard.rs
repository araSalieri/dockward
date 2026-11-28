use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Rejects an exec create body that asks for `Privileged`, whatever the rules say.
pub fn exec(body: &[u8]) -> Result<(), String> {
    let Value::Object(fields) = parse(body)? else {
        return Err("exec body is not a JSON object".into());
    };
    let privileged = fields
        .iter()
        .any(|(k, v)| fold(k) == "privileged" && !matches!(v, Value::Bool(false) | Value::Null));
    if privileged {
        return Err("privileged exec is never allowed".into());
    }
    Ok(())
}

/// Parses JSON the way the guard needs: the daemon matches keys case-insensitively and takes the
/// last duplicate, so a body with keys that collide after case folding, at any level, is refused.
pub fn parse(body: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<NoDup>(body)
        .map(|v| v.0)
        .map_err(|e| format!("cannot parse body: {e}"))
}

/// Folds a key the way Go's encoding/json matches it to a field. Beyond ASCII case, Unicode
/// simple folding maps only the Kelvin sign (to k) and the long s (to s) onto ASCII letters.
pub fn fold(key: &str) -> String {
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
