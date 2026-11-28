use serde_json::json;

use crate::policy::{Decision, Request};

/// One JSON line per decision on stdout. Denials are logged at warn level.
pub fn log(method: &str, path: &str, req: Option<&Request>, d: &Decision) {
    let line = json!({
        "level": if d.allow { "info" } else { "warn" },
        "method": method,
        "path": path,
        "resource": req.map(|r| r.resource.as_str()),
        "action": req.map(|r| r.action),
        "target": req.and_then(|r| r.target.as_deref()),
        "names": d.names,
        "rule": d.rule,
        "result": if d.allow { "allow" } else { "deny" },
        "reason": d.reason,
    });
    println!("{line}");
}
