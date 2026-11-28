use std::collections::BTreeMap;

use regex::Regex;
use serde::Deserialize;

/// Every action a rule may name. The classifier only emits actions from this list.
pub const ACTIONS: &[&str] = &[
    "list",
    "inspect",
    "create",
    "start",
    "stop",
    "restart",
    "kill",
    "pause",
    "unpause",
    "delete",
    "rename",
    "update",
    "exec",
    "attach",
    "logs",
    "stats",
    "top",
    "archive-read",
    "archive-write",
    "pull",
    "push",
    "tag",
    "build",
    "prune",
    "connect",
    "disconnect",
    "info",
    "events",
    "df",
    "wait",
];

/// What each alias expands to. `delete` is both a verb and an alias. `prune` is in no alias
/// because it removes resources without naming them, so name rules can't protect them.
const ALIASES: &[(&str, &[&str])] = &[
    (
        "read",
        &[
            "list",
            "inspect",
            "logs",
            "stats",
            "top",
            "archive-read",
            "info",
            "events",
            "df",
            "wait",
        ],
    ),
    (
        "write",
        &[
            "create",
            "start",
            "stop",
            "restart",
            "kill",
            "pause",
            "unpause",
            "rename",
            "update",
            "archive-write",
            "pull",
            "push",
            "tag",
            "build",
            "connect",
            "disconnect",
        ],
    ),
    ("delete", &["delete"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Resource {
    Container,
    Image,
    Volume,
    Network,
    System,
}

impl Resource {
    pub fn as_str(self) -> &'static str {
        match self {
            Resource::Container => "container",
            Resource::Image => "image",
            Resource::Volume => "volume",
            Resource::Network => "network",
            Resource::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug)]
pub struct Rule {
    pub resource: Resource,
    pub actions: Vec<String>,
    /// Full-match regex, compiled as `^(?:...)$`. `None` matches any name.
    pub name: Option<Regex>,
    /// Exact key, full-match value regex. Every pair must match.
    pub labels: Vec<(String, Regex)>,
    pub effect: Effect,
    /// How the rule reads in the config, used in deny messages.
    pub text: String,
}

#[derive(Debug)]
pub struct Config {
    pub rules: Vec<Rule>,
    /// Host paths container create may bind mount. Empty by default.
    pub bind_paths: Vec<BindPath>,
}

#[derive(Debug)]
pub struct BindPath {
    /// Full-match regex on the cleaned source path.
    pub path: Regex,
    /// Whether the bind may be read-write. Read-only by default.
    pub rw: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    bind_paths: Vec<RawBindPath>,
}

/// A regex, or `{path: <regex>, rw: true}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawBindPath {
    Path(String),
    Entry(BindEntry),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindEntry {
    path: String,
    #[serde(default)]
    rw: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    resource: Resource,
    actions: Vec<String>,
    name: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    effect: Effect,
}

pub fn parse(yaml: &str) -> Result<Config, String> {
    let raw: RawConfig = serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())?;
    let rules = raw
        .rules
        .into_iter()
        .enumerate()
        .map(|(i, r)| compile(i + 1, r))
        .collect::<Result<_, _>>()?;
    let bind_paths = raw
        .bind_paths
        .into_iter()
        .map(|p| {
            let (p, rw) = match p {
                RawBindPath::Path(p) => (p, false),
                RawBindPath::Entry(e) => (e.path, e.rw),
            };
            let path = full_match(&p).map_err(|e| format!("bad bind_paths regex: {e}"))?;
            Ok(BindPath { path, rw })
        })
        .collect::<Result<_, String>>()?;
    Ok(Config { rules, bind_paths })
}

/// Compiles `p` to match whole strings only.
fn full_match(p: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{p})$"))
}

fn compile(n: usize, r: RawRule) -> Result<Rule, String> {
    let mut actions = Vec::new();
    for a in &r.actions {
        match ALIASES.iter().find(|(alias, _)| alias == a) {
            Some((_, verbs)) => actions.extend(verbs.iter().map(|v| v.to_string())),
            None if ACTIONS.contains(&a.as_str()) => actions.push(a.clone()),
            None => return Err(format!("rule {n}: unknown action {a:?}")),
        }
    }
    let full =
        |p: &str, what: &str| full_match(p).map_err(|e| format!("rule {n}: bad {what} regex: {e}"));
    let name = r.name.as_deref().map(|p| full(p, "name")).transpose()?;
    let labels = r
        .labels
        .iter()
        .map(|(k, v)| Ok((k.clone(), full(v, &format!("label {k}"))?)))
        .collect::<Result<_, String>>()?;
    let mut text = format!(
        "rule {n} ({} {} [{}]",
        if r.effect == Effect::Allow {
            "allow"
        } else {
            "deny"
        },
        r.resource.as_str(),
        r.actions.join(", ")
    );
    if let Some(p) = &r.name {
        text += &format!(" name={p}");
    }
    if !r.labels.is_empty() {
        let pairs: Vec<String> = r.labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        text += &format!(" labels={{{}}}", pairs.join(", "));
    }
    text += ")";
    Ok(Rule {
        resource: r.resource,
        actions,
        name,
        labels,
        effect: r.effect,
        text,
    })
}
