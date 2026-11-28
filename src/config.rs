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
    "commit",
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
    pub effect: Effect,
    /// How the rule reads in the config, used in deny messages.
    pub text: String,
}

#[derive(Debug)]
pub struct Config {
    pub rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    resource: Resource,
    actions: Vec<String>,
    name: Option<String>,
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
    Ok(Config { rules })
}

fn compile(n: usize, r: RawRule) -> Result<Rule, String> {
    for a in &r.actions {
        if !ACTIONS.contains(&a.as_str()) {
            return Err(format!("rule {n}: unknown action {a:?}"));
        }
    }
    let name = r
        .name
        .as_deref()
        .map(|p| {
            Regex::new(&format!("^(?:{p})$")).map_err(|e| format!("rule {n}: bad name regex: {e}"))
        })
        .transpose()?;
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
    text += ")";
    Ok(Rule {
        resource: r.resource,
        actions: r.actions,
        name,
        effect: r.effect,
        text,
    })
}
