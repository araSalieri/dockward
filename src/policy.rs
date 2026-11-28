use crate::config::{Config, Effect, Resource};

/// What the classifier saw in a request that rules can check.
#[derive(Debug, Clone)]
pub struct Request {
    pub resource: Resource,
    pub action: &'static str,
    /// The identifier as written in the request, if the endpoint has one.
    pub target: Option<String>,
}

#[derive(Debug, PartialEq)]
pub struct Decision {
    pub allow: bool,
    /// 1-based index of the deciding rule, `None` for the default deny.
    pub rule: Option<usize>,
    pub reason: String,
}

/// `targets` are the names to check. Empty means the request has no target (e.g. list).
/// Any matching deny wins, then every target needs a matching allow, else deny.
pub fn decide(req: &Request, targets: &[String], config: &Config) -> Decision {
    let names: Vec<Option<&str>> = if targets.is_empty() {
        vec![None]
    } else {
        targets
            .iter()
            .map(|t| Some(t.strip_prefix('/').unwrap_or(t)))
            .collect()
    };
    let first = |effect: Effect, name: Option<&str>| {
        config.rules.iter().enumerate().find(|(_, r)| {
            r.effect == effect
                && r.resource == req.resource
                && r.actions.iter().any(|a| a == req.action)
                && r.name
                    .as_ref()
                    .is_none_or(|re| name.is_some_and(|n| re.is_match(n)))
        })
    };
    for &name in &names {
        if let Some((i, r)) = first(Effect::Deny, name) {
            return Decision {
                allow: false,
                rule: Some(i + 1),
                reason: format!("denied by {}", r.text),
            };
        }
    }
    let mut allowed_by = None;
    for &name in &names {
        match first(Effect::Allow, name) {
            Some((i, _)) => allowed_by = allowed_by.or(Some(i + 1)),
            None => {
                return Decision {
                    allow: false,
                    rule: None,
                    reason: format!(
                        "denied: no rule allows {} {}{}",
                        req.resource.as_str(),
                        req.action,
                        name.map(|n| format!(" on {n}")).unwrap_or_default()
                    ),
                };
            }
        }
    }
    Decision {
        allow: true,
        rule: allowed_by,
        reason: "allowed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    const POLICY: &str = r#"
rules:
  - resource: container
    actions: [delete, inspect]
    effect: allow
  - resource: container
    actions: [delete]
    name: "deployment-.*"
    effect: deny
"#;

    fn check(policy: &str, action: &'static str, target: Option<&str>) -> Decision {
        let config = parse(policy).unwrap();
        let req = Request {
            resource: Resource::Container,
            action,
            target: target.map(String::from),
        };
        let targets: Vec<String> = target.into_iter().map(String::from).collect();
        decide(&req, &targets, &config)
    }

    /// (policy, action, target, allowed, deciding rule)
    type Case = (
        &'static str,
        &'static str,
        Option<&'static str>,
        bool,
        Option<usize>,
    );

    #[test]
    fn table() {
        let cases: &[Case] = &[
            // deny beats allow, whatever the rule order
            (POLICY, "delete", Some("deployment-x"), false, Some(2)),
            // anchored: the regex must match the whole name
            (POLICY, "delete", Some("my-deployment-x"), true, Some(1)),
            (POLICY, "delete", Some("deployment"), true, Some(1)),
            // Docker's leading slash is ignored
            (POLICY, "delete", Some("/deployment-x"), false, Some(2)),
            // allow rule without name matches any name
            (POLICY, "delete", Some("scratch-x"), true, Some(1)),
            (POLICY, "inspect", Some("deployment-x"), true, Some(1)),
            // nothing matches: deny by default
            (POLICY, "list", None, false, None),
            ("rules: []", "delete", Some("scratch-x"), false, None),
            // a rule with a name regex does not match a request without a target
            (
                "rules: [{resource: container, actions: [list], name: '.*', effect: allow}]",
                "list",
                None,
                false,
                None,
            ),
        ];
        for &(policy, action, target, allow, rule) in cases {
            let d = check(policy, action, target);
            assert_eq!(
                (d.allow, d.rule),
                (allow, rule),
                "{action} {target:?}: {}",
                d.reason
            );
        }
    }

    #[test]
    fn example_policy_allows_crud_except_on_deployment_containers() {
        let config = parse(include_str!("../example/config.yaml")).unwrap();
        let allowed = |resource, action, target: Option<&str>| {
            let req = Request {
                resource,
                action,
                target: target.map(String::from),
            };
            let targets: Vec<String> = target.into_iter().map(String::from).collect();
            decide(&req, &targets, &config).allow
        };
        use Resource::*;
        for (resource, action, target, want) in [
            (Container, "list", None, true),
            (Container, "create", Some("scratch"), true),
            (Container, "delete", Some("scratch"), true),
            (Container, "exec", Some("scratch"), true),
            (Container, "inspect", Some("deployment-api"), true),
            (Container, "logs", Some("deployment-api"), true),
            (Container, "delete", Some("deployment-api"), false),
            (Container, "create", Some("deployment-api"), false),
            (Container, "exec", Some("deployment-api"), false),
            (Container, "stop", Some("deployment-api"), false),
            (Container, "rename", Some("deployment-api"), false),
            (Container, "archive-read", Some("deployment-api"), false),
            // prune has no target, so it could remove stopped deployment containers
            (Container, "prune", None, false),
            (Image, "pull", Some("busybox"), true),
            (Image, "delete", Some("busybox"), true),
            (Volume, "create", Some("data"), true),
            (Volume, "delete", Some("data"), true),
            (Network, "create", Some("net"), true),
            (Network, "connect", Some("net"), true),
            (System, "info", None, true),
        ] {
            assert_eq!(
                allowed(resource, action, target),
                want,
                "{resource:?} {action} {target:?}"
            );
        }
    }

    #[test]
    fn deny_reason_names_the_rule() {
        let d = check(POLICY, "delete", Some("deployment-x"));
        assert_eq!(
            d.reason,
            "denied by rule 2 (deny container [delete] name=deployment-.*)"
        );
    }
}
