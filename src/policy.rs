use std::collections::HashMap;

use crate::config::{Config, Effect, Resource};

/// A resolved target: the real name and labels rules are checked against.
#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub labels: HashMap<String, String>,
}

impl Target {
    /// A target with only a name, such as a name a request creates.
    pub fn named(name: impl Into<String>) -> Target {
        Target {
            name: name.into(),
            labels: HashMap::new(),
        }
    }
}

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
    /// The names the rules were checked against, as looked up on the daemon. Set by the proxy.
    pub names: Vec<String>,
}

impl Decision {
    /// A deny that no rule made.
    pub fn deny(reason: impl Into<String>) -> Decision {
        Decision {
            allow: false,
            rule: None,
            reason: reason.into(),
            names: Vec::new(),
        }
    }
}

/// `targets` are what to check. Empty means the request has no target (e.g. list).
/// Any matching deny wins, then every target needs a matching allow, else deny.
pub fn decide(req: &Request, targets: &[Target], config: &Config) -> Decision {
    let names: Vec<Option<&Target>> = if targets.is_empty() {
        vec![None]
    } else {
        targets.iter().map(Some).collect()
    };
    let first = |effect: Effect, t: Option<&Target>| {
        let name = t.map(|t| t.name.strip_prefix('/').unwrap_or(&t.name));
        config.rules.iter().enumerate().find(|(_, r)| {
            r.effect == effect
                && r.resource == req.resource
                && r.actions.iter().any(|a| a == req.action)
                && r.name
                    .as_ref()
                    .is_none_or(|re| name.is_some_and(|n| re.is_match(n)))
                && r.labels.iter().all(|(k, re)| {
                    t.and_then(|t| t.labels.get(k))
                        .is_some_and(|v| re.is_match(v))
                })
        })
    };
    for &name in &names {
        if let Some((i, r)) = first(Effect::Deny, name) {
            return Decision {
                rule: Some(i + 1),
                ..Decision::deny(format!("denied by {}", r.text))
            };
        }
    }
    let mut allowed_by = None;
    for &name in &names {
        match first(Effect::Allow, name) {
            Some((i, _)) => allowed_by = allowed_by.or(Some(i + 1)),
            None => {
                return Decision::deny(format!(
                    "denied: no rule allows {} {}{}",
                    req.resource.as_str(),
                    req.action,
                    name.filter(|t| !t.name.is_empty())
                        .map(|t| format!(" on {}", t.name.trim_start_matches('/')))
                        .unwrap_or_default()
                ));
            }
        }
    }
    Decision {
        allow: true,
        rule: allowed_by,
        reason: "allowed".into(),
        names: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{Classified, classify};
    use crate::config::parse;
    use hyper::Method;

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
        let targets: Vec<Target> = target.into_iter().map(Target::named).collect();
        decide(&req, &targets, &config)
    }

    #[test]
    fn label_rules() {
        let config = parse(
            r#"
rules:
  - {resource: container, actions: [delete], effect: allow}
  - {resource: container, actions: [delete], labels: {env: "prod|staging"}, effect: deny}
"#,
        )
        .unwrap();
        let req = Request {
            resource: Resource::Container,
            action: "delete",
            target: Some("x".into()),
        };
        // (labels, denied by rule 2)
        let cases: &[(&[(&str, &str)], bool)] = &[
            (&[("env", "prod")], true),
            (&[("env", "staging"), ("team", "a")], true),
            // the value regex must match the whole value
            (&[("env", "production")], false),
            (&[("env", "preprod")], false),
            // the key must match exactly
            (&[("ENV", "prod")], false),
            (&[], false),
        ];
        for &(labels, denied) in cases {
            let t = Target {
                name: "anything".into(),
                labels: labels.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
            };
            let d = decide(&req, &[t], &config);
            assert_eq!(d.allow, !denied, "{labels:?}: {}", d.reason);
        }
        let d = decide(
            &req,
            &[Target {
                name: "x".into(),
                labels: [("env".into(), "prod".into())].into(),
            }],
            &config,
        );
        assert_eq!(
            d.reason,
            "denied by rule 2 (deny container [delete] labels={env=prod|staging})"
        );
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
    fn aliases_expand_to_fixed_verb_sets() {
        let sets: &[(&str, &[&str])] = &[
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
        for &(alias, verbs) in sets {
            let policy =
                format!("rules: [{{resource: container, actions: [{alias}], effect: allow}}]");
            for &action in crate::config::ACTIONS.iter().chain(verbs) {
                let d = check(&policy, action, Some("x"));
                assert_eq!(
                    d.allow,
                    verbs.contains(&action),
                    "{alias} {action}: {}",
                    d.reason
                );
            }
        }
    }

    #[test]
    fn example_policy_allows_crud_except_on_deployment_resources() {
        let config = parse(include_str!("../example/config.yaml")).unwrap();
        let allowed = |resource, action, target: Option<&str>| {
            let req = Request {
                resource,
                action,
                target: target.map(String::from),
            };
            let targets: Vec<Target> = target.into_iter().map(Target::named).collect();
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
            (Container, "wait", Some("deployment-api"), true),
            (Container, "delete", Some("deployment-api"), false),
            (Container, "create", Some("deployment-api"), false),
            (Container, "exec", Some("deployment-api"), false),
            (Container, "stop", Some("deployment-api"), false),
            (Container, "rename", Some("deployment-api"), false),
            (Container, "archive-read", Some("deployment-api"), false),
            (Image, "pull", Some("busybox:latest"), true),
            (Image, "delete", Some("busybox:latest"), true),
            (Image, "inspect", Some("deployment-api:latest"), true),
            // pull, build and commit could overwrite a deployment tag too
            (Image, "pull", Some("deployment-api:latest"), false),
            (Image, "build", Some("deployment-api:latest"), false),
            (Image, "create", Some("deployment-api:latest"), false),
            (Image, "tag", Some("deployment-api:latest"), false),
            (Image, "push", Some("deployment-api:latest"), false),
            (Image, "delete", Some("deployment-api:latest"), false),
            (Volume, "create", Some("data"), true),
            (Volume, "delete", Some("data"), true),
            (Network, "create", Some("net"), true),
            (Network, "connect", Some("net"), true),
            // prune has no target, so it could remove deployment resources
            (Container, "prune", None, false),
            (Image, "prune", None, false),
            (Volume, "prune", None, false),
            (Network, "prune", None, false),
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
    fn multi_target_requests_need_every_target_allowed() {
        let config = parse(
            r#"
rules:
  - {resource: image, actions: [inspect, create], effect: allow}
  - {resource: image, actions: [inspect, create], name: "deployment-.*", effect: deny}
  - {resource: container, actions: [rename, create, archive-read], effect: allow}
  - {resource: container, actions: [rename, create, archive-read], name: "deployment-.*", effect: deny}
"#,
        )
        .unwrap();

        // an image with several tags: any denied tag denies
        let inspect = Request {
            resource: Resource::Image,
            action: "inspect",
            target: Some("sha256:abc".into()),
        };
        let tags = |names: &[&str]| names.iter().copied().map(Target::named).collect::<Vec<_>>();
        let d = decide(
            &inspect,
            &tags(&["app:latest", "deployment-app:v2"]),
            &config,
        );
        assert_eq!((d.allow, d.rule), (false, Some(2)), "{}", d.reason);
        let d = decide(&inspect, &tags(&["app:latest", "other:1"]), &config);
        assert!(d.allow, "{}", d.reason);

        // rename and commit: every check the classifier makes must allow
        let allowed = |path: &str, query: &str| {
            let Classified::All(checks) = classify(&Method::POST, path, Some(query)) else {
                panic!("{path}?{query} is not a multi-check request");
            };
            checks.into_iter().all(|(r, t)| {
                let t = t.unwrap_or_else(|| Target::named(r.target.clone().unwrap()));
                decide(&r, &[t], &config).allow
            })
        };
        assert!(allowed("/containers/app/rename", "name=new"));
        assert!(!allowed("/containers/deployment-x/rename", "name=new"));
        assert!(!allowed("/containers/app/rename", "name=deployment-y"));
        assert!(allowed("/commit", "container=app&repo=img&tag=1"));
        assert!(!allowed("/commit", "container=deployment-x&repo=img"));
        assert!(!allowed("/commit", "container=app&repo=deployment-img"));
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
