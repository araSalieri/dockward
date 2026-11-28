use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http_body_util::{BodyExt, Either, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, UnixStream};

use crate::audit;
use crate::classify::{Classified, body_checks, classify};
use crate::config::{Config, Resource};
use crate::policy::{Decision, Request as PolicyRequest, Target, decide};
use crate::resolve::{deleted_tags, resolve};

type Body = Either<Incoming, Full<Bytes>>;

/// Create and connect bodies are small JSON documents.
const MAX_BODY: usize = 1 << 20;

pub async fn serve(listener: TcpListener, config: Arc<Config>, socket: Arc<PathBuf>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let (config, socket) = (config.clone(), socket.clone());
        tokio::spawn(async move {
            let svc = service_fn(move |req| handle(req, config.clone(), socket.clone()));
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

async fn handle(
    req: Request<Incoming>,
    config: Arc<Config>,
    socket: Arc<PathBuf>,
) -> Result<Response<Body>, Infallible> {
    let req = req.map(Either::Left);
    let path = req.uri().path().to_string();
    let classified = classify(req.method(), &path, req.uri().query());
    // The daemon lets form body params override the query string the rules saw. The CLI never sends forms.
    let form = req.headers().get_all(CONTENT_TYPE).iter().any(|v| {
        v.to_str().map_or(true, |v| {
            let media = v.split(';').next().unwrap_or("").trim();
            ["application/x-www-form-urlencoded", "multipart/form-data"]
                .iter()
                .any(|f| media.eq_ignore_ascii_case(f))
        })
    });
    let (mut req, body) = match classified {
        Classified::WithBody(_) => {
            let (parts, b) = req.into_parts();
            let bytes = Limited::new(b, MAX_BODY)
                .collect()
                .await
                .map(|c| c.to_bytes())
                .map_err(|e| format!("cannot read request body: {e}"));
            let full = Full::new(bytes.clone().unwrap_or_default());
            (Request::from_parts(parts, Either::Right(full)), Some(bytes))
        }
        _ => (req, None),
    };
    let (checked, decision) = match classified {
        _ if form => (
            None,
            Decision {
                allow: false,
                rule: None,
                reason: "denied: form bodies are not allowed".into(),
            },
        ),
        Classified::Open => (
            None,
            Decision {
                allow: true,
                rule: None,
                reason: "always allowed".into(),
            },
        ),
        Classified::Unknown => (
            None,
            Decision {
                allow: false,
                rule: None,
                reason: "denied: endpoint not covered by any rule".into(),
            },
        ),
        Classified::Blocked => (
            None,
            Decision {
                allow: false,
                rule: None,
                reason: "denied: swarm, services, nodes, tasks, plugins, secrets, configs, session and grpc endpoints are always denied".into(),
            },
        ),
        Classified::Checked(r) => {
            let mut d = check(&r, None, &config, &socket).await;
            if d.allow
                && r.action == "exec"
                && let Err(reason) = guard_exec(&mut req).await
            {
                d = Decision {
                    allow: false,
                    rule: None,
                    reason: format!("denied: {reason}"),
                };
            }
            (Some(r), d)
        }
        Classified::WithBody(r) => {
            match body
                .expect("body read for WithBody")
                .and_then(|b| body_checks(r.clone(), &b, &config.bind_paths))
            {
                Err(e) => (
                    Some(r),
                    Decision {
                        allow: false,
                        rule: None,
                        reason: format!("denied: {e}"),
                    },
                ),
                Ok(checks) => check_each(checks, &config, &socket).await,
            }
        }
        Classified::All(checks) => check_each(checks, &config, &socket).await,
        Classified::Denied(reason) => (
            None,
            Decision {
                allow: false,
                rule: None,
                reason,
            },
        ),
    };
    audit::log(req.method().as_str(), &path, checked.as_ref(), &decision);
    if !decision.allow {
        // Read the upload first: answering mid-upload breaks the client's pipe and hides the reason.
        let mut body = req.into_body();
        while let Some(Ok(_)) = body.frame().await {}
        return Ok(message(StatusCode::FORBIDDEN, &decision.reason));
    }
    let client_upgrade = hyper::upgrade::on(&mut req);
    Ok(match forward(req, &socket).await {
        Ok(mut resp) => {
            // attach and exec hijack the connection: once both sides switch, pipe raw bytes both ways
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let daemon_upgrade = hyper::upgrade::on(&mut resp);
                tokio::spawn(async move {
                    if let (Ok(c), Ok(d)) = (client_upgrade.await, daemon_upgrade.await) {
                        let _ =
                            copy_bidirectional(&mut TokioIo::new(c), &mut TokioIo::new(d)).await;
                    }
                });
            }
            resp.map(Either::Left)
        }
        Err(e) => message(
            StatusCode::BAD_GATEWAY,
            &format!("proxy: docker socket: {e}"),
        ),
    })
}

/// Looks up the request's target on the daemon, unless `given`, then applies the rules.
async fn check(
    r: &PolicyRequest,
    given: Option<Target>,
    config: &Config,
    socket: &Path,
) -> Decision {
    let targets = match (given, &r.target) {
        (Some(t), _) => Ok(vec![t]),
        (None, None) => Ok(Vec::new()),
        (None, Some(id)) => resolve(socket, r.resource, id).await.map(|t| {
            if (r.resource, r.action) == (Resource::Image, "delete") {
                deleted_tags(id, t)
            } else {
                t
            }
        }),
    };
    match targets {
        Ok(t) => decide(r, &t, config),
        Err(e) => Decision {
            allow: false,
            rule: None,
            reason: format!("denied: cannot look up {}: {e}", r.resource.as_str()),
        },
    }
}

/// Applies each check in turn and stops at the first deny.
/// Returns that deny, or the first allow, with the request it is about.
async fn check_each(
    checks: Vec<(PolicyRequest, Option<Target>)>,
    config: &Config,
    socket: &Path,
) -> (Option<PolicyRequest>, Decision) {
    let mut first = None;
    let mut denied = None;
    for (r, given) in checks {
        let d = check(&r, given, config, socket).await;
        if !d.allow {
            denied = Some((r, d));
            break;
        }
        first.get_or_insert((r, d));
    }
    let (r, d) = denied.or(first).expect("at least one check");
    (Some(r), d)
}

/// Buffers the exec create body and rejects `Privileged`, whatever the rules say.
async fn guard_exec(req: &mut Request<Body>) -> Result<(), String> {
    let body = std::mem::replace(req.body_mut(), Either::Right(Full::default()));
    let bytes = Limited::new(body, 1 << 20)
        .collect()
        .await
        .map_err(|e| format!("cannot read exec body: {e}"))?
        .to_bytes();
    *req.body_mut() = Either::Right(Full::new(bytes.clone()));
    crate::guard::exec(&bytes)
}

async fn forward(
    req: Request<Body>,
    socket: &PathBuf,
) -> Result<Response<Incoming>, Box<dyn std::error::Error>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn.with_upgrades());
    Ok(sender.send_request(req).await?)
}

fn message(status: StatusCode, msg: &str) -> Response<Body> {
    let body = serde_json::json!({ "message": msg }).to_string();
    let mut resp = Response::new(Either::Right(Full::new(Bytes::from(body))));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    resp
}
