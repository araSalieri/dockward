use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use http_body_util::{BodyExt, Either, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, UnixStream};

use crate::audit;
use crate::classify::{Classified, classify};
use crate::config::Config;
use crate::policy::{Decision, decide};
use crate::resolve::resolve;

type Body = Either<Incoming, Full<Bytes>>;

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
    let mut req = req.map(Either::Left);
    let path = req.uri().path().to_string();
    let (checked, decision) = match classify(req.method(), &path) {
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
        Classified::Checked(r) => {
            let targets = match &r.target {
                None => Ok(Vec::new()),
                Some(id) => resolve(&socket, r.resource, id).await,
            };
            let mut d = match targets {
                Ok(t) => decide(&r, &t, &config),
                Err(e) => Decision {
                    allow: false,
                    rule: None,
                    reason: format!("denied: cannot look up {}: {e}", r.resource.as_str()),
                },
            };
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
    };
    audit::log(req.method().as_str(), &path, checked.as_ref(), &decision);
    if !decision.allow {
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

/// Buffers the exec create body and rejects `Privileged`, whatever the rules say.
async fn guard_exec(req: &mut Request<Body>) -> Result<(), String> {
    let body = std::mem::replace(req.body_mut(), Either::Right(Full::default()));
    let bytes = Limited::new(body, 1 << 20)
        .collect()
        .await
        .map_err(|e| format!("cannot read exec body: {e}"))?
        .to_bytes();
    *req.body_mut() = Either::Right(Full::new(bytes.clone()));
    let fields: serde_json::Map<String, Value> =
        serde_json::from_slice(&bytes).map_err(|e| format!("cannot parse exec body: {e}"))?;
    // The daemon matches keys case-insensitively and the last duplicate wins, so any non-false match is rejected.
    let privileged = fields.iter().any(|(k, v)| {
        k.to_lowercase() == "privileged" && !matches!(v, Value::Bool(false) | Value::Null)
    });
    if privileged {
        return Err("privileged exec is never allowed".into());
    }
    Ok(())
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
