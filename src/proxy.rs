use std::collections::HashMap;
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
use tokio::net::{TcpListener, UnixStream};

use crate::audit;
use crate::classify::{Classified, classify};
use crate::config::{Config, Resource};
use crate::policy::{self, Decision, Target, decide};
use crate::resolve::resolve;

type Body = Either<Incoming, Full<Bytes>>;

/// Request bodies the proxy reads (container create) are small JSON documents.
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
    let (checked, decision) = match classify(req.method(), &path, req.uri().query()) {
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
                _ if (r.resource, r.action) == (Resource::Container, "create") => {
                    read_json(&mut req)
                        .await
                        .and_then(|body| create_target(&r, &body))
                        .map_err(|e| format!("denied: bad create body: {e}"))
                }
                // A create names something that doesn't exist yet: check the name as written.
                _ if r.action == "create" => Ok(vec![Target {
                    name: r.target.clone().unwrap_or_default(),
                    labels: Default::default(),
                }]),
                None => Ok(Vec::new()),
                Some(id) => resolve(&socket, r.resource, id)
                    .await
                    .map_err(|e| format!("denied: cannot look up {}: {e}", r.resource.as_str())),
            };
            let d = match targets {
                Ok(t) => decide(&r, &t, &config),
                Err(reason) => Decision {
                    allow: false,
                    rule: None,
                    reason,
                },
            };
            (Some(r), d)
        }
    };
    audit::log(req.method().as_str(), &path, checked.as_ref(), &decision);
    if !decision.allow {
        return Ok(message(StatusCode::FORBIDDEN, &decision.reason));
    }
    Ok(match forward(req, &socket).await {
        Ok(resp) => resp.map(Either::Left),
        Err(e) => message(
            StatusCode::BAD_GATEWAY,
            &format!("proxy: docker socket: {e}"),
        ),
    })
}

/// Reads a JSON request body and puts the bytes back, so the request can still be forwarded.
async fn read_json(req: &mut Request<Body>) -> Result<Value, String> {
    let body = std::mem::replace(req.body_mut(), Either::Right(Full::default()));
    let bytes = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    *req.body_mut() = Either::Right(Full::new(bytes.clone()));
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// A container create is checked against the requested name and the labels it asks for.
fn create_target(r: &policy::Request, body: &Value) -> Result<Vec<Target>, String> {
    let labels: Option<HashMap<String, String>> =
        serde_json::from_value(body["Labels"].clone()).map_err(|e| format!("Labels: {e}"))?;
    Ok(vec![Target {
        name: r.target.clone().unwrap_or_default(),
        labels: labels.unwrap_or_default(),
    }])
}

async fn forward(
    req: Request<Body>,
    socket: &PathBuf,
) -> Result<Response<Incoming>, Box<dyn std::error::Error>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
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
