use std::collections::HashMap;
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
use serde_json::Value;
use tokio::net::{TcpListener, UnixStream};

use crate::audit;
use crate::classify::{Classified, classify};
use crate::config::Config;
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
    // The daemon lets form body params override the query string the rules saw. The CLI never sends forms.
    let form = req.headers().get_all(CONTENT_TYPE).iter().any(|v| {
        v.to_str().map_or(true, |v| {
            let media = v.split(';').next().unwrap_or("").trim();
            ["application/x-www-form-urlencoded", "multipart/form-data"]
                .iter()
                .any(|f| media.eq_ignore_ascii_case(f))
        })
    });
    let (checked, decision) = match classify(req.method(), &path, req.uri().query()) {
        _ if form => (None, denied("denied: form bodies are not allowed".into())),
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
            denied("denied: endpoint not covered by any rule".into()),
        ),
        Classified::Checked(r) => check_all(vec![r], &config, &socket).await,
        Classified::All(rs) => check_all(rs, &config, &socket).await,
        Classified::Create(r) => {
            let d = match read_json(&mut req)
                .await
                .and_then(|body| create_target(&r, &body))
            {
                Ok(t) => decide(&r, &t, &config),
                Err(e) => denied(format!("denied: bad create body: {e}")),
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

/// Decides each request in turn and stops at the first deny.
/// Returns the decision and the request it is about, for the audit log.
async fn check_all(
    rs: Vec<policy::Request>,
    config: &Config,
    socket: &Path,
) -> (Option<policy::Request>, Decision) {
    let mut out = (None, denied("denied: nothing to check".into()));
    for r in rs {
        let targets = match &r.target {
            // A create names something that doesn't exist yet: check the name as written.
            Some(name) if r.action == "create" => Ok(vec![Target {
                name: name.clone(),
                labels: Default::default(),
            }]),
            None => Ok(Vec::new()),
            Some(id) => resolve(socket, r.resource, id).await,
        };
        let d = match targets {
            Ok(t) => decide(&r, &t, config),
            Err(e) => denied(format!(
                "denied: cannot look up {}: {e}",
                r.resource.as_str()
            )),
        };
        let allow = d.allow;
        if out.0.is_none() || !allow {
            out = (Some(r), d);
        }
        if !allow {
            break;
        }
    }
    out
}

fn denied(reason: String) -> Decision {
    Decision {
        allow: false,
        rule: None,
        reason,
    }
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
