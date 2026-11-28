use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use http_body_util::{Either, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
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
                .await;
        });
    }
}

async fn handle(
    req: Request<Incoming>,
    config: Arc<Config>,
    socket: Arc<PathBuf>,
) -> Result<Response<Body>, Infallible> {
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
            let d = match targets {
                Ok(t) => decide(&r, &t, &config),
                Err(e) => Decision {
                    allow: false,
                    rule: None,
                    reason: format!("denied: cannot look up {}: {e}", r.resource.as_str()),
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

async fn forward(
    req: Request<Incoming>,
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
