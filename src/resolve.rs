use std::collections::HashMap;
use std::path::Path;

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::UnixStream;

use crate::config::Resource;
use crate::policy::Target;

/// Turns the identifier in a request (name, full ID or ID prefix) into the names and labels rules check,
/// by calling inspect on the daemon. A 404 falls back to the identifier as written.
/// Any other failure is an error, and the caller denies the request.
pub async fn resolve(socket: &Path, resource: Resource, id: &str) -> Result<Vec<Target>, String> {
    let (path, labels) = match resource {
        Resource::Container => (format!("/containers/{id}/json"), "/Config/Labels"),
        Resource::Volume => (format!("/volumes/{id}"), "/Labels"),
        Resource::Network => (format!("/networks/{id}"), "/Labels"),
        r => return Err(format!("no resolver for {}", r.as_str())),
    };
    let (status, body) = get(socket, &path).await.map_err(|e| e.to_string())?;
    if status == StatusCode::NOT_FOUND {
        return Ok(vec![Target {
            name: id.to_string(),
            labels: Default::default(),
        }]);
    }
    if status != StatusCode::OK {
        return Err(format!("inspect returned {status}"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let name = v["Name"].as_str().ok_or("inspect has no Name")?;
    let labels: Option<HashMap<String, String>> =
        serde_json::from_value(v.pointer(labels).cloned().unwrap_or_default())
            .map_err(|e| e.to_string())?;
    Ok(vec![Target {
        name: name.to_string(),
        labels: labels.unwrap_or_default(),
    }])
}

async fn get(socket: &Path, path: &str) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    let req = Request::get(path)
        .header("Host", "docker")
        .body(Empty::<Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    Ok((status, resp.into_body().collect().await?.to_bytes()))
}
