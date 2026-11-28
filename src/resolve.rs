use std::collections::HashMap;
use std::error::Error;
use std::path::Path;

use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::UnixStream;

use crate::classify::image_ref;
use crate::config::Resource;
use crate::policy::{Request as PolicyRequest, Target};

/// Turns the identifier in a request (name, full ID or ID prefix) into the names and labels rules check,
/// by calling inspect on the daemon. A 404 falls back to the identifier as written (in its
/// [`image_ref`] form for images).
/// Any other failure is an error, and the caller denies the request.
pub async fn resolve(socket: &Path, r: &PolicyRequest, id: &str) -> Result<Vec<Target>, String> {
    let resource = r.resource;
    let (path, labels) = match resource {
        Resource::Container => (format!("/containers/{id}/json"), "/Config/Labels"),
        Resource::Volume => (format!("/volumes/{id}"), "/Labels"),
        Resource::Network => (format!("/networks/{id}"), "/Labels"),
        Resource::Image => (format!("/images/{id}/json"), "/Config/Labels"),
        r => return Err(format!("no resolver for {}", r.as_str())),
    };
    let (status, body) = get(socket, &path).await.map_err(|e| e.to_string())?;
    if status == StatusCode::NOT_FOUND {
        let name = match resource {
            Resource::Image => image_ref(id),
            _ => id.to_string(),
        };
        return Ok(vec![Target::named(name)]);
    }
    if status != StatusCode::OK {
        return Err(format!("inspect returned {status}"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let labels: Option<HashMap<String, String>> =
        serde_json::from_value(v.pointer(labels).cloned().unwrap_or_default())
            .map_err(|e| e.to_string())?;
    let labels = labels.unwrap_or_default();
    let names = match resource {
        // Every tag of the image. An untagged image is checked by the identifier as written.
        Resource::Image => {
            let tags: Option<Vec<String>> =
                serde_json::from_value(v["RepoTags"].clone()).map_err(|e| e.to_string())?;
            match tags {
                Some(tags) if !tags.is_empty() && r.action == "delete" => {
                    deleted_tags(id, v["Id"].as_str().unwrap_or(""), tags)
                }
                Some(tags) if !tags.is_empty() => tags,
                _ => vec![id.to_string()],
            }
        }
        _ => vec![v["Name"].as_str().ok_or("inspect has no Name")?.to_string()],
    };
    Ok(names
        .into_iter()
        .map(|name| Target {
            name,
            labels: labels.clone(),
        })
        .collect())
}

/// Deleting one tag of an image by its name only removes that tag, so only that tag is checked.
/// By ID or digest the whole image may go, so every tag is. The daemon deletes by ID whenever
/// the reference is a prefix of the image ID, even if it also names a tag.
fn deleted_tags(id: &str, image_id: &str, tags: Vec<String>) -> Vec<String> {
    let named = image_ref(id);
    let id_prefix = image_id.starts_with(id)
        || image_id
            .strip_prefix("sha256:")
            .is_some_and(|i| i.starts_with(id));
    match tags
        .iter()
        .find(|t| **t == named && !id.contains('@') && !id_prefix)
    {
        Some(t) => vec![t.clone()],
        None => tags,
    }
}

async fn get(socket: &Path, path: &str) -> Result<(StatusCode, Bytes), Box<dyn Error>> {
    let req = Request::get(path)
        .header("Host", "docker")
        .body(Empty::<Bytes>::new())?;
    let resp = send(socket, req).await?;
    let status = resp.status();
    Ok((status, resp.into_body().collect().await?.to_bytes()))
}

/// Sends one request to the daemon on a new connection, which stays open for an upgrade
/// (attach and exec hijack it).
pub async fn send<B>(socket: &Path, req: Request<B>) -> Result<Response<Incoming>, Box<dyn Error>>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn.with_upgrades());
    Ok(sender.send_request(req).await?)
}
