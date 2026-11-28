mod audit;
mod classify;
mod config;
mod guard;
mod policy;
mod proxy;
mod resolve;

use std::env::var;
use std::process::exit;
use std::sync::Arc;

use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let path = var("PROXY_CONFIG").unwrap_or_else(|_| "/config.yaml".into());
    let listen = var("PROXY_LISTEN").unwrap_or_else(|_| "0.0.0.0:2375".into());
    let socket = var("DOCKER_SOCKET").unwrap_or_else(|_| "/var/run/docker.sock".into());

    let config = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|s| config::parse(&s));
    let config = config.unwrap_or_else(|e| {
        eprintln!("invalid config {path}: {e}");
        exit(1)
    });
    let listener = TcpListener::bind(&listen).await.unwrap_or_else(|e| {
        eprintln!("cannot listen on {listen}: {e}");
        exit(1)
    });
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(listen);
    println!(
        "{}",
        serde_json::json!({ "level": "info", "msg": "listening", "addr": addr })
    );
    proxy::serve(listener, Arc::new(config), Arc::new(socket.into())).await
}
