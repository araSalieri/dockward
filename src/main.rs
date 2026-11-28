mod audit;
mod classify;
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
    let listen = var("PROXY_LISTEN").unwrap_or_else(|_| "0.0.0.0:2375".into());
    let socket = var("DOCKER_SOCKET").unwrap_or_else(|_| "/var/run/docker.sock".into());

    let policy = var("PROXY_POLICY").ok().filter(|p| !p.trim().is_empty());
    let policy = policy.unwrap_or_else(|| {
        eprintln!("PROXY_POLICY is not set or empty");
        exit(1)
    });
    let policy = policy::parse(&policy).unwrap_or_else(|e| {
        eprintln!("invalid policy: {e}");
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
    proxy::serve(listener, Arc::new(policy), Arc::new(socket.into())).await
}
