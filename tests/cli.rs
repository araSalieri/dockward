//! Runs the real docker CLI through the proxy against the real daemon.
//! Other test runs share the daemon, so every resource a test creates carries a random prefix
//! and is removed on drop, even when the test fails.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

fn prefix() -> String {
    format!(
        "dsp{:08x}",
        RandomState::new().build_hasher().finish() as u32
    )
}

struct Proxy {
    child: Child,
    addr: String,
    logs: Receiver<String>,
    config: PathBuf,
}

impl Proxy {
    fn start(policy: &str) -> Proxy {
        Proxy::start_with(policy, &[])
    }

    fn start_with(policy: &str, env: &[(&str, &std::ffi::OsStr)]) -> Proxy {
        let config = std::env::temp_dir().join(format!("{}.yaml", prefix()));
        std::fs::write(&config, policy).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_dockward"))
            .env("PROXY_CONFIG", &config)
            .env("PROXY_LISTEN", "127.0.0.1:0")
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, logs) = channel();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut proxy = Proxy {
            child,
            addr: String::new(),
            logs,
            config,
        };
        let first = proxy.next_log();
        proxy.addr = first["addr"]
            .as_str()
            .expect("first log line has the address")
            .to_string();
        proxy
    }

    fn next_log(&self) -> serde_json::Value {
        let line = self
            .logs
            .recv_timeout(Duration::from_secs(10))
            .expect("a log line");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("log line is not JSON ({e}): {line}"))
    }

    /// Runs the docker CLI against the proxy.
    fn docker(&self, args: &[&str]) -> Output {
        Command::new("docker")
            .args(args)
            .env("DOCKER_HOST", format!("tcp://{}", self.addr))
            .output()
            .unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn version_works_with_no_rules() {
    let proxy = Proxy::start("rules: []");
    let out = proxy.docker(&["version", "--format", "{{.Server.Version}}"]);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// Containers created straight on the daemon, removed on drop.
struct Containers(Vec<String>);

impl Containers {
    fn create(names: &[String]) -> Containers {
        let mut guard = Containers(Vec::new());
        for name in names {
            guard.0.push(name.clone());
            let out = Command::new("docker")
                .args(["create", "--name", name, "busybox", "true"])
                .output()
                .unwrap();
            assert!(out.status.success(), "create {name}: {}", stderr(&out));
        }
        guard
    }

    fn exists(name: &str) -> bool {
        Command::new("docker")
            .args(["container", "inspect", name])
            .output()
            .unwrap()
            .status
            .success()
    }
}

impl Drop for Containers {
    fn drop(&mut self) {
        for name in &self.0 {
            let _ = Command::new("docker").args(["rm", "-f", name]).output();
        }
    }
}

#[test]
fn rm_is_denied_by_name_rule_and_anchored() {
    let p = prefix();
    let policy = format!(
        r#"
rules:
  - resource: container
    actions: [delete]
    name: "(my-)?{p}-.*"
    effect: allow
  - resource: container
    actions: [delete]
    name: "{p}-deployment-.*"
    effect: deny
"#
    );
    let [deployment, scratch, mine] = [
        format!("{p}-deployment-x"),
        format!("{p}-scratch-x"),
        format!("my-{p}-deployment-x"),
    ];
    let _guard = Containers::create(&[deployment.clone(), scratch.clone(), mine.clone()]);
    let proxy = Proxy::start(&policy);

    let out = proxy.docker(&["rm", &deployment]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(Containers::exists(&deployment));

    let out = proxy.docker(&["rm", &scratch]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!Containers::exists(&scratch));

    // `{p}-deployment-.*` must match the whole name, so `my-{p}-deployment-x` is not caught
    let out = proxy.docker(&["rm", &mine]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn ps_and_inspect_work_when_allowed() {
    let p = prefix();
    let name = format!("{p}-inspect-x");
    let _guard = Containers::create(std::slice::from_ref(&name));
    let proxy =
        Proxy::start("rules: [{resource: container, actions: [list, inspect], effect: allow}]");

    let out = proxy.docker(&[
        "ps",
        "-a",
        "--filter",
        &format!("name={name}"),
        "--format",
        "{{.Names}}",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), name);

    let out = proxy.docker(&[
        "inspect",
        "--type",
        "container",
        "--format",
        "{{.Name}}",
        &name,
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("/{name}")
    );
}

#[test]
fn ps_inspect_and_unknown_endpoints_get_403_without_a_rule() {
    let p = prefix();
    let name = format!("{p}-inspect-x");
    let _guard = Containers::create(std::slice::from_ref(&name));
    let proxy = Proxy::start("rules: []");

    let out = proxy.docker(&["ps"]);
    assert!(
        stderr(&out).contains("denied: no rule allows container list"),
        "{}",
        stderr(&out)
    );

    let out = proxy.docker(&["inspect", "--type", "container", &name]);
    assert!(
        stderr(&out).contains("denied: no rule allows container inspect"),
        "{}",
        stderr(&out)
    );

    let out = proxy.docker(&["volume", "ls"]);
    assert!(
        stderr(&out).contains("denied: endpoint not covered by any rule"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn bad_config_stops_the_proxy_with_a_clear_error() {
    let cases = [
        (
            "rules: [{resource: container, actions: [delete], name: '(', effect: deny}]",
            "rule 1: bad name regex",
        ),
        (
            "rules: [{resource: container, actions: [delete], labels: {env: '('}, effect: deny}]",
            "rule 1: bad label env regex",
        ),
        (
            "rules: [{resource: spaceship, actions: [delete], effect: deny}]",
            "unknown variant `spaceship`",
        ),
        (
            "rules: [{resource: container, actions: [launch], effect: deny}]",
            "rule 1: unknown action \"launch\"",
        ),
    ];
    for (policy, expected) in cases {
        let config = std::env::temp_dir().join(format!("{}.yaml", prefix()));
        std::fs::write(&config, policy).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_dockward"))
            .env("PROXY_CONFIG", &config)
            .env("PROXY_LISTEN", "127.0.0.1:0")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let exited = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            child.try_wait().unwrap().is_some()
        });
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        let _ = std::fs::remove_file(&config);
        assert!(
            exited && !out.status.success(),
            "proxy kept running with {policy}"
        );
        assert!(
            stderr(&out).contains(expected),
            "{policy}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn each_request_logs_one_json_line() {
    let p = prefix();
    let [deployment, scratch] = [format!("{p}-deployment-x"), format!("{p}-scratch-x")];
    let _guard = Containers::create(&[deployment.clone(), scratch.clone()]);
    let proxy = Proxy::start(&format!(
        "rules: [{{resource: container, actions: [delete], name: '{p}-scratch-.*', effect: allow}}]"
    ));

    proxy.docker(&["rm", &deployment]);
    proxy.docker(&["rm", &scratch]);

    let mut lines = Vec::new();
    while let Ok(line) = proxy.logs.recv_timeout(Duration::from_millis(500)) {
        lines.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
    }
    let deletes: Vec<_> = lines.iter().filter(|l| l["method"] == "DELETE").collect();
    assert_eq!(deletes.len(), 2, "{lines:#?}");
    let (denied, allowed) = (deletes[0], deletes[1]);
    assert_eq!(denied["level"], "warn");
    assert_eq!(denied["result"], "deny");
    assert_eq!(denied["resource"], "container");
    assert_eq!(denied["action"], "delete");
    assert_eq!(denied["target"], deployment.as_str());
    assert_eq!(denied["rule"], serde_json::Value::Null);
    assert!(
        denied["path"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/containers/{deployment}"))
    );
    assert_eq!(allowed["level"], "info");
    assert_eq!(allowed["result"], "allow");
    assert_eq!(allowed["target"], scratch.as_str());
    assert_eq!(allowed["rule"], 1);
    // the CLI's _ping calls are logged too, one line each
    assert!(
        lines
            .iter()
            .all(|l| l["method"].is_string() && l["result"].is_string()),
        "{lines:#?}"
    );
}

#[test]
fn percent_encoded_names_do_not_bypass_rules() {
    use std::io::{Read, Write};
    let p = prefix();
    let deployment = format!("{p}-deployment-x");
    let _guard = Containers::create(std::slice::from_ref(&deployment));
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [delete], effect: allow}}
  - {{resource: container, actions: [delete], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let mut conn = std::net::TcpStream::connect(&proxy.addr).unwrap();
    let encoded = deployment.replace('-', "%2D");
    write!(
        conn,
        "DELETE /containers/{encoded} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(Containers::exists(&deployment));
}

fn container_id(name: &str) -> String {
    let out = Command::new("docker")
        .args(["inspect", "--format", "{{.Id}}", name])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn rm_by_full_id_or_id_prefix_is_denied_by_name_rule() {
    let p = prefix();
    let deployment = format!("{p}-deployment-x");
    let _guard = Containers::create(std::slice::from_ref(&deployment));
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [delete], effect: allow}}
  - {{resource: container, actions: [delete], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let id = container_id(&deployment);
    for target in [&id[..], &id[..12]] {
        let out = proxy.docker(&["rm", target]);
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{target}: {}",
            stderr(&out)
        );
        assert!(Containers::exists(&deployment));
    }
}

#[test]
fn rm_of_a_missing_container_gets_dockers_404() {
    let p = prefix();
    let proxy = Proxy::start(&format!(
        "rules: [{{resource: container, actions: [delete], name: '{p}-.*', effect: allow}}]"
    ));
    let out = proxy.docker(&["rm", &format!("{p}-missing")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("No such container"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_failed_lookup_other_than_404_is_denied() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(prefix());
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("docker.sock");
    // A daemon that fails every request with a 500.
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().map_while(Result::ok) {
            let _ = conn.read(&mut [0; 4096]);
            let _ = conn.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let proxy = Proxy::start_with(
        "rules: [{resource: container, actions: [delete], effect: allow}]",
        &[("DOCKER_SOCKET", socket.as_os_str())],
    );
    let mut conn = std::net::TcpStream::connect(&proxy.addr).unwrap();
    write!(
        conn,
        "DELETE /containers/anything HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("cannot look up container"), "{resp}");
}

#[test]
fn rm_is_denied_by_label_rule_whatever_the_name() {
    let p = prefix();
    let [prod, preprod] = [format!("{p}-prod"), format!("{p}-preprod")];
    let _guard = Containers(vec![prod.clone(), preprod.clone()]);
    for (name, env) in [(&prod, "prod"), (&preprod, "preprod")] {
        let out = Command::new("docker")
            .args(["create", "--name", name, "--label"])
            .arg(format!("env={env}"))
            .args(["busybox", "true"])
            .output()
            .unwrap();
        assert!(out.status.success(), "create {name}: {}", stderr(&out));
    }
    let proxy = Proxy::start(
        r#"
rules:
  - {resource: container, actions: [delete], effect: allow}
  - {resource: container, actions: [delete], labels: {env: "prod"}, effect: deny}
"#,
    );

    for target in [prod.clone(), container_id(&prod)[..12].to_string()] {
        let out = proxy.docker(&["rm", &target]);
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{target}: {}",
            stderr(&out)
        );
        assert!(Containers::exists(&prod));
    }

    // `prod` must match the whole value, so `preprod` is not caught
    let out = proxy.docker(&["rm", &preprod]);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// Image tags created straight on the daemon, removed on drop. The image is committed from a
/// busybox container, so its ID is never shared with an image the test didn't make.
struct Images(Vec<String>);

impl Images {
    /// Makes one image and gives it every tag in `tags`.
    fn build(tags: &[String]) -> Images {
        let guard = Images(tags.to_vec());
        let src = Containers::create(&[prefix()]);
        let docker = |args: &[&str]| {
            let out = Command::new("docker").args(args).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        };
        docker(&["commit", &src.0[0], &tags[0]]);
        for t in &tags[1..] {
            docker(&["tag", &tags[0], t]);
        }
        guard
    }

    fn exists(name: &str) -> bool {
        Command::new("docker")
            .args(["image", "inspect", name])
            .output()
            .unwrap()
            .status
            .success()
    }

    fn id(name: &str) -> String {
        let out = Command::new("docker")
            .args(["image", "inspect", "--format", "{{.Id}}", name])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for Images {
    fn drop(&mut self) {
        // By tag only: the image goes away with its last tag.
        for name in &self.0 {
            let _ = Command::new("docker").args(["rmi", name]).output();
        }
    }
}

#[test]
fn rmi_by_id_checks_every_tag_and_rmi_by_tag_only_that_tag() {
    let p = prefix();
    let [app, deployment] = [format!("{p}-app:latest"), format!("{p}-deployment-app:v2")];
    let _guard = Images::build(&[app.clone(), deployment.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [delete], name: "{p}-app:.*", effect: allow}}
  - {{resource: image, actions: [delete], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let id = Images::id(&app);
    for target in [&id[..], &id[7..19]] {
        let out = proxy.docker(&["rmi", "-f", target]);
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{target}: {}",
            stderr(&out)
        );
        assert!(Images::exists(&app) && Images::exists(&deployment));
    }

    let out = proxy.docker(&["rmi", &app]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!Images::exists(&app));
    assert!(Images::exists(&deployment));
}

#[test]
fn pull_follows_name_rules() {
    let p = prefix();
    // Pull busybox by the digest it already has, so the test changes nothing on the daemon.
    let out = Command::new("docker")
        .args([
            "image",
            "inspect",
            "--format",
            "{{index .RepoDigests 0}}",
            "busybox",
        ])
        .output()
        .unwrap();
    let digest = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [pull], name: "busybox@sha256:.*", effect: allow}}
  - {{resource: image, actions: [pull], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let out = proxy.docker(&["pull", "-q", &digest]);
    assert!(out.status.success(), "{digest}: {}", stderr(&out));

    let out = proxy.docker(&["pull", &format!("{p}-deployment-x:1")]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    let out = proxy.docker(&["pull", "busybox:latest"]);
    assert!(
        stderr(&out).contains("denied: no rule allows image pull on busybox:latest"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn build_is_checked_against_its_tags_and_never_uses_the_host_network() {
    use std::io::Write;
    let p = prefix();
    let [app, deployment] = [format!("{p}-app:1"), format!("{p}-deployment-app:1")];
    let _guard = Images(vec![app.clone(), deployment.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [build], name: "{p}-.*", effect: allow}}
  - {{resource: image, actions: [build], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let build = |args: &[&str]| {
        let mut child = Command::new("docker")
            .arg("build")
            .args(args)
            .arg("-")
            .env("DOCKER_HOST", format!("tcp://{}", proxy.addr))
            // BuildKit needs the session endpoint, which the proxy never opens.
            .env("DOCKER_BUILDKIT", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let dockerfile = format!("FROM busybox\nLABEL dsp={p}\n");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(dockerfile.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let out = build(&["-t", &app]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Images::exists(&app));

    // every tag is checked
    let out = build(&["-t", &app, "-t", &deployment]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(!Images::exists(&deployment));

    let out = build(&["-t", &app, "--network", "host"]);
    assert!(
        stderr(&out).contains("denied: build with networkmode=host"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn tag_and_push_follow_name_rules() {
    let p = prefix();
    // Nothing listens on 127.0.0.1:9, so an allowed push fails without leaving the host.
    let [app, local, deployment] = [
        format!("{p}-app:latest"),
        format!("127.0.0.1:9/{p}-app:1"),
        format!("{p}-deployment-app:v2"),
    ];
    let [other, new_deployment] = [format!("{p}-other:1"), format!("{p}-deployment-app:v3")];
    let _app = Images::build(&[app.clone(), local.clone()]);
    let _deployment = Images::build(std::slice::from_ref(&deployment));
    let _new = Images(vec![other.clone(), new_deployment.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [tag, push], name: "(127\\.0\\.0\\.1:9/)?{p}-.*", effect: allow}}
  - {{resource: image, actions: [tag, push], name: "{p}-deployment-.*", effect: deny}}
"#
    ));

    let out = proxy.docker(&["tag", &app, &other]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Images::exists(&other));

    // the new name is checked
    let out = proxy.docker(&["tag", &app, &new_deployment]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(!Images::exists(&new_deployment));

    // and so is every tag of the source
    let out = proxy.docker(&["tag", &deployment, &format!("{p}-copy:1")]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );

    let out = proxy.docker(&["push", &deployment]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );

    let out = proxy.docker(&["push", &local]);
    assert!(
        stderr(&out).contains("connection refused"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn commit_needs_the_source_container_and_the_new_image_name() {
    let p = prefix();
    let [deployment, allowed] = [format!("{p}-deployment-x"), format!("{p}-allowed-x")];
    let _containers = Containers::create(&[deployment.clone(), allowed.clone()]);
    let [img, protected] = [
        format!("{p}-img:latest"),
        format!("{p}-deployment-img:latest"),
    ];
    let _images = Images(vec![img.clone(), protected.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [commit], effect: allow}}
  - {{resource: container, actions: [commit], name: "{p}-deployment-.*", effect: deny}}
  - {{resource: image, actions: [create], name: "{p}-.*", effect: allow}}
  - {{resource: image, actions: [create], name: "{p}-deployment-.*", effect: deny}}
"#
    ));

    let out = proxy.docker(&["commit", &deployment, &img]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(!Images::exists(&img));

    let out = proxy.docker(&["commit", &allowed, &protected]);
    assert!(
        stderr(&out).contains("denied by rule 4"),
        "{}",
        stderr(&out)
    );

    let out = proxy.docker(&["commit", &allowed, &img]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Images::exists(&img));
}

#[test]
fn image_list_inspect_and_prune_follow_rules() {
    let p = prefix();
    let [app, deployment] = [format!("{p}-app:latest"), format!("{p}-deployment-app:v2")];
    let _app = Images::build(std::slice::from_ref(&app));
    let _deployment = Images::build(std::slice::from_ref(&deployment));
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [list, inspect], effect: allow}}
  - {{resource: image, actions: [inspect], name: "{p}-deployment-.*", effect: deny}}
"#
    ));

    let out = proxy.docker(&[
        "image",
        "ls",
        "--format",
        "{{.Repository}}",
        &format!("{p}-app"),
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("{p}-app")
    );

    let out = proxy.docker(&["image", "inspect", "--format", "{{.RepoTags}}", &app]);
    assert!(out.status.success(), "{}", stderr(&out));

    let out = proxy.docker(&["image", "inspect", &deployment]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );

    // Only the denied case: an allowed prune would remove other users' dangling images.
    let out = proxy.docker(&["image", "prune", "-f"]);
    assert!(
        stderr(&out).contains("denied: no rule allows image prune"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_query_the_daemon_would_read_differently_is_denied() {
    use std::io::{Read, Write};
    let proxy = Proxy::start(
        "rules: [{resource: image, actions: [pull], name: 'busybox:.*', effect: allow}]",
    );
    // Go drops the pair with `;`, so the daemon would pull the second fromImage.
    let mut conn = std::net::TcpStream::connect(&proxy.addr).unwrap();
    write!(
        conn,
        "POST /images/create?fromImage=busybox:1;x&fromImage=other:1 HTTP/1.1\r\nHost: docker\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
}
