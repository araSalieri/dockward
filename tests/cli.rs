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

    let resp = raw_request(&proxy.addr, "GET", "/distribution/busybox/json", "");
    assert!(
        resp.contains("denied: endpoint not covered by any rule"),
        "{resp}"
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

    // by ID prefix, so the log shows both the identifier and the name it resolved to
    let id = container_id(&deployment)[..12].to_string();
    proxy.docker(&["rm", &id]);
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
    assert_eq!(denied["target"], id.as_str());
    assert_eq!(denied["names"], serde_json::json!([deployment]));
    assert_eq!(denied["rule"], serde_json::Value::Null);
    assert!(
        denied["path"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/containers/{id}"))
    );
    assert_eq!(allowed["level"], "info");
    assert_eq!(allowed["result"], "allow");
    assert_eq!(allowed["target"], scratch.as_str());
    assert_eq!(allowed["names"], serde_json::json!([scratch]));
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

/// Runs `busybox sleep` containers straight on the daemon, removed on drop.
fn run_containers(names: &[String], cmd: &[&str]) -> Containers {
    let mut guard = Containers(Vec::new());
    for name in names {
        guard.0.push(name.clone());
        let out = Command::new("docker")
            .args(["run", "-d", "--name", name, "busybox"])
            .args(cmd)
            .output()
            .unwrap();
        assert!(out.status.success(), "run {name}: {}", stderr(&out));
    }
    guard
}

#[test]
fn exec_is_denied_by_name_rule() {
    let p = prefix();
    let deployment = format!("{p}-deployment-x");
    let _guard = run_containers(std::slice::from_ref(&deployment), &["sleep", "600"]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [inspect, exec], effect: allow}}
  - {{resource: container, actions: [exec], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let out = proxy.docker(&["exec", &deployment, "sh"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn interactive_exec_works_on_an_allowed_container() {
    use std::io::Write;
    let p = prefix();
    let allowed = format!("{p}-allowed-x");
    let _guard = run_containers(std::slice::from_ref(&allowed), &["sleep", "600"]);
    let proxy =
        Proxy::start("rules: [{resource: container, actions: [inspect, exec], effect: allow}]");
    // No TTY in tests, so drive the shell over piped stdin.
    let mut child = Command::new("timeout")
        .args(["30", "docker", "exec", "-i", &allowed, "sh"])
        .env("DOCKER_HOST", format!("tcp://{}", proxy.addr))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"echo hello from $(hostname)\nexit 3\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("hello from "),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn attach_follows_attach_rules_and_streams_output() {
    let p = prefix();
    let [deployment, allowed] = [format!("{p}-deployment-x"), format!("{p}-allowed-x")];
    let _guard = run_containers(
        &[deployment.clone(), allowed.clone()],
        &["sh", "-c", "while true; do echo tick; sleep 0.2; done"],
    );
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [inspect, attach], effect: allow}}
  - {{resource: container, actions: [attach], name: "{p}-deployment-.*", effect: deny}}
"#
    ));

    // The CLI shows only the status for a refused upgrade, so the rule is checked in the audit log.
    let out = proxy.docker(&["attach", "--no-stdin", &deployment]);
    assert!(stderr(&out).contains("received 403"), "{}", stderr(&out));
    let denied = std::iter::from_fn(|| Some(proxy.next_log()))
        .find(|l| l["action"] == "attach")
        .unwrap();
    assert_eq!(denied["result"], "deny");
    assert_eq!(denied["rule"], 2);

    // attach streams until the container stops, so cut it off after a few ticks
    let out = Command::new("timeout")
        .args(["3", "docker", "attach", "--no-stdin", &allowed])
        .env("DOCKER_HOST", format!("tcp://{}", proxy.addr))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.matches("tick").count() >= 3,
        "stdout: {stdout}\nstderr: {}",
        stderr(&out)
    );
}

#[test]
fn logs_follow_streams_until_interrupted() {
    let p = prefix();
    let name = format!("{p}-logs-x");
    let _guard = run_containers(
        std::slice::from_ref(&name),
        &["sh", "-c", "while true; do echo tick; sleep 0.2; done"],
    );
    let proxy =
        Proxy::start("rules: [{resource: container, actions: [inspect, logs], effect: allow}]");
    let out = Command::new("timeout")
        .args(["-s", "INT", "3", "docker", "logs", "-f", &name])
        .env("DOCKER_HOST", format!("tcp://{}", proxy.addr))
        .output()
        .unwrap();
    // 124: still streaming when interrupted; ~15 ticks arrive in 3s only if the body is not buffered
    assert_eq!(out.status.code(), Some(124), "{}", stderr(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.matches("tick").count() >= 10, "{stdout}");
}

#[test]
fn cp_follows_archive_read_and_write_rules() {
    let p = prefix();
    let [deployment, readonly, allowed] = [
        format!("{p}-deployment-x"),
        format!("{p}-readonly-x"),
        format!("{p}-allowed-x"),
    ];
    let _guard = Containers::create(&[deployment.clone(), readonly.clone(), allowed.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [archive-read, archive-write], effect: allow}}
  - {{resource: container, actions: [archive-read], name: "{p}-deployment-.*", effect: deny}}
  - {{resource: container, actions: [archive-write], name: "{p}-(deployment|readonly)-.*", effect: deny}}
"#
    ));
    let dir = std::env::temp_dir().join(&p);
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("in.txt");
    std::fs::write(&file, "hello").unwrap();
    let file = file.to_str().unwrap();
    let back = dir.join("out.txt");
    let back = back.to_str().unwrap();

    let out = proxy.docker(&["cp", &format!("{deployment}:/etc/hostname"), back]);
    let denied_out = stderr(&out);
    // export reads the same files as cp out
    let out = proxy.docker(&["export", "-o", back, &deployment]);
    let denied_export = stderr(&out);
    // cp in stats the destination first, which reads the container, so the write rule needs read allowed
    let out = proxy.docker(&["cp", file, &format!("{readonly}:/tmp/in.txt")]);
    let denied_in = stderr(&out);
    let out = proxy.docker(&["cp", file, &format!("{deployment}:/tmp/in.txt")]);
    let denied_in_protected = !out.status.success();

    let into = proxy.docker(&["cp", file, &format!("{allowed}:/tmp/in.txt")]);
    let outof = proxy.docker(&["cp", &format!("{allowed}:/tmp/in.txt"), back]);
    let copied = std::fs::read_to_string(back).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(denied_out.contains("denied by rule 2"), "{denied_out}");
    assert!(
        denied_export.contains("denied by rule 2"),
        "{denied_export}"
    );
    assert!(denied_in.contains("denied by rule 3"), "{denied_in}");
    assert!(denied_in_protected);
    assert!(into.status.success(), "{}", stderr(&into));
    assert!(outof.status.success(), "{}", stderr(&outof));
    assert_eq!(copied, "hello");
}

#[test]
fn privileged_exec_is_always_rejected() {
    use std::io::{Read, Write};
    let p = prefix();
    let allowed = format!("{p}-allowed-x");
    let _guard = run_containers(std::slice::from_ref(&allowed), &["sleep", "600"]);
    let proxy =
        Proxy::start("rules: [{resource: container, actions: [inspect, exec], effect: allow}]");

    let out = proxy.docker(&["exec", "--privileged", &allowed, "true"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("privileged exec is never allowed"),
        "{}",
        stderr(&out)
    );

    // The daemon matches JSON keys case-insensitively, and the last duplicate wins.
    for body in [
        r#"{"Cmd":["true"],"privileged":true}"#,
        r#"{"Cmd":["true"],"Privileged":false,"PRIVILEGED":true}"#,
        // duplicate keys (case-folded) are refused outright, even harmless ones
        r#"{"Cmd":["true"],"cmd":["true"]}"#,
        // Go also folds the Kelvin sign to k and the long s to s
        "{\"Cmd\":[\"true\"],\"DetachKeys\":\"\",\"detach\u{212A}ey\u{17F}\":\"\"}",
        r#"{"Cmd":["true"],"Privileged":"#,
    ] {
        let mut conn = std::net::TcpStream::connect(&proxy.addr).unwrap();
        write!(
            conn,
            "POST /containers/{allowed}/exec HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "{body}: {resp}");
    }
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
fn rmi_of_a_missing_image_gets_dockers_404() {
    let p = prefix();
    let proxy = Proxy::start(&format!(
        "rules: [{{resource: image, actions: [delete], name: '{p}-app:.*', effect: allow}}]"
    ));
    // checked as `{p}-app:latest`, the way the daemon reads it
    let out = proxy.docker(&["rmi", &format!("{p}-app")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("No such image"), "{}", stderr(&out));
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

/// Volumes or networks created straight on the daemon, removed on drop.
/// Also takes names the proxy should create, so they go away if the test fails.
struct Removed(&'static str, Vec<String>);

impl Removed {
    fn create(kind: &'static str, names: &[String]) -> Removed {
        for name in names {
            let out = Command::new("docker")
                .args([kind, "create", name])
                .output()
                .unwrap();
            assert!(out.status.success(), "create {name}: {}", stderr(&out));
        }
        Removed(kind, names.to_vec())
    }

    fn exists(kind: &str, name: &str) -> bool {
        Command::new("docker")
            .args([kind, "inspect", name])
            .output()
            .unwrap()
            .status
            .success()
    }
}

impl Drop for Removed {
    fn drop(&mut self) {
        for name in &self.1 {
            let _ = Command::new("docker").args([self.0, "rm", name]).output();
        }
    }
}

#[test]
fn volume_rm_and_create_follow_name_and_label_rules() {
    let p = prefix();
    let [deployment, scratch, prod] = [
        format!("{p}-deployment-data"),
        format!("{p}-scratch"),
        format!("{p}-prod"),
    ];
    let _guard = Removed::create("volume", std::slice::from_ref(&deployment));
    let _made = Removed("volume", vec![scratch.clone(), prod.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: volume, actions: [create, delete], name: "{p}-.*", effect: allow}}
  - {{resource: volume, actions: [delete], name: "{p}-deployment-.*", effect: deny}}
  - {{resource: volume, actions: [create], labels: {{env: prod}}, effect: deny}}
"#
    ));

    let out = proxy.docker(&["volume", "rm", &deployment]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(Removed::exists("volume", &deployment));

    let out = proxy.docker(&["volume", "create", &scratch]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Removed::exists("volume", &scratch));
    let out = proxy.docker(&["volume", "rm", &scratch]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!Removed::exists("volume", &scratch));

    // labels come from the create body
    let out = proxy.docker(&["volume", "create", "--label", "env=prod", &prod]);
    assert!(
        stderr(&out).contains("denied by rule 3"),
        "{}",
        stderr(&out)
    );
    assert!(!Removed::exists("volume", &prod));

    // the name comes from the create body too
    let out = proxy.docker(&["volume", "create", &format!("other-{p}")]);
    assert!(
        stderr(&out).contains("denied: no rule allows volume create"),
        "{}",
        stderr(&out)
    );
}

/// Sends one raw HTTP request to the proxy and returns the whole response.
fn raw_request(addr: &str, method: &str, path: &str, body: &str) -> String {
    use std::io::{Read, Write};
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    write!(
        conn,
        "{method} {path} HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn create_body_keys_in_another_case_are_denied() {
    let p = prefix();
    let [ok, deployment] = [format!("{p}-ok"), format!("{p}-deployment-x")];
    let _made = Removed("volume", vec![ok.clone(), deployment.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: volume, actions: [create], name: "{p}-.*", effect: allow}}
  - {{resource: volume, actions: [create], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    // Docker reads `name` as `Name`, and with both the last one wins.
    for (body, reason) in [
        (
            format!(r#"{{"Name": "{ok}", "name": "{deployment}"}}"#),
            "duplicate key",
        ),
        (format!(r#"{{"name": "{deployment}"}}"#), "must be spelled"),
    ] {
        let resp = raw_request(&proxy.addr, "POST", "/volumes/create", &body);
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains(reason), "{resp}");
    }
    assert!(!Removed::exists("volume", &deployment));
    assert!(!Removed::exists("volume", &ok));
}

#[test]
fn network_create_rm_connect_and_disconnect_follow_rules() {
    let p = prefix();
    let [net, protected_net, app, protected_app] = [
        format!("{p}-net"),
        format!("{p}-deployment-net"),
        format!("{p}-app"),
        format!("{p}-deployment-app"),
    ];
    // declared first so it drops last, after the containers are gone
    let _nets = Removed::create("network", std::slice::from_ref(&protected_net));
    let _made = Removed("network", vec![net.clone()]);
    let _containers = Containers::create(&[app.clone(), protected_app.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: network, actions: [create, delete, connect, disconnect], name: "{p}-.*", effect: allow}}
  - {{resource: network, actions: [delete, connect, disconnect], name: "{p}-deployment-.*", effect: deny}}
  - {{resource: container, actions: [connect, disconnect], name: "{p}-.*", effect: allow}}
  - {{resource: container, actions: [connect], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let denied = |args: &[&str], rule: &str| {
        let out = proxy.docker(args);
        assert!(!out.status.success(), "{args:?} was allowed");
        assert!(stderr(&out).contains(rule), "{args:?}: {}", stderr(&out));
    };
    let allowed = |args: &[&str]| {
        let out = proxy.docker(args);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    };

    allowed(&["network", "create", &net]);
    denied(
        &["network", "create", &format!("other-{p}")],
        "no rule allows network create",
    );

    allowed(&["network", "connect", &net, &app]);
    allowed(&["network", "disconnect", &net, &app]);
    // protected container, allowed network
    denied(
        &["network", "connect", &net, &protected_app],
        "denied by rule 4",
    );

    // protected network, allowed container
    denied(
        &["network", "connect", &protected_net, &app],
        "denied by rule 2",
    );
    Command::new("docker")
        .args(["network", "connect", &protected_net, &app])
        .output()
        .unwrap();
    denied(
        &["network", "disconnect", &protected_net, &app],
        "denied by rule 2",
    );
    denied(&["network", "rm", &protected_net], "denied by rule 2");
    assert!(Removed::exists("network", &protected_net));

    allowed(&["network", "rm", &net]);
    assert!(!Removed::exists("network", &net));
}

#[test]
fn network_create_only_uses_the_bridge_driver() {
    let proxy =
        proxy_without_daemon("rules: [{resource: network, actions: [create], effect: allow}]");
    // macvlan and ipvlan put containers on the host's LAN
    for driver in ["macvlan", "ipvlan", "host", "Bridge"] {
        let body = format!(r#"{{"Name":"x","Driver":"{driver}"}}"#);
        let resp = raw_request(&proxy.addr, "POST", "/networks/create", &body);
        assert!(resp.starts_with("HTTP/1.1 403"), "{driver}: {resp}");
        assert!(resp.contains("Driver"), "{driver}: {resp}");
    }
    for body in [
        r#"{"Name":"x"}"#,
        r#"{"Name":"x","Driver":""}"#,
        r#"{"Name":"x","Driver":"bridge"}"#,
    ] {
        let resp = raw_request(&proxy.addr, "POST", "/networks/create", body);
        assert!(resp.starts_with("HTTP/1.1 502"), "{body}: {resp}");
    }
}

#[test]
fn info_events_and_df_follow_system_rules() {
    let proxy = Proxy::start("rules: [{resource: system, actions: [df], effect: allow}]");
    for (args, action) in [
        (&["info"][..], "info"),
        (&["events", "--until", "0s"], "events"),
    ] {
        let out = proxy.docker(args);
        assert!(
            stderr(&out).contains(&format!("denied: no rule allows system {action}")),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    let out = proxy.docker(&["system", "df"]);
    assert!(out.status.success(), "{}", stderr(&out));

    let proxy = Proxy::start("rules: [{resource: system, actions: [info, events], effect: allow}]");
    let out = proxy.docker(&["info", "--format", "{{.ID}}"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = proxy.docker(&["system", "df"]);
    assert!(
        stderr(&out).contains("denied: no rule allows system df"),
        "{}",
        stderr(&out)
    );

    // `docker events` keeps the stream open and prints events as they happen.
    let name = format!("{}-events", prefix());
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let mut events = Command::new("docker")
        .args(["events", "--since", &since, "--format", "{{.Action}}"])
        .args(["--filter", &format!("container={name}")])
        .env("DOCKER_HOST", format!("tcp://{}", proxy.addr))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(events.stdout.take().unwrap());
    let (tx, lines) = channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let _guard = Containers::create(std::slice::from_ref(&name));
    let line = lines.recv_timeout(Duration::from_secs(10));
    let still_running = events.try_wait().unwrap().is_none();
    let _ = events.kill();
    let _ = events.wait();
    assert_eq!(line.as_deref(), Ok("create"));
    assert!(still_running, "docker events exited instead of streaming");
}

/// A proxy whose daemon socket does not exist, so nothing it forwards can reach the real daemon.
/// A forwarded request gets a 502, a denied one a 403.
fn proxy_without_daemon(policy: &str) -> Proxy {
    let socket = std::env::temp_dir().join(format!("{}-missing.sock", prefix()));
    Proxy::start_with(policy, &[("DOCKER_SOCKET", socket.as_os_str())])
}

const ALL_ACTIONS: &str = "[list, inspect, create, start, stop, restart, kill, pause, unpause, delete, rename, update, exec, attach, logs, stats, top, archive-read, archive-write, pull, push, tag, build, prune, connect, disconnect, info, events, df]";

#[test]
fn swarm_services_plugins_and_secrets_are_always_denied() {
    let policy: String = ["container", "image", "volume", "network", "system"]
        .iter()
        .map(|r| format!("  - {{resource: {r}, actions: {ALL_ACTIONS}, effect: allow}}\n"))
        .collect();
    let proxy = proxy_without_daemon(&format!("rules:\n{policy}"));
    for args in [
        &["swarm", "init"][..],
        &["service", "ls"],
        &["plugin", "ls"],
        &["secret", "ls"],
    ] {
        let out = proxy.docker(args);
        assert!(!out.status.success(), "{args:?} was allowed");
        assert!(
            stderr(&out).contains("are always denied"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    for (method, path) in [
        ("GET", "/v1.45/nodes"),
        ("GET", "/tasks"),
        ("GET", "/configs"),
        ("POST", "/session"),
        ("POST", "/grpc"),
    ] {
        let resp = raw_request(&proxy.addr, method, path, "");
        assert!(resp.starts_with("HTTP/1.1 403"), "{path}: {resp}");
        assert!(resp.contains("are always denied"), "{path}: {resp}");
    }
}

#[test]
fn prune_is_its_own_action() {
    let proxy = proxy_without_daemon("rules: []");
    for (args, what) in [
        (&["container", "prune", "-f"][..], "container prune"),
        (&["volume", "prune", "-f"], "volume prune"),
        (&["network", "prune", "-f"], "network prune"),
    ] {
        let out = proxy.docker(args);
        assert!(
            stderr(&out).contains(&format!("denied: no rule allows {what}")),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    let proxy = proxy_without_daemon(
        r#"
rules:
  - {resource: container, actions: [prune], effect: allow}
  - {resource: volume, actions: [prune], effect: allow}
  - {resource: network, actions: [prune], effect: allow}
"#,
    );
    for path in ["/containers/prune", "/volumes/prune", "/networks/prune"] {
        let resp = raw_request(&proxy.addr, "POST", path, "");
        assert!(resp.starts_with("HTTP/1.1 502"), "{path}: {resp}");
    }
}

#[test]
fn create_bodies_with_repeated_keys_are_denied() {
    let p = prefix();
    let name = format!("{p}-x");
    let _made = Removed("volume", vec![name.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: volume, actions: [create], name: "{p}-.*", effect: allow}}
  - {{resource: volume, actions: [create], labels: {{env: prod}}, effect: deny}}
"#
    ));
    // Docker merges repeated objects, so the volume would get env=prod.
    let body = format!(r#"{{"Name": "{name}", "Labels": {{"env": "prod"}}, "Labels": {{}}}}"#);
    let resp = raw_request(&proxy.addr, "POST", "/volumes/create", &body);
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("duplicate key"), "{resp}");
    assert!(!Removed::exists("volume", &name));
}

#[test]
fn volume_create_with_driver_opts_is_denied() {
    let p = prefix();
    let name = format!("{p}-hostroot");
    let _made = Removed("volume", vec![name.clone()]);
    let proxy = Proxy::start("rules: [{resource: volume, actions: [create], effect: allow}]");
    // A local volume with these options is a bind mount of the host root.
    let out = proxy.docker(&[
        "volume",
        "create",
        "-o",
        "type=none",
        "-o",
        "o=bind",
        "-o",
        "device=/",
        &name,
    ]);
    assert!(
        stderr(&out).contains("DriverOpts are always denied"),
        "{}",
        stderr(&out)
    );
    assert!(!Removed::exists("volume", &name));
}

#[test]
fn unclean_paths_are_denied() {
    // The daemon redirects these to the cleaned path, which the classifier never saw.
    let proxy = proxy_without_daemon(
        "rules: [{resource: container, actions: [list, delete], effect: allow}]",
    );
    for path in [
        "//version",
        "/v1.57//containers/json",
        "/./containers/json",
        "/containers/x/../json",
        "/containers/json/..",
    ] {
        let resp = raw_request(&proxy.addr, "GET", path, "");
        assert!(resp.starts_with("HTTP/1.1 403"), "{path}: {resp}");
    }
}

#[test]
fn lifecycle_verbs_follow_their_rules() {
    let p = prefix();
    let [deployment, scratch] = [format!("{p}-deployment-x"), format!("{p}-scratch-x")];
    let _guard = Containers(vec![deployment.clone(), scratch.clone()]);
    for name in [&deployment, &scratch] {
        let out = Command::new("docker")
            .args(["run", "-d", "--name", name, "busybox", "sleep", "300"])
            .output()
            .unwrap();
        assert!(out.status.success(), "run {name}: {}", stderr(&out));
    }
    let verbs = "[start, stop, restart, kill, pause, unpause, update, top, stats, wait]";
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: {verbs}, effect: allow}}
  - {{resource: container, actions: {verbs}, name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    // in an order that works on a running container
    let commands: &[&[&str]] = &[
        &["top"],
        &["stats", "--no-stream"],
        &["pause"],
        &["unpause"],
        &["update", "--restart", "no"],
        &["restart", "-t", "0"],
        &["stop", "-t", "0"],
        &["start"],
        &["kill"],
        &["wait"],
    ];
    for cmd in commands {
        let run = |name: &str| proxy.docker(&[*cmd, &[name][..]].concat());
        let out = run(&deployment);
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{cmd:?} {deployment}: {}",
            stderr(&out)
        );
        let out = run(&scratch);
        assert!(out.status.success(), "{cmd:?} {scratch}: {}", stderr(&out));
    }

    // a verb no rule names stays denied
    let proxy = Proxy::start("rules: [{resource: container, actions: [start], effect: allow}]");
    let out = proxy.docker(&["stop", &scratch]);
    assert!(
        stderr(&out).contains("denied: no rule allows container stop"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn create_and_run_are_denied_for_a_protected_name() {
    let p = prefix();
    let [deployment, scratch] = [format!("{p}-deployment-x"), format!("{p}-scratch-x")];
    let _guard = Containers(vec![deployment.clone(), scratch.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [create], effect: allow}}
  - {{resource: container, actions: [create], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    for cmd in [&["create"][..], &["run", "-d"]] {
        let out = proxy.docker(&[cmd, &["--name", &deployment, "busybox", "true"]].concat());
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{cmd:?}: {}",
            stderr(&out)
        );
        assert!(!Containers::exists(&deployment));
    }
    let out = proxy.docker(&["create", "--name", &scratch, "busybox", "true"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Containers::exists(&scratch));
}

#[test]
fn create_with_a_protected_label_is_denied() {
    let p = prefix();
    let [prod, preprod] = [format!("{p}-prod"), format!("{p}-preprod")];
    let _guard = Containers(vec![prod.clone(), preprod.clone()]);
    let proxy = Proxy::start(
        r#"
rules:
  - {resource: container, actions: [create], effect: allow}
  - {resource: container, actions: [create], labels: {env: "prod"}, effect: deny}
"#,
    );
    let create = |name: Option<&str>, env: &str| {
        let label = format!("env={env}");
        let mut args = vec!["create", "--label", &label];
        if let Some(name) = name {
            args.extend(["--name", name]);
        }
        let out = proxy.docker(&[&args[..], &["busybox", "true"]].concat());
        if name.is_none() && out.status.success() {
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let _ = Command::new("docker").args(["rm", "-f", &id]).output();
        }
        out
    };

    // with or without a name
    for name in [Some(&prod[..]), None] {
        let out = create(name, "prod");
        assert!(
            stderr(&out).contains("denied by rule 2"),
            "{name:?}: {}",
            stderr(&out)
        );
    }
    assert!(!Containers::exists(&prod));

    let out = create(Some(&preprod), "preprod");
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn rename_needs_rename_on_the_old_name_and_create_on_the_new_one() {
    let p = prefix();
    let [deployment, scratch, tmp, protected, renamed] = [
        format!("{p}-deployment-x"),
        format!("{p}-scratch-x"),
        format!("{p}-tmp"),
        format!("{p}-deployment-y"),
        format!("{p}-renamed"),
    ];
    let _guard = Containers::create(&[deployment.clone(), scratch.clone()]);
    let _renamed = Containers(vec![tmp.clone(), protected.clone(), renamed.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [rename, create, delete], effect: allow}}
  - {{resource: container, actions: [rename, delete], name: "{p}-deployment-.*", effect: deny}}
  - {{resource: container, actions: [create], name: "{p}-deployment-.*", effect: deny}}
"#
    ));

    // rename-then-delete fails at the rename
    let out = proxy.docker(&["rename", &deployment, &tmp]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
    assert!(!proxy.docker(&["rm", &tmp]).status.success());
    assert!(Containers::exists(&deployment));

    // renaming to a protected name is denied too
    let out = proxy.docker(&["rename", &scratch, &protected]);
    assert!(
        stderr(&out).contains("denied by rule 3"),
        "{}",
        stderr(&out)
    );
    assert!(Containers::exists(&scratch));

    let out = proxy.docker(&["rename", &scratch, &renamed]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(Containers::exists(&renamed));
}

#[test]
fn form_bodies_are_rejected() {
    use std::io::{Read, Write};
    let p = prefix();
    let [scratch, ok, sneaky] = [
        format!("{p}-scratch-x"),
        format!("{p}-ok"),
        format!("{p}-sneaky"),
    ];
    let _guard = Containers::create(std::slice::from_ref(&scratch));
    let _renamed = Containers(vec![ok.clone(), sneaky.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [rename, create], name: "{p}-(scratch-x|ok)", effect: allow}}
"#
    ));
    // The daemon lets a form body override the query, so this would rename to `sneaky`.
    for content_type in [
        "application/x-www-form-urlencoded",
        "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        "multipart/form-data; boundary=x",
    ] {
        let mut conn = std::net::TcpStream::connect(&proxy.addr).unwrap();
        let body = format!("name={sneaky}");
        write!(
            conn,
            "POST /v1.45/containers/{scratch}/rename?name={ok} HTTP/1.1\r\nHost: docker\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut resp = String::new();
        conn.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "{content_type}: {resp}");
        assert!(resp.contains("form"), "{resp}");
        assert!(Containers::exists(&scratch));
    }
}

#[test]
fn create_body_is_read_the_way_the_daemon_reads_it() {
    let p = prefix();
    let name = format!("{p}-x");
    let _guard = Containers(vec![name.clone()]);
    let proxy = Proxy::start(
        r#"
rules:
  - {resource: container, actions: [create], effect: allow}
  - {resource: container, actions: [create], labels: {env: "prod"}, effect: deny}
"#,
    );
    let path = format!("/v1.45/containers/create?name={name}");
    // (body, what the 403 says)
    let cases = [
        // Go matches field names case-insensitively, also folding `ſ` to `s`
        (
            r#"{"Image":"busybox","labels":{"env":"prod"}}"#,
            "must be spelled",
        ),
        (
            r#"{"Image":"busybox","Labelſ":{"env":"prod"}}"#,
            "must be spelled",
        ),
        // and lets a repeated key win or merge, at any level
        (
            r#"{"Image":"busybox","Labels":{},"Labels":{"env":"prod"}}"#,
            "duplicate key",
        ),
        (
            r#"{"Image":"busybox","LABELS":{},"labels":{"env":"prod"}}"#,
            "duplicate key",
        ),
        (
            r#"{"Image":"busybox","HostConfig":{"Privileged":false,"privileged":true}}"#,
            "duplicate key",
        ),
        ("not json", "bad request body"),
    ];
    for (body, reason) in cases {
        let resp = raw_request(&proxy.addr, "POST", &path, body);
        assert!(resp.starts_with("HTTP/1.1 403"), "{body}: {resp}");
        assert!(resp.contains(reason), "{body}: {resp}");
        assert!(!Containers::exists(&name), "{body}");
    }
    let resp = raw_request(
        &proxy.addr,
        "POST",
        &path,
        r#"{"Image":"busybox","Labels":{"env":"preprod"}}"#,
    );
    assert!(resp.starts_with("HTTP/1.1 201"), "{resp}");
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
fn rmi_by_a_tag_that_is_an_id_prefix_checks_every_tag() {
    let p = prefix();
    let deployment = format!("{p}-deployment-app:v2");
    let mut guard = Images::build(std::slice::from_ref(&deployment));
    // The daemon deletes by ID when the reference is a prefix of the image ID, whatever tag it names.
    let hex = Images::id(&deployment)[7..19].to_string();
    guard.0.push(format!("{hex}:latest"));
    let out = Command::new("docker")
        .args(["tag", &deployment, &hex])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: image, actions: [delete], name: "[0-9a-f]{{12}}:latest", effect: allow}}
  - {{resource: image, actions: [delete], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    let out = proxy.docker(&["rmi", "-f", &hex]);
    assert!(
        stderr(&out).contains("denied by rule 2"),
        "{}",
        stderr(&out)
    );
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
fn build_only_runs_on_the_default_bridge_or_no_network() {
    let proxy = proxy_without_daemon("rules: [{resource: image, actions: [build], effect: allow}]");
    for mode in ["host", "HOST", "container:x", "mynet"] {
        let resp = raw_request(
            &proxy.addr,
            "POST",
            &format!("/build?networkmode={mode}"),
            "",
        );
        assert!(resp.starts_with("HTTP/1.1 403"), "{mode}: {resp}");
        assert!(resp.contains("networkmode"), "{mode}: {resp}");
    }
    for query in [
        "",
        "?networkmode=default",
        "?networkmode=bridge",
        "?networkmode=none",
    ] {
        let resp = raw_request(&proxy.addr, "POST", &format!("/build{query}"), "");
        assert!(resp.starts_with("HTTP/1.1 502"), "{query}: {resp}");
    }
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
  - {{resource: container, actions: [archive-read], effect: allow}}
  - {{resource: container, actions: [read], name: "{p}-deployment-.*", effect: deny}}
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

/// A proxy that allows every container create, in front of a fake daemon that answers `_ping`
/// (the CLI gives up without it) and fails anything else with "fake daemon got ...".
/// So a create the guard lets through never reaches the real daemon.
/// `extra` is appended to the config, for `bind_paths`.
fn create_proxy_with_fake_daemon(extra: &str) -> Proxy {
    use std::io::{Read, Write};
    let socket = std::env::temp_dir().join(format!("{}-fake.sock", prefix()));
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().map_while(Result::ok) {
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let line = head.lines().next().unwrap_or("").to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|n| n.trim().parse().unwrap_or(0))
                })
                .unwrap_or(0);
            let _ = conn.read_exact(&mut vec![0; len]);
            let resp = if line.contains("/_ping") {
                let body = if line.starts_with("HEAD") { "" } else { "OK" };
                format!(
                    "HTTP/1.1 200 OK\r\nApi-Version: 1.45\r\nOstype: linux\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{body}"
                )
            } else {
                let body =
                    serde_json::json!({ "message": format!("fake daemon got {line}") }).to_string();
                format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let _ = conn.write_all(resp.as_bytes());
        }
    });
    Proxy::start_with(
        &format!("rules: [{{resource: container, actions: [create], effect: allow}}]\n{extra}"),
        &[("DOCKER_SOCKET", socket.as_os_str())],
    )
}

#[test]
fn create_escape_hatches_are_always_rejected() {
    let proxy = create_proxy_with_fake_daemon("");
    for (flags, field) in [
        (&["--privileged"][..], "Privileged"),
        (&["--cap-add", "NET_ADMIN"], "CapAdd"),
        (&["--device", "/dev/null:/dev/xnull"], "Devices"),
        (&["--pid", "host"], "PidMode"),
        (&["--ipc", "host"], "IpcMode"),
        (&["--network", "host"], "NetworkMode"),
        (&["--security-opt", "seccomp=unconfined"], "SecurityOpt"),
        (&["--security-opt", "apparmor=unconfined"], "SecurityOpt"),
        (
            &["-v", "/var/run/docker.sock:/var/run/docker.sock"],
            "Binds",
        ),
        (&["--mount", "type=bind,src=/,dst=/host"], "Mounts"),
    ] {
        let out = proxy.docker(&[&["run", "--rm"], flags, &["busybox", "true"]].concat());
        assert!(!out.status.success(), "{flags:?} was allowed");
        assert!(
            stderr(&out).contains(&format!("HostConfig.{field}")),
            "{flags:?}: {}",
            stderr(&out)
        );
    }
    // the rules allow it, so a plain create gets through
    let out = proxy.docker(&["create", "busybox"]);
    assert!(
        stderr(&out).contains("fake daemon got POST"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn binds_need_the_bind_path_allowlist() {
    let p = prefix();
    let dir = std::env::temp_dir().join(&p);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let dir = dir.to_str().unwrap().to_string();
    let allow = format!("bind_paths: [\"{dir}(/.*)?\", {{path: \"{dir}/rw\", rw: true}}]");

    // outside the allowlist, also after the daemon cleans the path, or read-write on a read-only path
    let proxy = create_proxy_with_fake_daemon(&allow);
    for (flags, reason) in [
        (["-v", &format!("{dir}/../:/h:ro")], "HostConfig.Binds"),
        (["-v", &format!("{dir}x:/h:ro")], "HostConfig.Binds"),
        (
            [
                "--mount",
                &format!("type=bind,src={dir}/sub/../..,dst=/h,readonly"),
            ],
            "HostConfig.Mounts",
        ),
        (
            ["-v", &format!("{dir}/sub:/h")],
            "is only allowed read-only",
        ),
        (
            ["-v", &format!("{dir}/sub:/h:rw")],
            "is only allowed read-only",
        ),
        (
            ["--mount", &format!("type=bind,src={dir}/sub,dst=/h")],
            "is only allowed read-only",
        ),
    ] {
        let out = proxy.docker(&[&["create"], &flags[..], &["busybox"]].concat());
        assert!(stderr(&out).contains(reason), "{flags:?}: {}", stderr(&out));
    }
    // a path with `rw: true` may be bound read-write
    for flags in [
        ["-v", &format!("{dir}/rw:/h")],
        ["--mount", &format!("type=bind,src={dir}/rw,dst=/h")],
    ] {
        let out = proxy.docker(&[&["create"], &flags[..], &["busybox"]].concat());
        assert!(
            stderr(&out).contains("fake daemon got POST"),
            "{flags:?}: {}",
            stderr(&out)
        );
    }

    // under the allowlist, and named volumes and tmpfs, on the real daemon
    let [name, vol, vol2] = [format!("{p}-x"), format!("{p}-vol"), format!("{p}-vol2")];
    let _vols = Removed("volume", vec![vol.clone(), vol2.clone()]);
    let _made = Containers(vec![name.clone()]);
    let proxy = Proxy::start(&format!(
        "rules: [{{resource: container, actions: [create], effect: allow}}, {{resource: volume, actions: [create], name: '{p}-.*', effect: allow}}]\n{allow}"
    ));
    let out = proxy.docker(&[
        "create",
        "--name",
        &name,
        "-v",
        &format!("{dir}/sub:/a:ro"),
        "--mount",
        &format!("type=bind,src={dir},dst=/b,readonly"),
        "-v",
        &format!("{vol}:/c"),
        "--mount",
        &format!("type=volume,src={vol2},dst=/d"),
        "--tmpfs",
        "/e",
        "--mount",
        "type=tmpfs,dst=/f",
        "busybox",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    drop(_made);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mounting_a_named_volume_needs_volume_create() {
    let p = prefix();
    let [name, protected, vol] = [
        format!("{p}-x"),
        format!("{p}-deployment-data"),
        format!("{p}-vol"),
    ];
    // declared first so they drop last, after the container is gone
    let _protected = Removed::create("volume", std::slice::from_ref(&protected));
    let other = format!("other-{p}");
    let _vol = Removed("volume", vec![vol.clone(), other.clone()]);
    let _made = Containers(vec![name.clone()]);
    let proxy = Proxy::start(&format!(
        r#"
rules:
  - {{resource: container, actions: [create], effect: allow}}
  - {{resource: volume, actions: [create], name: "{p}-.*", effect: allow}}
  - {{resource: volume, actions: [create], name: "{p}-deployment-.*", effect: deny}}
"#
    ));
    // mounting a missing volume creates it, so a protected one can't be mounted either
    for (flags, reason) in [
        (["-v", &format!("{protected}:/d")], "denied by rule 3"),
        (
            ["--mount", &format!("type=volume,src={protected},dst=/d")],
            "denied by rule 3",
        ),
        (
            ["-v", &format!("{other}:/d")],
            "no rule allows volume create",
        ),
    ] {
        let out = proxy.docker(&[&["create", "--name", &name], &flags[..], &["busybox"]].concat());
        assert!(stderr(&out).contains(reason), "{flags:?}: {}", stderr(&out));
        assert!(!Containers::exists(&name));
    }
    // allowed names and anonymous volumes get through
    let out = proxy.docker(&[
        "create",
        "--name",
        &name,
        "-v",
        &format!("{vol}:/a"),
        "--mount",
        "type=volume,dst=/b",
        "-v",
        "/c",
        "busybox",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
}

#[test]
fn create_guard_covers_namespace_joins_and_other_escapes() {
    let proxy = create_proxy_with_fake_daemon("");
    for (flags, field) in [
        (&["--pid", "container:x"][..], "PidMode"),
        (&["--ipc", "container:x"], "IpcMode"),
        (&["--network", "container:x"], "NetworkMode"),
        (&["--volumes-from", "x"], "VolumesFrom"),
        (
            &[
                "--mount",
                "type=volume,src=v,dst=/v,volume-opt=type=none,volume-opt=o=bind,volume-opt=device=/",
            ],
            "Mounts",
        ),
        (&["--security-opt", "systempaths=unconfined"], "MaskedPaths"),
        (&["--security-opt", "label=disable"], "SecurityOpt"),
        (
            &["--security-opt", "apparmor=docker-default"],
            "SecurityOpt",
        ),
        (&["--device-cgroup-rule", "c 1:3 mr"], "DeviceCgroupRules"),
        (&["--gpus", "all"], "DeviceRequests"),
        (&["--cgroupns", "host"], "CgroupnsMode"),
        (&["--userns", "host"], "UsernsMode"),
    ] {
        let out = proxy.docker(&[&["create"], flags, &["busybox"]].concat());
        assert!(
            stderr(&out).contains(&format!("HostConfig.{field}")),
            "{flags:?}: {}",
            stderr(&out)
        );
    }
    let path = "/v1.45/containers/create";
    for (host_config, reason) in [
        (r#"{"UTSMode":"container:x"}"#, "HostConfig.UTSMode"),
        (r#"{"NetworkMode":"HOST"}"#, "HostConfig.NetworkMode"),
        (
            r#"{"SecurityOpt":["seccomp:unconfined"]}"#,
            "HostConfig.SecurityOpt",
        ),
        (r#"{"ReadonlyPaths":[]}"#, "HostConfig.ReadonlyPaths"),
        (
            r#"{"SecurityOpt":["seccomp={\"defaultAction\":\"SCMP_ACT_ALLOW\"}"]}"#,
            "HostConfig.SecurityOpt",
        ),
        (
            r#"{"SecurityOpt":["writable-cgroups=true"]}"#,
            "HostConfig.SecurityOpt",
        ),
        (
            r#"{"SecurityOpt":["no-new-privileges","label:disable"]}"#,
            "HostConfig.SecurityOpt",
        ),
        (r#"{"CgroupnsMode":"HOST"}"#, "HostConfig.CgroupnsMode"),
        (r#"{"UsernsMode":"Host"}"#, "HostConfig.UsernsMode"),
        (r#"{"privileged":true}"#, "must be spelled"),
    ] {
        let body = format!(r#"{{"Image":"busybox","HostConfig":{host_config}}}"#);
        let resp = raw_request(&proxy.addr, "POST", path, &body);
        assert!(resp.starts_with("HTTP/1.1 403"), "{body}: {resp}");
        assert!(resp.contains(reason), "{body}: {resp}");
    }
    let body = r#"{"Image":"busybox","hostconfig":{"Privileged":true}}"#;
    let resp = raw_request(&proxy.addr, "POST", path, body);
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("must be spelled"), "{resp}");
    // what the CLI sends when none of these flags are used gets through
    let resp = raw_request(
        &proxy.addr,
        "POST",
        path,
        r#"{"Image":"busybox","HostConfig":{"NetworkMode":"bridge","PidMode":"","VolumesFrom":null,"MaskedPaths":null,"Mounts":[{"Type":"volume","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{}}}}]}}"#,
    );
    assert!(resp.contains("fake daemon got POST"), "{resp}");
    // and so do the spellings of no-new-privileges
    for opt in [
        "no-new-privileges",
        "no-new-privileges:true",
        "no-new-privileges=true",
    ] {
        let out = proxy.docker(&["create", "--security-opt", opt, "busybox"]);
        assert!(
            stderr(&out).contains("fake daemon got POST"),
            "{opt}: {}",
            stderr(&out)
        );
    }
}
