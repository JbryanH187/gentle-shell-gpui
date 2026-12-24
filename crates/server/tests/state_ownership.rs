use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SERVER: &str = env!("CARGO_BIN_EXE_gentle-shell-server");

struct Server {
    dir: PathBuf,
    child: Child,
}

impl Server {
    fn start(dir: PathBuf) -> Self {
        let child = command(&dir, "run")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self { dir, child };
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "server exited during startup"
            );
            let status = command(&server.dir, "status").output().unwrap();
            if !String::from_utf8_lossy(&status.stdout).starts_with("not running") {
                break;
            }
            assert!(Instant::now() < until, "server did not start");
            std::thread::sleep(Duration::from_millis(25));
        }
        server
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = command(&self.dir, "stop").output();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn command(dir: &std::path::Path, action: &str) -> Command {
    let mut command = Command::new(SERVER);
    command.arg(action).env("GENTLE_SHELL_SERVER_DIR", dir);
    command
}

#[test]
fn rejected_server_does_not_modify_active_state() {
    let root = std::env::temp_dir().join(format!("gss-ownership-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let dir = root.join("state");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("web.json"),
        b"{\"enabled\":false,\"port\":12346}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("first-host-format.json"),
        b"\"0123456789abcdef\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("machines.json"), b"{\"type\":\"machines\",\"host\":false,\"hostMoved\":null,\"machines\":[],\"firstHostGeneration\":\"0123456789abcdef\",\"firstHostReceipts\":{\"cancelled\":false,\"applied\":true}}\n").unwrap();
    let server = Server::start(dir.clone());
    let names = [
        "web.json",
        "machines.json",
        "first-host-format.json",
        "sessions.json",
    ];
    let before: Vec<_> = names
        .iter()
        .map(|name| std::fs::read(dir.join(name)).unwrap())
        .collect();
    let rejected = command(&dir, "run").arg("--web=12345").output().unwrap();
    assert!(!rejected.status.success());
    for (name, expected) in names.iter().zip(&before) {
        assert!(
            std::fs::read(dir.join(name)).unwrap() == *expected,
            "rejected server changed {name}"
        );
    }
    let status = command(&dir, "status").output().unwrap();
    assert!(!String::from_utf8_lossy(&status.stdout).starts_with("not running"));
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn independent_directories_and_restart_after_stop_and_crash() {
    let root = std::env::temp_dir().join(format!("gss-ownership-restart-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let first = root.join("first");
    let second = root.join("second");
    let server = Server::start(first.clone());
    let other = Server::start(second);
    let record = std::fs::read_to_string(first.join("server.pid")).unwrap();
    assert!(record.contains("\"instance\""), "{record}");
    drop(server);
    assert!(first.join("server.lock").exists());
    assert!(!first.join("server.pid").exists());
    let mut restarted = Server::start(first.clone());
    restarted.child.kill().unwrap();
    restarted.child.wait().unwrap();
    // Avoid sending stop to the replacement through the dead process's fixture.
    drop(restarted);
    let replacement = Server::start(first);
    drop(replacement);
    drop(other);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn concurrent_server_processes_have_one_owner() {
    let root = std::env::temp_dir().join(format!("gss-ownership-race-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let children: Vec<_> = (0..2)
        .map(|_| {
            let dir = root.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                command(&dir, "run")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap()
            })
        })
        .collect();
    barrier.wait();
    let mut children: Vec<_> = children
        .into_iter()
        .map(|task| task.join().unwrap())
        .collect();
    let until = Instant::now() + Duration::from_secs(20);
    let loser = loop {
        if let Some((index, status)) = children
            .iter_mut()
            .enumerate()
            .find_map(|(index, child)| child.try_wait().unwrap().map(|status| (index, status)))
        {
            assert!(!status.success(), "contender unexpectedly succeeded");
            break index;
        }
        assert!(Instant::now() < until, "neither contender exited");
        std::thread::sleep(Duration::from_millis(25));
    };
    let winner = 1 - loser;
    assert!(children[winner].try_wait().unwrap().is_none());
    loop {
        let status = command(&root, "status").output().unwrap();
        if !String::from_utf8_lossy(&status.stdout).starts_with("not running") {
            break;
        }
        assert!(
            children[winner].try_wait().unwrap().is_none(),
            "winner exited during startup"
        );
        assert!(Instant::now() < until, "winner did not start");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(command(&root, "stop").output().unwrap().status.success());
    assert!(children[winner].wait().unwrap().success());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_tailnet_initialization_never_publishes_endpoint() {
    let root = std::env::temp_dir().join(format!("gss-ownership-tailnet-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    // The server binary is not Tailscale; its `status` cannot produce the
    // JSON expected by tailnet initialization. It uses this isolated directory.
    let mut child = command(&root, "run")
        .arg("--tailnet")
        .env("GENTLE_SHELL_TAILSCALE", SERVER)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let endpoint = root.join(if cfg!(unix) {
        "server.sock"
    } else {
        "server.port"
    });
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if endpoint.exists() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("endpoint published before failing tailnet initialization");
        }
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(
            Instant::now() < until,
            "tailnet initialization did not finish"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!endpoint.exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_lock_open_does_not_publish_or_write_settings() {
    let root = std::env::temp_dir().join(format!("gss-ownership-bad-lock-{}", std::process::id()));
    std::fs::create_dir_all(root.join("server.lock")).unwrap();
    let rejected = command(&root, "run").arg("--web=12345").output().unwrap();
    assert!(!rejected.status.success());
    assert!(!root.join("web.json").exists());
    assert!(
        !root
            .join(if cfg!(unix) {
                "server.sock"
            } else {
                "server.port"
            })
            .exists()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn lock_contention_before_an_endpoint_preserves_state() {
    let root = std::env::temp_dir().join(format!("gss-ownership-lock-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("server.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let rejected = command(&root, "run").arg("--web=12345").output().unwrap();
    assert!(!rejected.status.success());
    assert!(!root.join("web.json").exists());
    assert!(
        !root
            .join(if cfg!(unix) {
                "server.sock"
            } else {
                "server.port"
            })
            .exists()
    );
    drop(lock);
    let server = Server::start(root.clone());
    drop(server);
    std::fs::remove_dir_all(root).unwrap();
}
