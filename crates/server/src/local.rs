//! The server's endpoint on its own machine, which `stdio`, `status` and
//! `stop` join.
//!
//! - Unix: a socket in the 0700 state folder; who can open it is the owner.
//! - Windows (no Unix sockets for us to rely on): a TCP listener on
//!   `127.0.0.1`, any free port, and a random 256-bit token. Both go in
//!   `server.port` in the state folder (`%LOCALAPPDATA%`, which only the
//!   account can read), and a client's first line must carry that token,
//!   `{"type":"local","token":"…"}`, or it is dropped: another account on
//!   the machine can reach the port but can't read the token.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use pi_rpc::remote::{Connection, Stream, plain};

use crate::paths::Paths;

/// How long a liveness probe waits for the server's `hello` reply before
/// treating the endpoint record as stale (for example, an unrelated process
/// reusing the loopback port recorded in Windows' `server.port`).
const PROBE_DEADLINE: Duration = Duration::from_secs(3);

/// How long exclusive lock acquisition retries so a transient shared probe
/// from [`lock_held`] or [`bind_in_progress`] never aborts a real startup.
const LOCK_RETRY_DEADLINE: Duration = Duration::from_millis(200);

#[cfg(unix)]
pub type LocalStream = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
pub type LocalStream = std::net::TcpStream;

/// The listening endpoint; dropping it removes its socket or port file
/// before releasing the state-directory lock.
pub struct Listener {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixListener,
    #[cfg(not(unix))]
    inner: std::net::TcpListener,
    /// What clients must present first (Windows).
    token: Option<String>,
    endpoint: std::path::PathBuf,
    /// Exclusive OS lock held for the server's lifetime (kept last so it is
    /// released after `Drop` removes the endpoint file).
    _lock: std::fs::File,
}

impl Listener {
    /// Listen at `paths`' endpoint, replacing one a server that is gone left
    /// behind; refused while another server owns the state directory or
    /// answers there.
    #[cfg(test)]
    pub fn bind(paths: &Paths) -> Result<Self> {
        Self::bind_inner(paths, true, || {})
    }

    /// Like [`Self::bind`], when the caller already verified
    /// [`ensure_available`] while holding the state-directory lock.
    pub(crate) fn bind_checked(paths: &Paths) -> Result<Self> {
        Self::bind_inner(paths, false, || {})
    }

    #[cfg(test)]
    pub(crate) fn bind_with_hook(paths: &Paths, before_publish: impl FnOnce()) -> Result<Self> {
        Self::bind_inner(paths, true, before_publish)
    }

    fn bind_inner(
        paths: &Paths,
        check_available: bool,
        before_publish: impl FnOnce(),
    ) -> Result<Self> {
        if check_available {
            ensure_available(paths)?;
        }
        let bind_lock = open_lock_file(&paths.bind_lock())?;
        acquire_exclusive_lock(&bind_lock, &paths.bind_lock(), paths)?;
        if lock_held(paths) {
            bail!("a server already listens at {}", paths.endpoint.display());
        }
        before_publish();
        #[cfg(unix)]
        let (inner, token) = {
            let _ = std::fs::remove_file(&paths.endpoint);
            let inner = std::os::unix::net::UnixListener::bind(&paths.endpoint)
                .with_context(|| format!("could not listen on {}", paths.endpoint.display()))?;
            (inner, None)
        };
        #[cfg(not(unix))]
        let (inner, token) = {
            let inner = std::net::TcpListener::bind(("127.0.0.1", 0))
                .context("could not listen on a loopback port")?;
            let token = token()?;
            let record = serde_json::json!({"port": inner.local_addr()?.port(), "token": token});
            StagedFile::create(&paths.endpoint, record.to_string().as_bytes())?
                .publish(&paths.endpoint)?;
            (inner, Some(token))
        };
        let lock = match open_lock_file(&paths.lock())
            .and_then(|file| acquire_exclusive_lock(&file, &paths.lock(), paths).map(|()| file))
        {
            Ok(lock) => lock,
            Err(error) => {
                let _ = std::fs::remove_file(&paths.endpoint);
                return Err(error);
            }
        };
        Ok(Self {
            inner,
            token,
            endpoint: paths.endpoint.clone(),
            _lock: lock,
        })
    }

    pub fn accept(&self) -> std::io::Result<LocalStream> {
        self.inner.accept().map(|(stream, _)| stream)
    }

    /// What a client's first line must carry, on Windows.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Where it listens, for the log.
    pub fn describe(&self) -> String {
        #[cfg(not(unix))]
        if let Ok(address) = self.inner.local_addr() {
            return format!("{address} ({})", self.endpoint.display());
        }
        self.endpoint.display().to_string()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.endpoint);
    }
}

/// Refuse an endpoint still served by another server (locked or pre-lock).
pub fn ensure_available(paths: &Paths) -> Result<()> {
    if lock_held(paths) || answers(paths) {
        bail!("a server already listens at {}", paths.endpoint.display());
    }
    Ok(())
}

/// Join the server at `paths`' endpoint. On Windows the token line is
/// already sent: what follows is the relay.
pub fn connect(paths: &Paths) -> std::io::Result<LocalStream> {
    #[cfg(unix)]
    {
        LocalStream::connect(&paths.endpoint)
    }
    #[cfg(not(unix))]
    {
        let (port, token) = read_endpoint(&paths.endpoint)?;
        let mut stream = LocalStream::connect(("127.0.0.1", port))?;
        let line = serde_json::json!({"type": "local", "token": token});
        stream.write_all(format!("{line}\n").as_bytes())?;
        Ok(stream)
    }
}

fn open_lock_file(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("could not open {}", path.display()))
}

/// Identity recorded in `<state>/server.pid` while a server holds
/// `<state>/server.lock`. Advisory: liveness stays with the locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockOwner {
    pub pid: u32,
    pub instance: String,
    pub args: Vec<String>,
}

/// The held state-directory ownership lock (`server.lock`) and the
/// `server.pid` record written under it. Dropping removes the record first,
/// then releases the lock.
pub struct StateLock {
    _file: std::fs::File,
    pid_path: Option<std::path::PathBuf>,
}

impl From<std::fs::File> for StateLock {
    /// A lock without an identity record.
    fn from(file: std::fs::File) -> Self {
        Self {
            _file: file,
            pid_path: None,
        }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        if let Some(path) = self.pid_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Acquire the state-directory ownership lock (`server.lock`), retrying
/// briefly so a transient shared probe from [`bind_in_progress`] never aborts
/// a legitimate startup, then record `instance` and `args` in `server.pid`
/// (replacing a crashed predecessor's leftover) before anything is published.
pub fn acquire_state_lock(paths: &Paths, instance: &str, args: &[String]) -> Result<StateLock> {
    let lock_path = paths.state_lock();
    let file = open_lock_file(&lock_path)?;
    let until = std::time::Instant::now() + LOCK_RETRY_DEADLINE;
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("could not lock {}", lock_path.display()));
            }
        }
    }
    let pid_path = paths.pid();
    let _ = std::fs::remove_file(&pid_path);
    let record = serde_json::json!({
        "pid": std::process::id(),
        "instance": instance,
        "args": args,
    });
    write_atomically(&pid_path, format!("{record}\n").as_bytes())?;
    Ok(StateLock {
        _file: file,
        pid_path: Some(pid_path),
    })
}

/// The owner recorded in `server.pid` text, if it parses.
fn parse_owner(text: &str) -> Option<LockOwner> {
    let record: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let pid = record["pid"].as_u64().and_then(|p| u32::try_from(p).ok())?;
    let instance = record["instance"].as_str()?.to_string();
    let args = record["args"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(LockOwner {
        pid,
        instance,
        args,
    })
}

/// Who owns the state folder according to `<state>/server.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// No server holds the lock: none runs, or one that predates the lock.
    Unlocked,
    /// A server holds the lock and has published its identity.
    Owned(LockOwner),
    /// A server holds the lock but its identity can't be read: it has not
    /// recorded `server.pid` yet, already removed it, or predates it. Two
    /// legacy holders swapping the lock cannot be told apart.
    Unknown,
}

/// The current [`LockState`], read in one pass: the lock is held both before
/// and after `server.pid` is read, so the identity belongs to the holder seen.
#[allow(dead_code)] // read by the lifecycle commands (next slice)
pub fn lock_state(paths: &Paths) -> LockState {
    if !file_lock_held(&paths.state_lock()) {
        return LockState::Unlocked;
    }
    let text = std::fs::read_to_string(paths.pid()).ok();
    if !file_lock_held(&paths.state_lock()) {
        return LockState::Unlocked;
    }
    match text.as_deref().and_then(parse_owner) {
        Some(owner) => LockState::Owned(owner),
        None => LockState::Unknown,
    }
}

/// Identity recorded in `<state>/server.pid` while a server holds the lock.
#[allow(dead_code)] // read by the lifecycle commands (next slice)
pub fn lock_owner(paths: &Paths) -> Option<LockOwner> {
    match lock_state(paths) {
        LockState::Owned(owner) => Some(owner),
        LockState::Unlocked | LockState::Unknown => None,
    }
}

/// PID of [`lock_owner`].
#[allow(dead_code)] // read by the lifecycle commands (next slice)
pub fn lock_owner_pid(paths: &Paths) -> Option<u32> {
    lock_owner(paths).map(|owner| owner.pid)
}

/// Acquire an exclusive lock on `file`, retrying briefly so a transient shared
/// probe in [`lock_held`] or [`bind_in_progress`] never aborts a real startup.
fn acquire_exclusive_lock(file: &std::fs::File, lock_path: &Path, paths: &Paths) -> Result<()> {
    let until = std::time::Instant::now() + LOCK_RETRY_DEADLINE;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                bail!("a server already listens at {}", paths.endpoint.display());
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error)
                    .with_context(|| format!("could not lock {}", lock_path.display()));
            }
        }
    }
}

fn file_lock_held(path: &Path) -> bool {
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    else {
        return false;
    };
    matches!(
        file.try_lock_shared(),
        Err(std::fs::TryLockError::WouldBlock)
    )
}

/// Whether a server currently holds the published-endpoint lifetime lock
/// (acquired only after `paths.endpoint` is published, and held while it
/// restores sessions before entering `accept`).
pub fn lock_held(paths: &Paths) -> bool {
    file_lock_held(&paths.lock())
}

/// Whether another process is currently starting (`server.lock`) or inside
/// `Listener::bind` (`server.bind.lock`) publishing an endpoint.
pub fn bind_in_progress(paths: &Paths) -> bool {
    file_lock_held(&paths.bind_lock()) || file_lock_held(&paths.state_lock())
}

/// Whether a Gentle Shell server actually answers `hello` at `paths`'
/// endpoint. A bare TCP connect is not enough on Windows: after a server
/// exits leaving `server.port` behind, an unrelated process can reuse that
/// loopback port and accept TCP connections without speaking our protocol.
pub fn answers(paths: &Paths) -> bool {
    answers_within(paths, PROBE_DEADLINE)
}

/// Like [`answers`], bounded to `deadline` (capped at [`PROBE_DEADLINE`]).
/// Returns `false` immediately when `deadline` is zero.
pub fn answers_within(paths: &Paths, deadline: Duration) -> bool {
    let budget = deadline.min(PROBE_DEADLINE);
    if budget.is_zero() {
        return false;
    }
    let Ok(stream) = connect(paths) else {
        return false;
    };
    let Ok(connection) = Connection::plain(relay_stream(stream), "local".into()) else {
        return false;
    };
    matches!(plain::greet(&connection, budget), Ok(Some(_)))
}

/// The relay's stream over a local connection.
pub fn relay_stream(stream: LocalStream) -> Stream {
    #[cfg(unix)]
    {
        Stream::Unix(stream)
    }
    #[cfg(not(unix))]
    {
        Stream::Tcp(stream)
    }
}

/// Whether `message`, a local client's first, carries `token`.
#[cfg_attr(unix, allow(dead_code))]
pub fn presents(message: &serde_json::Value, token: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    message["type"] == "local"
        && message["token"]
            .as_str()
            .is_some_and(|given| given.as_bytes().ct_eq(token.as_bytes()).into())
}

/// The port and token in a Windows `server.port`.
#[cfg_attr(unix, allow(dead_code))]
fn read_endpoint(file: &Path) -> std::io::Result<(u16, String)> {
    let text = std::fs::read_to_string(file)?;
    let record: serde_json::Value = serde_json::from_str(&text)?;
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "a damaged server.port");
    let port = record["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(invalid)?;
    let token = record["token"].as_str().ok_or_else(invalid)?.to_string();
    Ok((port, token))
}

/// 32 random bytes, in hex.
pub fn token() -> Result<String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("the system gave no random bytes"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Temporary sibling file removed on drop unless published via `rename`.
#[cfg_attr(unix, allow(dead_code))]
struct StagedFile(Option<std::path::PathBuf>);

#[cfg_attr(unix, allow(dead_code))]
impl StagedFile {
    fn create(target: &Path, bytes: &[u8]) -> Result<Self> {
        let temp = target.with_extension(format!("tmp-{}", std::process::id()));
        let written = std::fs::File::create(&temp)
            .and_then(|mut out| out.write_all(bytes).and_then(|()| out.sync_all()));
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written.with_context(|| format!("could not write {}", target.display()))?;
        Ok(Self(Some(temp)))
    }

    fn publish(&mut self, target: &Path) -> Result<()> {
        let Some(temp) = self.0.as_ref() else {
            return Ok(());
        };
        std::fs::rename(temp, target)
            .with_context(|| format!("could not write {}", target.display()))?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some(temp) = self.0.take() {
            let _ = std::fs::remove_file(temp);
        }
    }
}

/// Write `bytes` to `file` through a temporary file renamed over it, so a
/// client never reads half of it.
fn write_atomically(file: &Path, bytes: &[u8]) -> Result<()> {
    StagedFile::create(file, bytes)?.publish(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_paths(tag: &str) -> (std::path::PathBuf, Paths) {
        let dir = std::env::temp_dir().join(format!("gss-pid-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::in_dir(&dir);
        (dir, paths)
    }

    #[test]
    fn state_lock_records_the_owner_and_removes_it_on_drop() {
        let (dir, paths) = temp_paths("record");
        assert_eq!(lock_state(&paths), LockState::Unlocked);
        let args = vec!["--web=1".to_string()];
        let lock = acquire_state_lock(&paths, "inst-1", &args).unwrap();
        assert!(!paths.endpoint.exists(), "recorded before publishing");
        let owner = LockOwner {
            pid: std::process::id(),
            instance: "inst-1".into(),
            args,
        };
        assert_eq!(lock_state(&paths), LockState::Owned(owner.clone()));
        assert_eq!(lock_owner(&paths), Some(owner));
        assert_eq!(lock_owner_pid(&paths), Some(std::process::id()));
        drop(lock);
        assert!(!paths.pid().exists());
        assert_eq!(lock_state(&paths), LockState::Unlocked);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn state_lock_replaces_a_crashed_predecessors_record() {
        let (dir, paths) = temp_paths("stale");
        std::fs::write(
            paths.pid(),
            r#"{"pid":1,"instance":"old","args":["--tailnet=9"]}"#,
        )
        .unwrap();
        assert_eq!(lock_state(&paths), LockState::Unlocked);
        let _lock = acquire_state_lock(&paths, "new", &[]).unwrap();
        let owner = lock_owner(&paths).unwrap();
        assert_eq!(owner.instance, "new");
        assert!(owner.args.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_or_missing_record_while_locked_is_unknown() {
        let (dir, paths) = temp_paths("unknown");
        let legacy = open_lock_file(&paths.state_lock()).unwrap();
        legacy.try_lock().unwrap();
        assert_eq!(lock_state(&paths), LockState::Unknown);
        std::fs::write(paths.pid(), "{damaged").unwrap();
        assert_eq!(lock_state(&paths), LockState::Unknown);
        assert_eq!(lock_owner_pid(&paths), None);
        drop(legacy);
        assert_eq!(lock_state(&paths), LockState::Unlocked);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_the_right_token_opens_the_door() {
        let token = token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(presents(&json!({"type": "local", "token": token}), &token));
        assert!(!presents(
            &json!({"type": "local", "token": "0".repeat(64)}),
            &token
        ));
        assert!(!presents(&json!({"type": "hello", "version": 1}), &token));
        assert!(!presents(&json!({"type": "local"}), &token));
    }

    #[test]
    fn the_port_file_round_trips_and_a_damaged_one_is_refused() {
        let dir = std::env::temp_dir().join(format!("gss-local-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("server.port");
        write_atomically(&file, br#"{"port":4242,"token":"ab"}"#).unwrap();
        assert_eq!(read_endpoint(&file).unwrap(), (4242, "ab".to_string()));
        write_atomically(&file, br#"{"port":70000,"token":"ab"}"#).unwrap();
        assert!(read_endpoint(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(unix))]
    #[test]
    fn bind_replaces_stale_port_owned_by_unrelated_listener() {
        let dir = std::env::temp_dir().join(format!("gss-stale-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::in_dir(&dir);

        let unrelated = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stale_port = unrelated.local_addr().unwrap().port();
        let record = serde_json::json!({"port": stale_port, "token": "stale"});
        write_atomically(&paths.endpoint, record.to_string().as_bytes()).unwrap();

        assert!(
            !answers(&paths),
            "an unrelated TCP listener must not count as a running server"
        );
        let listener = Listener::bind(&paths).expect("bind replaces stale server.port");
        let (bound_port, _) = read_endpoint(&paths.endpoint).unwrap();
        assert_ne!(bound_port, stale_port, "new listener binds a fresh port");

        drop(listener);
        drop(unrelated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_refuses_to_replace_a_listener_that_has_not_started_accepting_yet() {
        let dir = std::env::temp_dir().join(format!("gss-lock-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::in_dir(&dir);

        let first = Listener::bind(&paths).expect("first bind acquires the lock");
        assert!(lock_held(&paths));
        assert!(
            Listener::bind(&paths).is_err(),
            "a second bind must not displace an active listener while it is still starting"
        );
        assert!(
            paths.endpoint.exists(),
            "the first listener's endpoint must remain intact"
        );

        drop(first);
        assert!(!lock_held(&paths));
        let second = Listener::bind(&paths).expect("bind succeeds after the first listener drops");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_succeeds_during_concurrent_lock_held_polling() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!("gss-lock-poll-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths::in_dir(&dir);
        // Pre-create server.lock as left behind by a previous run.
        std::fs::File::create(paths.lock()).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_poller = stop.clone();
        let poll_paths = paths.clone();
        let poller = std::thread::spawn(move || {
            while !stop_poller.load(Ordering::Relaxed) {
                let _ = lock_held(&poll_paths);
            }
        });

        for _ in 0..10 {
            let listener =
                Listener::bind(&paths).expect("transient lock_held probes must not abort bind");
            drop(listener);
        }

        stop.store(true, Ordering::Relaxed);
        poller.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
