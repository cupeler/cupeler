//! Local `kine` + `kube-apiserver` process lifecycle harness for Tier-3
//! live-apiserver integration parity tests.

use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tempfile::TempDir;

use crate::error::HarnessError;
use crate::kine::{KineSeedOptions, read_kine_entries_with_options, seed_kine_sqlite_with_options};
use crate::pki::ScratchPki;
use cupeler_k8s_model::ClusterSnapshot;

/// Configuration for booting a local disposable `kine` + `kube-apiserver` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalApiserverConfig {
    /// Executable name or path for `kine` (`KINE_BIN` env var or `"kine"`).
    pub kine_bin: String,
    /// Executable name or path for `kube-apiserver` (`KUBE_APISERVER_BIN` env var or `"kube-apiserver"`).
    pub apiserver_bin: String,
    /// Maximum time to wait for `kine` TCP readiness and `kube-apiserver` `/readyz`.
    pub startup_timeout: Duration,
    /// Interval between readiness polls.
    pub poll_interval: Duration,
    /// Extra flags appended to the `kube-apiserver` command line.
    pub extra_apiserver_args: Vec<String>,
    /// Options passed to [`seed_kine_sqlite_with_options`] and [`read_kine_entries_with_options`].
    pub seed_options: KineSeedOptions,
}

impl Default for LocalApiserverConfig {
    fn default() -> Self {
        Self {
            kine_bin: std::env::var("KINE_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "kine".into()),
            apiserver_bin: std::env::var("KUBE_APISERVER_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "kube-apiserver".into()),
            startup_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(100),
            extra_apiserver_args: Vec::new(),
            seed_options: KineSeedOptions::default(),
        }
    }
}

/// File paths written inside the temporary directory for `kube-apiserver`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiPaths {
    /// Path to `ca.crt`.
    pub ca_cert: PathBuf,
    /// Path to `tls.crt`.
    pub server_cert: PathBuf,
    /// Path to `tls.key`.
    pub server_key: PathBuf,
    /// Path to `sa.pub`.
    pub sa_pub: PathBuf,
    /// Path to `sa.key`.
    pub sa_key: PathBuf,
    /// Path to rendered admin `kubeconfig`.
    pub kubeconfig: PathBuf,
}

/// Resolves `bin` either as an explicit path (containing a path separator) or
/// by searching `PATH`.
pub fn find_binary(bin: &str) -> Result<PathBuf, HarnessError> {
    let candidate = Path::new(bin);
    if candidate.components().count() > 1 || candidate.is_absolute() {
        return if candidate.is_file() {
            Ok(candidate.to_path_buf())
        } else {
            Err(HarnessError::MissingBinary {
                binary: bin.to_string(),
            })
        };
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(bin);
            if full.is_file() {
                return Ok(full);
            }
        }
    }
    Err(HarnessError::MissingBinary {
        binary: bin.to_string(),
    })
}

/// Reserves an ephemeral loopback TCP port (`127.0.0.1:0`) and returns it.
pub fn reserve_loopback_port() -> Result<u16, HarnessError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Reserves two distinct ephemeral loopback TCP ports simultaneously so the
/// OS cannot assign the same port to both before either server binds.
pub fn reserve_two_loopback_ports() -> Result<(u16, u16), HarnessError> {
    let first = TcpListener::bind("127.0.0.1:0")?;
    let second = TcpListener::bind("127.0.0.1:0")?;
    Ok((first.local_addr()?.port(), second.local_addr()?.port()))
}

/// Writes `pki` PEM files and an admin `kubeconfig` pointing at `server_url`
/// into `dir`.
pub fn write_pki_files(
    dir: &Path,
    pki: &ScratchPki,
    server_url: &str,
) -> Result<PkiPaths, HarnessError> {
    fs::create_dir_all(dir)?;
    let ca_cert = dir.join("ca.crt");
    let server_cert = dir.join("tls.crt");
    let server_key = dir.join("tls.key");
    let sa_pub = dir.join("sa.pub");
    let sa_key = dir.join("sa.key");
    let kubeconfig = dir.join("kubeconfig");

    fs::write(&ca_cert, pki.ca_cert_pem.as_bytes())?;
    fs::write(&server_cert, pki.server_cert_pem.as_bytes())?;
    fs::write(&server_key, pki.server_key_pem.as_bytes())?;
    fs::write(&sa_pub, pki.sa_pub_pem.as_bytes())?;
    fs::write(&sa_key, pki.sa_key_pem.as_bytes())?;
    fs::write(&kubeconfig, pki.render_kubeconfig(server_url).as_bytes())?;

    Ok(PkiPaths {
        ca_cert,
        server_cert,
        server_key,
        sa_pub,
        sa_key,
        kubeconfig,
    })
}

/// Builds command-line arguments for launching `kine` backed by `db_path`.
#[must_use]
pub fn build_kine_args(db_path: &Path, kine_port: u16) -> Vec<String> {
    vec![
        format!("--listen-address=127.0.0.1:{kine_port}"),
        format!("--endpoint=sqlite://{}", db_path.display()),
    ]
}

/// Builds command-line arguments for launching a disposable local
/// `kube-apiserver` wired to `kine` on `127.0.0.1:<kine_port>`.
#[must_use]
pub fn build_apiserver_args(
    apiserver_port: u16,
    kine_port: u16,
    pki_paths: &PkiPaths,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--bind-address=127.0.0.1".into(),
        "--advertise-address=127.0.0.1".into(),
        format!("--secure-port={apiserver_port}"),
        format!("--etcd-servers=http://127.0.0.1:{kine_port}"),
        format!("--client-ca-file={}", pki_paths.ca_cert.display()),
        format!("--tls-cert-file={}", pki_paths.server_cert.display()),
        format!("--tls-private-key-file={}", pki_paths.server_key.display()),
        format!("--service-account-key-file={}", pki_paths.sa_pub.display()),
        format!(
            "--service-account-signing-key-file={}",
            pki_paths.sa_key.display()
        ),
        "--service-account-issuer=https://kubernetes.default.svc.cluster.local".into(),
        "--service-cluster-ip-range=10.96.0.0/12".into(),
        "--authorization-mode=AlwaysAllow".into(),
        "--allow-privileged=true".into(),
    ];
    args.extend_from_slice(extra_args);
    args
}

/// Running local `kine` + `kube-apiserver` process pair cleaned up on [`Drop`].
pub struct LocalApiserver {
    _tmpdir: TempDir,
    server_url: String,
    db_path: PathBuf,
    kubeconfig_path: PathBuf,
    pki: ScratchPki,
    seed_options: KineSeedOptions,
    apiserver_child: Option<Child>,
    kine_child: Option<Child>,
}

impl LocalApiserver {
    /// Seeds `kine` SQLite state in a fresh temporary directory, spawns `kine`
    /// and `kube-apiserver`, and blocks until `/readyz` returns `200 OK`.
    pub fn start(
        config: LocalApiserverConfig,
        seed: &ClusterSnapshot,
        crds: &[Value],
    ) -> Result<Self, HarnessError> {
        let kine_exe = find_binary(&config.kine_bin)?;
        let apiserver_exe = find_binary(&config.apiserver_bin)?;

        let tmpdir = TempDir::new()?;
        let db_path = tmpdir.path().join("state.db");
        seed_kine_sqlite_with_options(&db_path, seed, crds, &config.seed_options)?;

        let (kine_port, apiserver_port) = reserve_two_loopback_ports()?;
        let server_url = format!("https://127.0.0.1:{apiserver_port}");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let pki = ScratchPki::generate_for_localhost(now)?;
        let pki_paths = write_pki_files(tmpdir.path(), &pki, &server_url)?;
        let kubeconfig_path = pki_paths.kubeconfig.clone();

        let kine_args = build_kine_args(&db_path, kine_port);
        let kine_child = Command::new(&kine_exe)
            .args(&kine_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| HarnessError::Process {
                process: "kine".into(),
                message: err.to_string(),
            })?;

        let mut harness = Self {
            _tmpdir: tmpdir,
            server_url,
            db_path,
            kubeconfig_path,
            pki,
            seed_options: config.seed_options,
            apiserver_child: None,
            kine_child: Some(kine_child),
        };

        wait_for_tcp(
            SocketAddr::from(([127, 0, 0, 1], kine_port)),
            harness.kine_child.as_mut(),
            "kine",
            config.startup_timeout,
            config.poll_interval,
        )?;

        let apiserver_args = build_apiserver_args(
            apiserver_port,
            kine_port,
            &pki_paths,
            &config.extra_apiserver_args,
        );
        let apiserver_child = Command::new(&apiserver_exe)
            .args(&apiserver_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| HarnessError::Process {
                process: "kube-apiserver".into(),
                message: err.to_string(),
            })?;
        harness.apiserver_child = Some(apiserver_child);

        wait_for_readyz(
            &harness.pki,
            &harness.server_url,
            harness.apiserver_child.as_mut(),
            config.startup_timeout,
            config.poll_interval,
        )?;

        Ok(harness)
    }

    /// Returns the `https://127.0.0.1:<port>` base URL of the local apiserver.
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Returns the path to the backing `kine` SQLite database file.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the path to the generated admin `kubeconfig`.
    #[must_use]
    pub fn kubeconfig_path(&self) -> &Path {
        &self.kubeconfig_path
    }

    /// Returns the ephemeral [`ScratchPki`] bundle.
    #[must_use]
    pub fn pki(&self) -> &ScratchPki {
        &self.pki
    }

    /// Builds an mTLS [`kube::Client`] authenticated as `system:masters` on
    /// the caller's active Tokio runtime.
    pub fn client(&self) -> Result<kube::Client, HarnessError> {
        let cfg = self.pki.scratch_kube_config(&self.server_url)?;
        kube::Client::try_from(cfg)
            .map_err(|err| HarnessError::Crypto(format!("failed to build kube::Client: {err}")))
    }

    /// Reads all live non-deleted JSON entries from the backing `kine` SQLite DB.
    pub fn read_kine_entries(&self) -> Result<BTreeMap<String, Value>, HarnessError> {
        read_kine_entries_with_options(&self.db_path, &self.seed_options)
    }
}

impl Drop for LocalApiserver {
    fn drop(&mut self) {
        for child in [self.apiserver_child.take(), self.kine_child.take()]
            .into_iter()
            .flatten()
        {
            terminate_child(child);
        }
    }
}

fn terminate_child(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn check_not_exited(child: Option<&mut Child>, process: &str) -> Result<(), HarnessError> {
    if let Some(c) = child
        && let Some(status) = c.try_wait()?
    {
        return Err(HarnessError::Process {
            process: process.to_string(),
            message: format!("exited early with status {status}"),
        });
    }
    Ok(())
}

fn wait_for_tcp(
    addr: SocketAddr,
    mut child: Option<&mut Child>,
    process: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<(), HarnessError> {
    let deadline = Instant::now() + timeout;
    loop {
        check_not_exited(child.as_deref_mut(), process)?;
        if TcpStream::connect_timeout(&addr, poll_interval).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout {
                target: format!("{process} TCP socket {addr}"),
            });
        }
        std::thread::sleep(poll_interval);
    }
}

fn wait_for_readyz(
    pki: &ScratchPki,
    server_url: &str,
    mut child: Option<&mut Child>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<(), HarnessError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _enter = rt.enter();
    let cfg = pki.scratch_kube_config(server_url)?;
    let client = kube::Client::try_from(cfg)
        .map_err(|err| HarnessError::Crypto(format!("failed to build kube::Client: {err}")))?;
    let deadline = Instant::now() + timeout;
    loop {
        check_not_exited(child.as_deref_mut(), "kube-apiserver")?;
        let ready = rt.block_on(async {
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("/readyz")
                .body(Vec::new())
                .ok()?;
            tokio::time::timeout(
                poll_interval.max(Duration::from_millis(250)),
                client.request_text(req),
            )
            .await
            .ok()?
            .ok()
        });
        if ready.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout {
                target: "kube-apiserver /readyz".into(),
            });
        }
        std::thread::sleep(poll_interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_stub_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write stub");
        let mut perms = fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod");
        path
    }

    #[test]
    fn helpers_build_args_find_binaries_reserve_port_and_write_pki() {
        let dir = TempDir::new().expect("tmpdir");
        let script = write_stub_script(dir.path(), "dummy-bin", "exit 0");
        assert_eq!(
            find_binary(script.to_str().expect("utf8")).expect("found"),
            script
        );
        assert!(matches!(
            find_binary("/nonexistent/cupeler-kine-harness-missing-bin"),
            Err(HarnessError::MissingBinary { .. })
        ));
        assert!(matches!(
            find_binary("cupeler-kine-harness-definitely-not-on-path"),
            Err(HarnessError::MissingBinary { .. })
        ));

        let port = reserve_loopback_port().expect("ephemeral port");
        assert!(port > 0);
        let (p1, p2) = reserve_two_loopback_ports().expect("two ephemeral ports");
        assert!(p1 > 0 && p2 > 0 && p1 != p2);

        let pki = ScratchPki::generate_for_localhost(1_700_000_000).expect("pki");
        let paths = write_pki_files(dir.path(), &pki, "https://127.0.0.1:6443").expect("write");
        for p in [
            &paths.ca_cert,
            &paths.server_cert,
            &paths.server_key,
            &paths.sa_pub,
            &paths.sa_key,
            &paths.kubeconfig,
        ] {
            assert!(p.is_file(), "missing {}", p.display());
        }

        let db = dir.path().join("state.db");
        let kine_args = build_kine_args(&db, 2379);
        assert_eq!(
            kine_args,
            vec![
                "--listen-address=127.0.0.1:2379".to_string(),
                format!("--endpoint=sqlite://{}", db.display()),
            ]
        );
        let api_args = build_apiserver_args(6443, 2379, &paths, &["--v=2".into()]);
        assert!(api_args.contains(&"--secure-port=6443".to_string()));
        assert!(api_args.contains(&"--etcd-servers=http://127.0.0.1:2379".to_string()));
        assert!(api_args.contains(&"--v=2".to_string()));
    }

    #[test]
    fn start_reports_missing_binary_early_exit_and_timeout() {
        let dir = TempDir::new().expect("tmpdir");
        let seed = ClusterSnapshot::default();

        // 1. Missing binary.
        let missing_cfg = LocalApiserverConfig {
            kine_bin: "/nonexistent/kine-missing".into(),
            apiserver_bin: "/nonexistent/apiserver-missing".into(),
            ..LocalApiserverConfig::default()
        };
        assert!(matches!(
            LocalApiserver::start(missing_cfg, &seed, &[]),
            Err(HarnessError::MissingBinary { .. })
        ));

        // 2. Stub kine exits immediately -> HarnessError::Process.
        let exit_bin = write_stub_script(dir.path(), "exit-kine", "exit 42");
        let exit_cfg = LocalApiserverConfig {
            kine_bin: exit_bin.to_string_lossy().into_owned(),
            apiserver_bin: exit_bin.to_string_lossy().into_owned(),
            startup_timeout: Duration::from_secs(2),
            poll_interval: Duration::from_millis(25),
            ..LocalApiserverConfig::default()
        };
        assert!(matches!(
            LocalApiserver::start(exit_cfg, &seed, &[]),
            Err(HarnessError::Process { process, .. }) if process == "kine"
        ));

        // 3. Stub kine sleeps without binding -> HarnessError::Timeout.
        let sleep_bin = write_stub_script(dir.path(), "sleep-kine", "sleep 10");
        let timeout_cfg = LocalApiserverConfig {
            kine_bin: sleep_bin.to_string_lossy().into_owned(),
            apiserver_bin: sleep_bin.to_string_lossy().into_owned(),
            startup_timeout: Duration::from_millis(120),
            poll_interval: Duration::from_millis(25),
            ..LocalApiserverConfig::default()
        };
        assert!(matches!(
            LocalApiserver::start(timeout_cfg, &seed, &[]),
            Err(HarnessError::Timeout { .. })
        ));
    }
}
