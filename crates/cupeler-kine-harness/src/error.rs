//! Error types returned by [`crate`] helpers and [`crate::LocalApiserver`].

use thiserror::Error;

/// Errors returned while generating ephemeral PKI, seeding `kine` SQLite state,
/// or managing a local `kine` + `kube-apiserver` process pair.
#[derive(Debug, Error)]
pub enum HarnessError {
    /// SQLite / `kine` storage error.
    #[error("kine storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Invalid Kubernetes manifest or CRD definition.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    /// Required real `v1/Namespace` object was missing from the seed snapshot.
    #[error("missing required namespace in seed: {0}")]
    MissingNamespace(String),
    /// Ephemeral PKI generation or kubeconfig parsing error.
    #[error("ephemeral PKI error: {0}")]
    Crypto(String),
    /// Filesystem or networking I/O error.
    #[error("harness I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Required external binary (`kine` or `kube-apiserver`) could not be found.
    #[error("required binary `{binary}` was not found")]
    MissingBinary {
        /// Missing executable name or configured path.
        binary: String,
    },
    /// Local child process failed to spawn or exited unexpectedly before readiness.
    #[error("process `{process}` failed: {message}")]
    Process {
        /// Logical process label (`kine` or `kube-apiserver`).
        process: String,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Timed out waiting for a local service endpoint to become ready.
    #[error("timed out waiting for {target}")]
    Timeout {
        /// Service or endpoint being polled.
        target: String,
    },
}
