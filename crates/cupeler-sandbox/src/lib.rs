//! Ephemeral scratch control plane provisioning (`kine` SQLite seeding,
//! isolated `Namespace` and default-deny `NetworkPolicy` builders, cloned
//! shadow `Pod` overrides, environment-owned `.status` replay stub, and the
//! [`backend::SandboxBackend`] abstraction).

pub mod backend;
pub mod kine;
pub mod manifests;
pub mod replay;
