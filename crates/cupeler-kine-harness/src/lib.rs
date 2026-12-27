//! Reusable Tier-3 local `kine` + `kube-apiserver` integration test harness.
//!
//! Provides pure-Rust ephemeral ECDSA P-256 PKI ([`pki`]), direct `k3s-io/kine`
//! SQLite pre-seeding preserving `metadata.uid` and `metadata.generation`
//! ([`kine`]), environment-owned `.status` replay helpers ([`replay`]), and a
//! local `kine` + `kube-apiserver` process runner ([`runner`]).
//!
//! Offline tests run against `cupeler-k8s-model`'s `InMemoryApiServer` by
//! default; live local-apiserver parity tests are marked `#[ignore]` and run
//! via `cargo test -p cupeler-kine-harness --test apiserver_ssa_parity -- --ignored`
//! when `kine` and `kube-apiserver` binaries are installed.

#![forbid(unsafe_code)]

pub mod error;
pub mod kine;
pub mod pki;
pub mod replay;
pub mod runner;

pub use error::HarnessError;
pub use kine::{
    KineSeedOptions, KineSeedReport, is_builtin_storage_group_without_prefix,
    is_untouched_synthesized_sa, read_kine_entries, read_kine_entries_with_options,
    seed_kine_sqlite, seed_kine_sqlite_with_options, storage_key_for_object,
    validate_seed_namespaces,
};
pub use pki::{PkiOptions, ScratchPki, kube_config_from_kubeconfig_yaml};
pub use replay::{
    StatusReplayPatch, apply_status_replay, apply_status_replay_with_slice_keys,
    compute_status_replays,
};
pub use runner::{LocalApiserver, LocalApiserverConfig};
