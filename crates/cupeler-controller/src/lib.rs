//! `Cupel` reconciliation state machine and MIP-0003 bounded Eventually
//! Stable Reconciliation (ESR) verifier.

pub mod esr_checker;
pub mod http_server;
pub mod kube_port;
pub mod leader;
pub mod logging;
pub mod port;
pub mod reconciler;
pub mod runtime;

#[cfg(all(test, not(coverage)))]
mod esr_model;
