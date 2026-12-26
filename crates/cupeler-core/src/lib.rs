//! Core clean-start assay logic: snapshot representation, RBAC/field-manager
//! discovery, quiescence & oscillation detection, input sanitization,
//! volatile-field canonicalization, observable diffing, and ordered
//! remediation planning.

pub mod canonical;
pub mod diff;
pub mod discovery;
pub mod hash;
pub mod model_conv;
pub mod ownership;
pub mod quiescence;
pub mod remediate;
pub mod sanitize;
pub mod snapshot;
