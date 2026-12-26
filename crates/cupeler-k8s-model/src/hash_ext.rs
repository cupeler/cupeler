//! Deterministic 128-bit FNV-1a hasher re-exported from [`cupeler_esr::hash`],
//! plus JSON and [`ObjectKey`] extension helpers.

use serde_json::Value;

pub use cupeler_esr::hash::{DeterministicBuildHasher, DeterministicHasher};

use crate::types::ObjectKey;

/// Extension helpers feeding Kubernetes object keys and canonical JSON values
/// into [`DeterministicHasher`] without coupling `cupeler-esr` to `serde_json`
/// or Kubernetes types.
pub trait DeterministicHasherExt {
    /// Feeds all components of an [`ObjectKey`] with delimiters.
    fn write_object_key(&mut self, key: &ObjectKey);

    /// Streams canonical compact JSON for `val` directly into the hasher
    /// without allocating an intermediate `Vec<u8>`, followed by a delimiter.
    fn write_json(&mut self, val: &Value);
}

impl DeterministicHasherExt for DeterministicHasher {
    fn write_object_key(&mut self, key: &ObjectKey) {
        self.write_str(&key.gvr.group);
        self.write_str(&key.gvr.version);
        self.write_str(&key.gvr.resource);
        self.write_str(key.namespace.as_deref().unwrap_or(""));
        self.write_str(&key.name);
    }

    fn write_json(&mut self, val: &Value) {
        let _ = serde_json::to_writer(&mut *self, val);
        self.write_separator();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::GvrSelector;
    use serde_json::json;
    use std::hash::BuildHasher;

    #[test]
    fn hasher_ext_writes_object_keys_and_canonical_json() {
        let key_a = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "infra",
            "gw-a",
        );
        let key_b = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "infra",
            "gw-b",
        );
        let key_cluster = ObjectKey::cluster(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "gw-a",
        );

        let mut ha = DeterministicHasher::new();
        ha.write_object_key(&key_a);
        ha.write_json(&json!({"b": 2, "a": 1}));

        let mut ha2 = DeterministicHasher::new();
        ha2.write_object_key(&key_a);
        ha2.write_json(&json!({"a": 1, "b": 2}));

        let mut hb = DeterministicHasher::new();
        hb.write_object_key(&key_b);
        hb.write_json(&json!({"a": 1, "b": 2}));

        let mut hc = DeterministicHasher::new();
        hc.write_object_key(&key_cluster);
        hc.write_json(&json!({"a": 1, "b": 2}));

        assert_eq!(ha.finish_u128(), ha2.finish_u128());
        assert_ne!(ha.finish_u128(), hb.finish_u128());
        assert_ne!(ha.finish_u128(), hc.finish_u128());
    }

    #[test]
    fn object_key_hash_matches_explicit_field_sequence() {
        let key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web");
        let val = json!({"k": "v"});

        let mut via_ext = DeterministicHasher::new();
        via_ext.write_object_key(&key);
        via_ext.write_json(&val);

        let mut manual = DeterministicHasher::new();
        manual.write_str("");
        manual.write_str("v1");
        manual.write_str("services");
        manual.write_str("apps");
        manual.write_str("web");
        manual.write_bytes(br#"{"k":"v"}"#);
        manual.write_separator();

        assert_eq!(via_ext.finish_hex(), manual.finish_hex());
        assert_eq!(
            DeterministicBuildHasher.hash_one("k8s-model"),
            DeterministicBuildHasher.hash_one("k8s-model")
        );
    }
}
