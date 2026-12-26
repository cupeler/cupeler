//! Shared deterministic 128-bit FNV-1a hasher re-exported from
//! [`cupeler_esr::hash`], plus temporary JSON and [`ObjectKey`] extension
//! helpers (scheduled to move to `cupeler-k8s-model` in CIP-0001 Phase 2).

use cupeler_types::ObjectKey;
use serde_json::Value;

pub use cupeler_esr::hash::{DeterministicBuildHasher, DeterministicHasher};

/// Extension helpers feeding Kubernetes object keys and canonical JSON values
/// into [`DeterministicHasher`] without coupling `cupeler-esr` to `serde_json`
/// or `cupeler-types`.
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
    use cupeler_types::GvrSelector;
    use serde_json::json;
    use std::hash::BuildHasher;
    use std::io::Write;

    #[test]
    fn hasher_is_deterministic_and_separates_boundaries() {
        let mut a = DeterministicHasher::new();
        a.write_str("ab");
        a.write_str("c");

        let mut b = DeterministicHasher::new();
        b.write_str("a");
        b.write_str("bc");

        assert_ne!(a.finish_hex(), b.finish_hex());
        assert_ne!(a.finish_u128(), b.finish_u128());
        assert_eq!(a.finish_hex().len(), 32);
        assert_eq!(a.finish_hex64().len(), 16);

        let mut c = DeterministicHasher::default();
        c.write_all(b"hello").expect("write");
        c.flush().expect("flush");
        let mut d = DeterministicHasher::new();
        d.write_bytes(b"hello");
        assert_eq!(c.finish_hex(), d.finish_hex());
        assert_eq!(c.finish_u128(), d.finish_u128());
        c.write_u8(1);
        c.write_i32(-7);
        assert_ne!(c.finish_u128(), d.finish_u128());
    }

    #[test]
    fn hasher_ext_writes_object_keys_and_json() {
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

        let mut ha = DeterministicHasher::new();
        ha.write_object_key(&key_a);
        ha.write_json(&json!({"b": 2, "a": 1}));

        let mut ha2 = DeterministicHasher::new();
        ha2.write_object_key(&key_a);
        ha2.write_json(&json!({"a": 1, "b": 2}));

        let mut hb = DeterministicHasher::new();
        hb.write_object_key(&key_b);
        hb.write_json(&json!({"a": 1, "b": 2}));

        assert_eq!(ha.finish_u128(), ha2.finish_u128());
        assert_ne!(ha.finish_u128(), hb.finish_u128());
    }

    #[test]
    fn std_hasher_reexport_is_deterministic() {
        let sample = ("cupeler-core", 42u64);
        assert_eq!(
            DeterministicBuildHasher.hash_one(sample),
            DeterministicBuildHasher.hash_one(sample)
        );
        assert_ne!(
            DeterministicBuildHasher.hash_one(sample),
            DeterministicBuildHasher.hash_one(("cupeler-core", 43u64))
        );
    }
}
