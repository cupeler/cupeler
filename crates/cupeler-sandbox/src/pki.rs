//! Pure-Rust ephemeral PKI generator and scratch kubeconfig builder for
//! `cupeler` sandboxes, delegating to [`cupeler_kine_harness::pki`].

use std::collections::BTreeMap;
use std::ops::Deref;

use cupeler_kine_harness::pki::PkiOptions;
use k8s_openapi::api::core::v1::Secret;

use crate::backend::SandboxError;

const CUPELER_MANAGED_BY_LABEL: &str = "cupeler";

fn cupeler_pki_options() -> PkiOptions {
    PkiOptions {
        ca_common_name: "cupeler-scratch-ca".into(),
        server_common_name: "scratch-apiserver".into(),
        client_common_name: "cupeler-admin".into(),
        cluster_name: "cupeler-scratch".into(),
        user_name: "cupeler-admin".into(),
        managed_by_label: Some(CUPELER_MANAGED_BY_LABEL.into()),
        extra_dns_sans: Vec::new(),
        extra_ip_sans: Vec::new(),
    }
}

/// Ephemeral ECDSA P-256 certificate authority, scratch `kube-apiserver`
/// server keypair, `system:masters` admin client keypair, and `ServiceAccount`
/// signing keypair configured with `cupeler` labels and identities.
#[derive(Clone, Debug)]
pub struct ScratchPki(cupeler_kine_harness::ScratchPki);

impl Deref for ScratchPki {
    type Target = cupeler_kine_harness::ScratchPki;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ScratchPki {
    /// Generates a fresh ephemeral PKI bundle for `sandbox_ns`.
    pub fn generate(
        sandbox_ns: &str,
        scratch_service_ip: Option<&str>,
        now_epoch_secs: u64,
    ) -> Result<Self, SandboxError> {
        let inner = cupeler_kine_harness::ScratchPki::generate_with_options(
            Some(sandbox_ns),
            scratch_service_ip,
            now_epoch_secs,
            &cupeler_pki_options(),
        )?;
        Ok(Self(inner))
    }

    /// Builds the Kubernetes `Secret` mounted at `/var/run/cupeler-tls` in the
    /// scratch `kube-apiserver` Pod (`ca.crt`, `tls.crt`, `tls.key`, `sa.pub`, `sa.key`).
    #[must_use]
    pub fn build_tls_secret(&self, sandbox_ns: &str, secret_name: &str) -> Secret {
        let labels = BTreeMap::from([(
            "app.kubernetes.io/managed-by".into(),
            CUPELER_MANAGED_BY_LABEL.into(),
        )]);
        self.0
            .build_tls_secret_with_labels(sandbox_ns, secret_name, Some(labels))
    }

    /// Renders a self-contained kubeconfig YAML authenticating as `cupeler-admin`
    /// (`O=system:masters`) against `server_url`.
    #[must_use]
    pub fn render_kubeconfig(&self, server_url: &str) -> String {
        let opts = cupeler_pki_options();
        self.0
            .render_kubeconfig_named(server_url, &opts.cluster_name, &opts.user_name)
    }

    /// Builds the `Secret` holding `kubeconfig` for the shadow operator Pod and
    /// for durable controller-restart recovery.
    #[must_use]
    pub fn build_kubeconfig_secret(
        &self,
        sandbox_ns: &str,
        secret_name: &str,
        server_url: &str,
    ) -> Secret {
        self.0.build_kubeconfig_secret_with_options(
            sandbox_ns,
            secret_name,
            server_url,
            &cupeler_pki_options(),
        )
    }

    /// Builds a [`kube::Config`] configured with this bundle's CA and mTLS
    /// admin client identity pointing at `server_url`.
    pub fn scratch_kube_config(&self, server_url: &str) -> Result<kube::Config, SandboxError> {
        self.0
            .scratch_kube_config(server_url)
            .map_err(SandboxError::from)
    }
}

/// Reconstructs a [`kube::Config`] from a scratch kubeconfig YAML string
/// (used when recovering an active sandbox from `cupeler-scratch-kubeconfig`
/// after a controller restart).
pub fn kube_config_from_kubeconfig_yaml(yaml: &str) -> Result<kube::Config, SandboxError> {
    cupeler_kine_harness::kube_config_from_kubeconfig_yaml(yaml).map_err(SandboxError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cupeler_pki_applies_labels_names_and_roundtrips_kubeconfig() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs();
        let pki = ScratchPki::generate("cupeler-assay-1", Some("10.96.42.17"), now).expect("pki");

        let tls = pki.build_tls_secret("cupeler-assay-1", "cupeler-scratch-tls");
        assert_eq!(
            tls.metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("app.kubernetes.io/managed-by"))
                .map(String::as_str),
            Some("cupeler")
        );

        let kc_secret = pki.build_kubeconfig_secret(
            "cupeler-assay-1",
            "cupeler-scratch-kubeconfig",
            "https://10.96.42.17:6443",
        );
        assert_eq!(
            kc_secret
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("app.kubernetes.io/managed-by"))
                .map(String::as_str),
            Some("cupeler")
        );
        let kc_yaml =
            String::from_utf8(kc_secret.data.expect("data")["kubeconfig"].0.clone()).expect("utf8");
        assert!(kc_yaml.contains("cupeler-scratch"));
        assert!(kc_yaml.contains("cupeler-admin"));
        let recovered = kube_config_from_kubeconfig_yaml(&kc_yaml).expect("roundtrip");
        let direct = pki
            .scratch_kube_config("https://10.96.42.17:6443")
            .expect("direct");
        assert_eq!(direct.root_cert, recovered.root_cert);

        assert!(matches!(
            ScratchPki::generate("cupeler-assay-bad", Some("not-an-ip"), now),
            Err(SandboxError::Crypto(_))
        ));
    }
}
