//! Pure-Rust ephemeral PKI generator and scratch kubeconfig builder for
//! disposable `kube-apiserver` instances (ECDSA P-256 via `ring`, zero `unsafe`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::config::Kubeconfig;
use pem::Pem;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use secrecy::{ExposeSecret, SecretString};

use crate::error::HarnessError;

const OID_ECDSA_WITH_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_EC_PUBLIC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
const OID_PRIME256V1: &[u64] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_COMMON_NAME: &[u64] = &[2, 5, 4, 3];
const OID_ORGANIZATION: &[u64] = &[2, 5, 4, 10];
const OID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const OID_SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const OID_EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 37];
const OID_EKU_SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
const OID_EKU_CLIENT_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];

const VALIDITY_BACKDATE_SECS: u64 = 300;
const VALIDITY_LIFETIME_SECS: u64 = 24 * 3600;

/// Customizable certificate subject names, kubeconfig identities, labels, and
/// extra SANs used when generating a [`ScratchPki`] bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiOptions {
    /// Common Name (`CN`) for the self-signed CA certificate.
    pub ca_common_name: String,
    /// Common Name (`CN`) for the `kube-apiserver` leaf certificate.
    pub server_common_name: String,
    /// Common Name (`CN`) for the `O=system:masters` admin client certificate.
    pub client_common_name: String,
    /// Kubeconfig `clusters[0].name` and `contexts[0].name`.
    pub cluster_name: String,
    /// Kubeconfig `users[0].name`.
    pub user_name: String,
    /// Optional `app.kubernetes.io/managed-by` label placed on generated `Secret`s.
    pub managed_by_label: Option<String>,
    /// Additional DNS Subject Alternative Names embedded in the server cert.
    pub extra_dns_sans: Vec<String>,
    /// Additional IP Subject Alternative Names embedded in the server cert.
    pub extra_ip_sans: Vec<IpAddr>,
}

impl Default for PkiOptions {
    fn default() -> Self {
        Self {
            ca_common_name: "kine-harness-ca".into(),
            server_common_name: "scratch-apiserver".into(),
            client_common_name: "kine-harness-admin".into(),
            cluster_name: "kine-harness".into(),
            user_name: "kine-harness-admin".into(),
            managed_by_label: None,
            extra_dns_sans: Vec::new(),
            extra_ip_sans: Vec::new(),
        }
    }
}

/// Ephemeral ECDSA P-256 certificate authority, scratch `kube-apiserver`
/// server keypair, `system:masters` admin client keypair, and `ServiceAccount`
/// signing keypair for a single isolated `kube-apiserver` instance.
#[derive(Clone)]
pub struct ScratchPki {
    /// DER-encoded self-signed CA certificate.
    pub ca_cert_der: Vec<u8>,
    /// PEM-encoded self-signed CA certificate (`ca.crt`).
    pub ca_cert_pem: String,
    /// PEM-encoded scratch `kube-apiserver` TLS certificate (`tls.crt`).
    pub server_cert_pem: String,
    /// PEM-encoded scratch `kube-apiserver` PKCS#8 private key (`tls.key`).
    pub server_key_pem: String,
    /// PEM-encoded admin client certificate (`O=system:masters`).
    pub client_cert_pem: String,
    /// PEM-encoded admin client PKCS#8 private key.
    pub client_key_pem: String,
    /// PEM-encoded `ServiceAccount` signing public key (`sa.pub`).
    pub sa_pub_pem: String,
    /// PEM-encoded `ServiceAccount` signing PKCS#8 private key (`sa.key`).
    pub sa_key_pem: String,
}

impl std::fmt::Debug for ScratchPki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScratchPki")
            .field("ca_cert_der_len", &self.ca_cert_der.len())
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("server_cert_pem_len", &self.server_cert_pem.len())
            .field("server_key_pem", &"<redacted>")
            .field("client_cert_pem_len", &self.client_cert_pem.len())
            .field("client_key_pem", &"<redacted>")
            .field("sa_pub_pem_len", &self.sa_pub_pem.len())
            .field("sa_key_pem", &"<redacted>")
            .finish()
    }
}

impl ScratchPki {
    /// Generates a fresh ephemeral PKI bundle with explicit [`PkiOptions`].
    ///
    /// When `sandbox_ns` is `Some(ns)`, embeds cluster service DNS SANs
    /// (`scratch-apiserver.<ns>.svc`, `scratch-apiserver.<ns>.svc.cluster.local`).
    /// Always embeds `scratch-apiserver`, `kubernetes*`, `localhost`,
    /// `127.0.0.1`, `::1`, and `10.96.0.1`, plus `scratch_service_ip` and any
    /// `options.extra_*_sans`.
    pub fn generate_with_options(
        sandbox_ns: Option<&str>,
        scratch_service_ip: Option<&str>,
        now_epoch_secs: u64,
        options: &PkiOptions,
    ) -> Result<Self, HarnessError> {
        let rng = SystemRandom::new();
        let not_before = now_epoch_secs.saturating_sub(VALIDITY_BACKDATE_SECS);
        let not_after = now_epoch_secs.saturating_add(VALIDITY_LIFETIME_SECS);

        let mut ip_sans = vec![
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::from([10, 96, 0, 1]),
        ];
        if let Some(raw_ip) = scratch_service_ip {
            let trimmed = raw_ip.trim();
            if !trimmed.is_empty() {
                let parsed: IpAddr = trimmed.parse().map_err(|err| {
                    HarnessError::Crypto(format!("invalid scratch_service_ip `{trimmed}`: {err}"))
                })?;
                if !ip_sans.contains(&parsed) {
                    ip_sans.push(parsed);
                }
            }
        }
        for &ip in &options.extra_ip_sans {
            if !ip_sans.contains(&ip) {
                ip_sans.push(ip);
            }
        }

        let ca_kp = GeneratedKey::generate(&rng)?;
        let ca_name = der_name(&[(OID_COMMON_NAME, &options.ca_common_name)]);
        let ca_exts = vec![
            der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[der_bool(true)])),
            // digitalSignature (0) | keyCertSign (5) | cRLSign (6)
            der_extension(OID_KEY_USAGE, true, &der_bit_string(1, &[0x86])),
        ];
        let ca_cert_der = sign_certificate(
            &rng,
            &ca_kp.signer,
            &ca_kp.spki_der,
            &ca_name,
            &ca_name,
            not_before,
            not_after,
            &ca_exts,
        )?;

        let server_kp = GeneratedKey::generate(&rng)?;
        let server_name = der_name(&[(OID_COMMON_NAME, &options.server_common_name)]);
        let mut dns_sans = vec!["scratch-apiserver".to_string()];
        if let Some(ns) = sandbox_ns {
            dns_sans.push(format!("scratch-apiserver.{ns}.svc"));
            dns_sans.push(format!("scratch-apiserver.{ns}.svc.cluster.local"));
        }
        dns_sans.extend([
            "kubernetes".to_string(),
            "kubernetes.default".to_string(),
            "kubernetes.default.svc".to_string(),
            "kubernetes.default.svc.cluster.local".to_string(),
            "localhost".to_string(),
        ]);
        for dns in &options.extra_dns_sans {
            if !dns_sans.contains(dns) {
                dns_sans.push(dns.clone());
            }
        }
        let san_value = der_subject_alt_name(&dns_sans, &ip_sans);
        let server_exts = vec![
            der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            // digitalSignature (0) only per RFC 5480 §3 for ECDSA keys.
            der_extension(OID_KEY_USAGE, true, &der_bit_string(7, &[0x80])),
            der_extension(
                OID_EXT_KEY_USAGE,
                false,
                &der_seq(&[der_oid(OID_EKU_SERVER_AUTH)]),
            ),
            der_extension(OID_SUBJECT_ALT_NAME, false, &san_value),
        ];
        let server_cert_der = sign_certificate(
            &rng,
            &ca_kp.signer,
            &server_kp.spki_der,
            &ca_name,
            &server_name,
            not_before,
            not_after,
            &server_exts,
        )?;

        let client_kp = GeneratedKey::generate(&rng)?;
        let client_name = der_name(&[
            (OID_ORGANIZATION, "system:masters"),
            (OID_COMMON_NAME, &options.client_common_name),
        ]);
        let client_exts = vec![
            der_extension(OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            // digitalSignature (0) only per RFC 5480 §3 for ECDSA keys.
            der_extension(OID_KEY_USAGE, true, &der_bit_string(7, &[0x80])),
            der_extension(
                OID_EXT_KEY_USAGE,
                false,
                &der_seq(&[der_oid(OID_EKU_CLIENT_AUTH)]),
            ),
        ];
        let client_cert_der = sign_certificate(
            &rng,
            &ca_kp.signer,
            &client_kp.spki_der,
            &ca_name,
            &client_name,
            not_before,
            not_after,
            &client_exts,
        )?;

        let sa_kp = GeneratedKey::generate(&rng)?;

        Ok(Self {
            ca_cert_pem: encode_pem("CERTIFICATE", &ca_cert_der),
            ca_cert_der,
            server_cert_pem: encode_pem("CERTIFICATE", &server_cert_der),
            server_key_pem: encode_pem("PRIVATE KEY", &server_kp.pkcs8_der),
            client_cert_pem: encode_pem("CERTIFICATE", &client_cert_der),
            client_key_pem: encode_pem("PRIVATE KEY", &client_kp.pkcs8_der),
            sa_pub_pem: encode_pem("PUBLIC KEY", &sa_kp.spki_der),
            sa_key_pem: encode_pem("PRIVATE KEY", &sa_kp.pkcs8_der),
        })
    }

    /// Generates a fresh ephemeral PKI bundle for `sandbox_ns` using default
    /// [`PkiOptions`].
    pub fn generate(
        sandbox_ns: &str,
        scratch_service_ip: Option<&str>,
        now_epoch_secs: u64,
    ) -> Result<Self, HarnessError> {
        Self::generate_with_options(
            Some(sandbox_ns),
            scratch_service_ip,
            now_epoch_secs,
            &PkiOptions::default(),
        )
    }

    /// Generates a fresh ephemeral PKI bundle suitable for a local loopback
    /// `kube-apiserver` instance (`127.0.0.1`, `::1`, `localhost`).
    pub fn generate_for_localhost(now_epoch_secs: u64) -> Result<Self, HarnessError> {
        Self::generate_with_options(None, None, now_epoch_secs, &PkiOptions::default())
    }

    /// Builds a Kubernetes `Secret` carrying `ca.crt`, `tls.crt`, `tls.key`,
    /// `sa.pub`, and `sa.key` with optional labels.
    #[must_use]
    pub fn build_tls_secret_with_labels(
        &self,
        sandbox_ns: &str,
        secret_name: &str,
        labels: Option<BTreeMap<String, String>>,
    ) -> Secret {
        let data = BTreeMap::from([
            (
                "ca.crt".into(),
                ByteString(self.ca_cert_pem.as_bytes().to_vec()),
            ),
            (
                "tls.crt".into(),
                ByteString(self.server_cert_pem.as_bytes().to_vec()),
            ),
            (
                "tls.key".into(),
                ByteString(self.server_key_pem.as_bytes().to_vec()),
            ),
            (
                "sa.pub".into(),
                ByteString(self.sa_pub_pem.as_bytes().to_vec()),
            ),
            (
                "sa.key".into(),
                ByteString(self.sa_key_pem.as_bytes().to_vec()),
            ),
        ]);
        Secret {
            metadata: ObjectMeta {
                name: Some(secret_name.into()),
                namespace: Some(sandbox_ns.into()),
                labels,
                ..Default::default()
            },
            data: Some(data),
            ..Default::default()
        }
    }

    /// Builds a TLS `Secret` with no domain-specific labels.
    #[must_use]
    pub fn build_tls_secret(&self, sandbox_ns: &str, secret_name: &str) -> Secret {
        self.build_tls_secret_with_labels(sandbox_ns, secret_name, None)
    }

    /// Renders a self-contained kubeconfig YAML authenticating as
    /// `O=system:masters` against `server_url` with explicit cluster and user
    /// names.
    #[must_use]
    pub fn render_kubeconfig_named(
        &self,
        server_url: &str,
        cluster_name: &str,
        user_name: &str,
    ) -> String {
        let ca_b64 = BASE64_STANDARD.encode(self.ca_cert_pem.as_bytes());
        let cert_b64 = BASE64_STANDARD.encode(self.client_cert_pem.as_bytes());
        let key_b64 = BASE64_STANDARD.encode(self.client_key_pem.as_bytes());
        format!(
            "apiVersion: v1
kind: Config
clusters:
- name: {cluster_name}
  cluster:
    server: {server_url}
    certificate-authority-data: {ca_b64}
users:
- name: {user_name}
  user:
    client-certificate-data: {cert_b64}
    client-key-data: {key_b64}
contexts:
- name: {cluster_name}
  context:
    cluster: {cluster_name}
    user: {user_name}
current-context: {cluster_name}
"
        )
    }

    /// Renders a self-contained kubeconfig YAML using default
    /// [`PkiOptions`] cluster and user names.
    #[must_use]
    pub fn render_kubeconfig(&self, server_url: &str) -> String {
        let defaults = PkiOptions::default();
        self.render_kubeconfig_named(server_url, &defaults.cluster_name, &defaults.user_name)
    }

    /// Builds a `Secret` holding `kubeconfig` with customizable cluster/user
    /// names and optional labels.
    #[must_use]
    pub fn build_kubeconfig_secret_with_options(
        &self,
        sandbox_ns: &str,
        secret_name: &str,
        server_url: &str,
        options: &PkiOptions,
    ) -> Secret {
        let yaml =
            self.render_kubeconfig_named(server_url, &options.cluster_name, &options.user_name);
        let labels = options
            .managed_by_label
            .as_ref()
            .map(|val| BTreeMap::from([("app.kubernetes.io/managed-by".into(), val.clone())]));
        Secret {
            metadata: ObjectMeta {
                name: Some(secret_name.into()),
                namespace: Some(sandbox_ns.into()),
                labels,
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "kubeconfig".into(),
                ByteString(yaml.into_bytes()),
            )])),
            ..Default::default()
        }
    }

    /// Builds a `Secret` holding `kubeconfig` using default [`PkiOptions`].
    #[must_use]
    pub fn build_kubeconfig_secret(
        &self,
        sandbox_ns: &str,
        secret_name: &str,
        server_url: &str,
    ) -> Secret {
        self.build_kubeconfig_secret_with_options(
            sandbox_ns,
            secret_name,
            server_url,
            &PkiOptions::default(),
        )
    }

    /// Builds a [`kube::Config`] configured with this bundle's CA and mTLS
    /// admin client identity pointing at `server_url`.
    pub fn scratch_kube_config(&self, server_url: &str) -> Result<kube::Config, HarnessError> {
        build_mtls_kube_config(
            server_url,
            vec![self.ca_cert_der.clone()],
            BASE64_STANDARD.encode(self.client_cert_pem.as_bytes()),
            SecretString::from(BASE64_STANDARD.encode(self.client_key_pem.as_bytes())),
        )
    }
}

fn build_mtls_kube_config(
    server_url: &str,
    ca_ders: Vec<Vec<u8>>,
    client_cert_b64: String,
    client_key_b64: SecretString,
) -> Result<kube::Config, HarnessError> {
    let uri: http::Uri = server_url
        .parse()
        .map_err(|err| HarnessError::Crypto(format!("invalid server_url `{server_url}`: {err}")))?;
    let mut config = kube::Config::new(uri);
    config.root_cert = Some(ca_ders);
    config.auth_info.client_certificate_data = Some(client_cert_b64);
    config.auth_info.client_key_data = Some(client_key_b64);
    Ok(config)
}

/// Reconstructs a [`kube::Config`] from a scratch kubeconfig YAML string.
pub fn kube_config_from_kubeconfig_yaml(yaml: &str) -> Result<kube::Config, HarnessError> {
    let kc = Kubeconfig::from_yaml(yaml)
        .map_err(|err| HarnessError::Crypto(format!("invalid scratch kubeconfig YAML: {err}")))?;
    let named_cluster = kc
        .clusters
        .first()
        .ok_or_else(|| HarnessError::Crypto("scratch kubeconfig missing clusters[0]".into()))?;
    let cluster = named_cluster
        .cluster
        .as_ref()
        .ok_or_else(|| HarnessError::Crypto("scratch kubeconfig missing cluster entry".into()))?;
    let server = cluster
        .server
        .as_deref()
        .ok_or_else(|| HarnessError::Crypto("scratch kubeconfig missing cluster.server".into()))?;
    let ca_b64 = cluster
        .certificate_authority_data
        .as_deref()
        .ok_or_else(|| {
            HarnessError::Crypto("scratch kubeconfig missing certificate-authority-data".into())
        })?;
    let ca_pem_bytes = BASE64_STANDARD.decode(ca_b64).map_err(|err| {
        HarnessError::Crypto(format!("invalid base64 certificate-authority-data: {err}"))
    })?;
    let ca_ders: Vec<Vec<u8>> = pem::parse_many(&ca_pem_bytes)
        .map_err(|err| HarnessError::Crypto(format!("invalid CA PEM bundle: {err}")))?
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(Pem::into_contents)
        .collect();
    if ca_ders.is_empty() {
        return Err(HarnessError::Crypto(
            "scratch kubeconfig CA bundle contains no CERTIFICATE entries".into(),
        ));
    }

    let named_user = kc
        .auth_infos
        .first()
        .ok_or_else(|| HarnessError::Crypto("scratch kubeconfig missing users[0]".into()))?;
    let auth_info = named_user
        .auth_info
        .as_ref()
        .ok_or_else(|| HarnessError::Crypto("scratch kubeconfig missing user entry".into()))?;
    let (Some(client_cert_b64), Some(client_key_b64)) = (
        auth_info.client_certificate_data.clone(),
        auth_info.client_key_data.clone(),
    ) else {
        return Err(HarnessError::Crypto(
            "scratch kubeconfig missing client-certificate-data or client-key-data".into(),
        ));
    };

    let client_cert_pem_bytes = BASE64_STANDARD.decode(&client_cert_b64).map_err(|err| {
        HarnessError::Crypto(format!("invalid base64 client-certificate-data: {err}"))
    })?;
    let has_client_cert = pem::parse_many(&client_cert_pem_bytes)
        .map_err(|err| HarnessError::Crypto(format!("invalid client certificate PEM: {err}")))?
        .into_iter()
        .any(|p| p.tag() == "CERTIFICATE" && !p.contents().is_empty());
    if !has_client_cert {
        return Err(HarnessError::Crypto(
            "scratch kubeconfig client-certificate-data contains no non-empty CERTIFICATE block"
                .into(),
        ));
    }

    let client_key_pem_bytes = BASE64_STANDARD
        .decode(client_key_b64.expose_secret())
        .map_err(|err| HarnessError::Crypto(format!("invalid base64 client-key-data: {err}")))?;
    let has_client_key = pem::parse_many(&client_key_pem_bytes)
        .map_err(|err| HarnessError::Crypto(format!("invalid client key PEM: {err}")))?
        .into_iter()
        .any(|p| {
            matches!(
                p.tag(),
                "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY"
            ) && !p.contents().is_empty()
        });
    if !has_client_key {
        return Err(HarnessError::Crypto(
            "scratch kubeconfig client-key-data contains no non-empty private key block".into(),
        ));
    }

    build_mtls_kube_config(server, ca_ders, client_cert_b64, client_key_b64)
}

struct GeneratedKey {
    pkcs8_der: Vec<u8>,
    spki_der: Vec<u8>,
    signer: EcdsaKeyPair,
}

impl GeneratedKey {
    fn generate(rng: &SystemRandom) -> Result<Self, HarnessError> {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
            .map_err(|err| HarnessError::Crypto(format!("ECDSA P-256 keygen failed: {err}")))?;
        let pkcs8_der = pkcs8.as_ref().to_vec();
        let signer = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der, rng)
            .map_err(|err| HarnessError::Crypto(format!("failed to load PKCS#8 key: {err}")))?;
        let alg = der_seq(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]);
        let pub_bits = der_bit_string(0, signer.public_key().as_ref());
        let spki_der = der_seq(&[alg, pub_bits]);
        Ok(Self {
            pkcs8_der,
            spki_der,
            signer,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_certificate(
    rng: &SystemRandom,
    issuer_signer: &EcdsaKeyPair,
    subject_spki_der: &[u8],
    issuer_name_der: &[u8],
    subject_name_der: &[u8],
    not_before_epoch: u64,
    not_after_epoch: u64,
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, HarnessError> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|err| HarnessError::Crypto(format!("serial RNG failed: {err}")))?;
    // Ensure positive non-zero serial number.
    serial[0] &= 0x7F;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }

    let version = der_explicit(0, &der_integer_unsigned(&[2])); // v3
    let sig_alg = der_seq(&[der_oid(OID_ECDSA_WITH_SHA256)]);
    let validity = der_seq(&[
        der_time_from_epoch(not_before_epoch),
        der_time_from_epoch(not_after_epoch),
    ]);
    let ext_seq = der_explicit(3, &der_seq(extensions));

    let tbs = der_seq(&[
        version,
        der_integer_unsigned(&serial),
        sig_alg.clone(),
        issuer_name_der.to_vec(),
        validity,
        subject_name_der.to_vec(),
        subject_spki_der.to_vec(),
        ext_seq,
    ]);
    let sig = issuer_signer
        .sign(rng, &tbs)
        .map_err(|err| HarnessError::Crypto(format!("certificate signing failed: {err}")))?;
    Ok(der_seq(&[tbs, sig_alg, der_bit_string(0, sig.as_ref())]))
}

fn encode_pem(tag: &str, contents: &[u8]) -> String {
    pem::encode(&Pem::new(tag, contents))
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let mut len_bytes = [0u8; 8];
        let mut n = len;
        let mut count = 0usize;
        while n > 0 {
            len_bytes[7 - count] = (n & 0xFF) as u8;
            n >>= 8;
            count += 1;
        }
        out.push(0x80 | u8::try_from(count).unwrap_or(0));
        out.extend_from_slice(&len_bytes[8 - count..]);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | tag_num, inner)
}

fn der_implicit(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | tag_num, body)
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}

fn der_integer_unsigned(raw: &[u8]) -> Vec<u8> {
    let first_nz = raw
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(raw.len().saturating_sub(1));
    let trimmed = &raw[first_nz..];
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    if arcs.len() >= 2 {
        encode_base128(arcs[0] * 40 + arcs[1], &mut body);
        for &arc in &arcs[2..] {
            encode_base128(arc, &mut body);
        }
    }
    der_tlv(0x06, &body)
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    for &b in &buf[i..buf.len() - 1] {
        out.push(b | 0x80);
    }
    out.push(buf[buf.len() - 1]);
}

fn der_name(rdns: &[(&[u64], &str)]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = rdns
        .iter()
        .map(|(oid, val)| der_set(&[der_seq(&[der_oid(oid), der_utf8_string(val)])]))
        .collect();
    der_seq(&items)
}

fn der_extension(oid: &[u64], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut fields = vec![der_oid(oid)];
    if critical {
        fields.push(der_bool(true));
    }
    fields.push(der_octet_string(value_der));
    der_seq(&fields)
}

fn der_subject_alt_name(dns_names: &[String], ip_addrs: &[IpAddr]) -> Vec<u8> {
    let mut entries = Vec::with_capacity(dns_names.len() + ip_addrs.len());
    for dns in dns_names {
        // dNSName [2] IMPLICIT IA5String
        entries.push(der_implicit(2, dns.as_bytes()));
    }
    for ip in ip_addrs {
        // iPAddress [7] IMPLICIT OCTET STRING
        match ip {
            IpAddr::V4(v4) => entries.push(der_implicit(7, &v4.octets())),
            IpAddr::V6(v6) => entries.push(der_implicit(7, &v6.octets())),
        }
    }
    der_seq(&entries)
}

fn der_time_from_epoch(epoch_secs: u64) -> Vec<u8> {
    let days = (epoch_secs / 86_400) as i64;
    let sod = epoch_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    if (1950..2050).contains(&year) {
        let s = format!(
            "{:02}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z",
            year % 100
        );
        der_tlv(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}Z");
        der_tlv(0x18, s.as_bytes()) // GeneralizedTime
    }
}

/// Howard Hinnant's civil-from-days algorithm converting days since
/// 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    fn parse_first_pem(pem_str: &str, expected_tag: &str) -> Vec<u8> {
        let parsed = pem::parse(pem_str).expect("valid pem");
        assert_eq!(parsed.tag(), expected_tag);
        parsed.into_contents()
    }

    // `ring` is the workspace TLS crypto provider cached offline.
    #[allow(deprecated)]
    async fn run_mtls_handshake(
        pki: &ScratchPki,
        client_ca_der: &[u8],
        server_name: ServerName<'static>,
    ) -> Result<(), String> {
        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(CertificateDer::from(pki.ca_cert_der.clone()))
            .map_err(|e| e.to_string())?;
        let client_verifier = WebPkiClientVerifier::builder(Arc::new(server_roots))
            .build()
            .map_err(|e| e.to_string())?;
        let server_cert =
            CertificateDer::from(parse_first_pem(&pki.server_cert_pem, "CERTIFICATE"));
        let server_key =
            PrivateKeyDer::try_from(parse_first_pem(&pki.server_key_pem, "PRIVATE KEY"))
                .map_err(|e| e.to_string())?;
        let server_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(vec![server_cert], server_key)
                .map_err(|e| e.to_string())?;

        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(client_ca_der.to_vec()))
            .map_err(|e| e.to_string())?;
        let client_cert =
            CertificateDer::from(parse_first_pem(&pki.client_cert_pem, "CERTIFICATE"));
        let client_key =
            PrivateKeyDer::try_from(parse_first_pem(&pki.client_key_pem, "PRIVATE KEY"))
                .map_err(|e| e.to_string())?;
        let client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(client_roots)
                .with_client_auth_cert(vec![client_cert], client_key)
                .map_err(|e| e.to_string())?;

        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let (server_io, client_io) = tokio::io::duplex(4096);

        let srv = tokio::spawn(async move {
            let mut tls = acceptor
                .accept(server_io)
                .await
                .map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            tls.write_all(&buf).await.map_err(|e| e.to_string())?;
            tls.shutdown().await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        });
        let cli = async move {
            let mut tls = connector
                .connect(server_name, client_io)
                .await
                .map_err(|e| e.to_string())?;
            tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            if &buf != b"ping" {
                return Err("echo mismatch".into());
            }
            let _ = tls.shutdown().await;
            Ok::<(), String>(())
        };
        let cli_res = cli.await;
        let srv_res = srv.await.map_err(|e| e.to_string()).and_then(|r| r);
        match (cli_res, srv_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(c), Err(s)) => Err(format!("client: {c}; server: {s}")),
            (Err(c), Ok(())) => Err(format!("client: {c}")),
            (Ok(()), Err(s)) => Err(format!("server: {s}")),
        }
    }

    #[test]
    fn generates_valid_pki_secrets_kubeconfig_roundtrip_and_san_checks() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs();
        let pki = ScratchPki::generate("assay-1", Some("10.96.42.17"), now).expect("pki");
        let _ = parse_first_pem(&pki.ca_cert_pem, "CERTIFICATE");
        let _ = parse_first_pem(&pki.server_cert_pem, "CERTIFICATE");
        let _ = parse_first_pem(&pki.server_key_pem, "PRIVATE KEY");
        let _ = parse_first_pem(&pki.client_cert_pem, "CERTIFICATE");
        let _ = parse_first_pem(&pki.client_key_pem, "PRIVATE KEY");

        let dbg = format!("{pki:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("PRIVATE KEY"));
        assert!(!dbg.contains(&pki.server_key_pem));
        assert!(!dbg.contains(&pki.client_key_pem));
        assert!(!dbg.contains(&pki.sa_key_pem));
        let _ = parse_first_pem(&pki.sa_pub_pem, "PUBLIC KEY");
        let _ = parse_first_pem(&pki.sa_key_pem, "PRIVATE KEY");

        let tls_secret = pki.build_tls_secret("assay-1", "scratch-tls");
        assert!(tls_secret.metadata.labels.is_none());
        let data = tls_secret.data.expect("tls data");
        for key in ["ca.crt", "tls.crt", "tls.key", "sa.pub", "sa.key"] {
            assert!(data.contains_key(key), "missing key `{key}` in TLS secret");
        }

        let kc_secret = pki.build_kubeconfig_secret(
            "assay-1",
            "scratch-kubeconfig",
            "https://10.96.42.17:6443",
        );
        let kc_bytes = kc_secret.data.expect("kc data")["kubeconfig"].0.clone();
        let kc_yaml = String::from_utf8(kc_bytes).expect("utf8");
        let recovered = kube_config_from_kubeconfig_yaml(&kc_yaml).expect("roundtrip config");
        assert_eq!(
            recovered.cluster_url.to_string(),
            "https://10.96.42.17:6443/"
        );
        assert_eq!(
            recovered.root_cert.as_deref(),
            Some(&[pki.ca_cert_der.clone()][..])
        );
        assert!(recovered.auth_info.client_certificate_data.is_some());
        assert!(recovered.auth_info.client_key_data.is_some());

        let direct = pki
            .scratch_kube_config("https://10.96.42.17:6443")
            .expect("direct config");
        assert_eq!(direct.root_cert, recovered.root_cert);

        // IPv6 SAN supported; invalid IP rejected.
        assert!(ScratchPki::generate("assay-v6", Some("fd00::1234"), now).is_ok());
        assert!(matches!(
            ScratchPki::generate("assay-bad", Some("not-an-ip"), now),
            Err(HarnessError::Crypto(_))
        ));

        // Localhost helper with custom options works cleanly.
        let local_pki = ScratchPki::generate_for_localhost(now).expect("localhost pki");
        let custom_opts = PkiOptions {
            managed_by_label: Some("custom-op".into()),
            extra_dns_sans: vec!["extra.local".into()],
            extra_ip_sans: vec![IpAddr::from([10, 0, 0, 5])],
            ..PkiOptions::default()
        };
        let custom_pki =
            ScratchPki::generate_with_options(None, None, now, &custom_opts).expect("custom");
        let labeled_secret = custom_pki.build_kubeconfig_secret_with_options(
            "ns",
            "kc",
            "https://127.0.0.1:6443",
            &custom_opts,
        );
        assert_eq!(
            labeled_secret
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("app.kubernetes.io/managed-by"))
                .map(String::as_str),
            Some("custom-op")
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let other_pki =
            ScratchPki::generate("assay-other", Some("10.96.42.17"), now).expect("other");

        // Assert RFC 5480 §3 ECDSA KeyUsage = digitalSignature only (no keyEncipherment).
        let server_der = parse_first_pem(&pki.server_cert_pem, "CERTIFICATE");
        let client_der = parse_first_pem(&pki.client_cert_pem, "CERTIFICATE");
        for cert_der in [&server_der, &client_der] {
            assert!(
                cert_der.windows(4).any(|w| w == [0x03, 0x02, 0x07, 0x80]),
                "ECDSA leaf cert must assert digitalSignature-only KeyUsage"
            );
            assert!(
                !cert_der.windows(4).any(|w| w == [0x03, 0x02, 0x05, 0xA0]),
                "ECDSA leaf cert must not assert keyEncipherment"
            );
        }

        rt.block_on(async {
            for host in [
                "scratch-apiserver.assay-1.svc",
                "kubernetes.default.svc",
                "kubernetes.default.svc.cluster.local",
            ] {
                let dns_name = ServerName::try_from(host.to_string()).expect("dns");
                run_mtls_handshake(&pki, &pki.ca_cert_der, dns_name)
                    .await
                    .unwrap_or_else(|e| panic!("DNS SAN {host} mTLS handshake failed: {e}"));
            }

            for ip_str in ["10.96.42.17", "10.96.0.1", "::1"] {
                let ip_name = ServerName::IpAddress(ip_str.parse::<IpAddr>().expect("ip").into());
                run_mtls_handshake(&pki, &pki.ca_cert_der, ip_name)
                    .await
                    .unwrap_or_else(|e| panic!("IP SAN {ip_str} mTLS handshake failed: {e}"));
            }

            let local_ip = ServerName::IpAddress("127.0.0.1".parse::<IpAddr>().expect("ip").into());
            run_mtls_handshake(&local_pki, &local_pki.ca_cert_der, local_ip)
                .await
                .expect("localhost mTLS handshake");

            let wrong_dns =
                ServerName::try_from("evil.example.com".to_string()).expect("wrong dns");
            assert!(
                run_mtls_handshake(&pki, &pki.ca_cert_der, wrong_dns)
                    .await
                    .is_err(),
                "mismatched hostname must fail verification"
            );

            let dns_name2 =
                ServerName::try_from("scratch-apiserver.assay-1.svc".to_string()).expect("dns2");
            assert!(
                run_mtls_handshake(&pki, &other_pki.ca_cert_der, dns_name2)
                    .await
                    .is_err(),
                "untrusted CA must fail verification"
            );
        });
    }

    #[test]
    fn generalized_time_and_invalid_kubeconfig_paths() {
        let far_future = der_time_from_epoch(2_700_000_000);
        assert_eq!(far_future[0], 0x18);
        assert!(kube_config_from_kubeconfig_yaml("not: [valid").is_err());
        assert!(kube_config_from_kubeconfig_yaml("clusters: []\nusers: []\n").is_err());

        let pki =
            ScratchPki::generate("assay-invalid", Some("10.96.42.17"), 1_797_700_000).expect("pki");
        let ca_b64 = BASE64_STANDARD.encode(pki.ca_cert_pem.as_bytes());
        let cert_b64 = BASE64_STANDARD.encode(pki.client_cert_pem.as_bytes());
        let key_b64 = BASE64_STANDARD.encode(pki.client_key_pem.as_bytes());
        let not_pem_b64 = BASE64_STANDARD.encode(b"not a pem block");
        for (bad_cert, bad_key) in [
            ("!!!not-base64!!!", key_b64.as_str()),
            (not_pem_b64.as_str(), key_b64.as_str()),
            (cert_b64.as_str(), "!!!not-base64!!!"),
            (cert_b64.as_str(), not_pem_b64.as_str()),
        ] {
            let yaml = format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: scratch\n  cluster:\n    server: https://10.96.42.17:6443\n    certificate-authority-data: {ca_b64}\nusers:\n- name: admin\n  user:\n    client-certificate-data: {bad_cert}\n    client-key-data: {bad_key}\n"
            );
            assert!(
                matches!(
                    kube_config_from_kubeconfig_yaml(&yaml),
                    Err(HarnessError::Crypto(_))
                ),
                "expected Crypto error for invalid client credentials"
            );
        }
    }
}
