//! How a TDX replica gets its cluster's root, and gives it on.
//!
//! The rule is **"same as me"**: a replica hands the root only to a TD whose
//! quote carries exactly its own MRTD and RTMR0–3, is not a debug TD, and has a
//! TCB status the image's baked policy allows. The one exception is firmware:
//! a peer whose `(MRTD, RTMR0)` pair is in the image's baked
//! `PEER_ALLOWED_FIRMWARE` and whose RTMR1–3 equal this replica's is admitted
//! too. There is no allowlist to extend at run time and no owner to ask, so the
//! only code that can ever hold the root is the code already holding it.
//!
//! Both sides attest. If the joiner did not check the giver, anyone could hand
//! it a root they chose, and then know every key it derives.
//!
//! 1. The joiner asks a peer for a single-use nonce (`POST /cluster/nonce`).
//! 2. It sends `POST /cluster/join` with a one-time X25519 key and a quote over
//!    `nonce ‖ SHA-256(JOIN_DOMAIN ‖ joiner_public ‖ replicas)`.
//! 3. The giver checks that quote against itself, seals the root to the joiner's
//!    key under a one-time key of its own, and returns the sealed root with its
//!    own quote over `nonce ‖ SHA-256(GIVE_DOMAIN ‖ joiner_public ‖
//!    giver_public ‖ seal_nonce ‖ sealed_root)`.
//! 4. The joiner checks that quote against itself the same way before it opens
//!    the root.
//!
//! Peer addresses come from the environment. They are not trusted: a wrong
//! address only fails a join.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
#[cfg(feature = "mock-attestation")]
use calimero_tee_attestation::verify_mock_attestation;
use calimero_tee_attestation::{verify_attestation, VerificationResult};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{Salt, HKDF_SHA256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::backend::{Measurements, Root, TdxBackend};
use crate::handlers::errors::ServiceError;
use crate::handlers::AppState;
use crate::measurement::is_debug_td;
use crate::peers::Peers;
use crate::policy::{firmware_listed, AttestationPolicy};

const JOIN_DOMAIN: &[u8] = b"mero-kms/cluster/join/v2";
const GIVE_DOMAIN: &[u8] = b"mero-kms/cluster/give/v1";
const ROOT_SEAL_DOMAIN: &[u8] = b"mero-kms/cluster/root-seal/v1";

/// How long a join nonce stays valid.
const JOIN_NONCE_TTL_SECS: u64 = 60;
const JOIN_NONCE_DOMAIN: &[u8] = b"mero-kms/cluster/join-nonce/v1";
const JOIN_NONCE_RANDOM: usize = 8;
const JOIN_NONCE_BODY: usize = JOIN_NONCE_RANDOM + 8;

/// Join nonces this replica issues, checked without keeping any state per
/// nonce issued.
///
/// ```text
/// nonce = random[8] ‖ expires_at as u64 big-endian ‖ tag[16]
/// tag   = HMAC-SHA256(key, JOIN_NONCE_DOMAIN ‖ random ‖ expires_at)[..16]
/// ```
///
/// `key` is generated at startup and never leaves the process. `/cluster/nonce`
/// is unauthenticated, so a table of outstanding nonces is one anyone can fill,
/// and a full one turned away the replicas that replace retired ones: with the
/// root held only in memory, that is how a cluster loses it. Only a nonce whose
/// join has verified is remembered, until it expires, so it works once.
pub(crate) struct JoinNonces {
    key: ring::hmac::Key,
    spent: Mutex<HashMap<[u8; 32], u64>>,
}

impl Default for JoinNonces {
    fn default() -> Self {
        Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &rand::random::<[u8; 32]>()),
            spent: Mutex::default(),
        }
    }
}

impl JoinNonces {
    fn issue(&self, now: u64) -> [u8; 32] {
        let mut nonce = [0u8; 32];
        nonce[..JOIN_NONCE_RANDOM].copy_from_slice(&rand::random::<[u8; JOIN_NONCE_RANDOM]>());
        nonce[JOIN_NONCE_RANDOM..JOIN_NONCE_BODY]
            .copy_from_slice(&(now + JOIN_NONCE_TTL_SECS).to_be_bytes());
        let tag = self.tag(&nonce[..JOIN_NONCE_BODY]);
        nonce[JOIN_NONCE_BODY..].copy_from_slice(&tag.as_ref()[..32 - JOIN_NONCE_BODY]);
        nonce
    }

    /// The expiry of `nonce`, if this replica issued it and it has not expired.
    fn open(&self, nonce: &[u8; 32], now: u64) -> Result<u64, ServiceError> {
        let tag = self.tag(&nonce[..JOIN_NONCE_BODY]);
        // Constant time: which byte differs must not show in the timing.
        let differs = tag.as_ref()[..32 - JOIN_NONCE_BODY]
            .iter()
            .zip(&nonce[JOIN_NONCE_BODY..])
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if differs != 0 {
            return Err(ServiceError::InvalidChallenge(
                "unknown join nonce".to_owned(),
            ));
        }
        let mut expiry = [0u8; 8];
        expiry.copy_from_slice(&nonce[JOIN_NONCE_RANDOM..JOIN_NONCE_BODY]);
        let expires_at = u64::from_be_bytes(expiry);
        if expires_at < now {
            return Err(ServiceError::InvalidChallenge(
                "join nonce expired".to_owned(),
            ));
        }
        Ok(expires_at)
    }

    /// Record `nonce` as used by a verified join, or refuse it if it already was.
    fn spend(&self, nonce: &[u8; 32], expires_at: u64, now: u64) -> Result<(), ServiceError> {
        let mut spent = self
            .spent
            .lock()
            .map_err(|_| ServiceError::KeyDerivationFailed("nonce lock poisoned".to_owned()))?;
        spent.retain(|_, expiry| *expiry >= now);
        if spent.insert(*nonce, expires_at).is_some() {
            return Err(ServiceError::InvalidChallenge(
                "join nonce already used".to_owned(),
            ));
        }
        Ok(())
    }

    fn tag(&self, body: &[u8]) -> ring::hmac::Tag {
        let mut ctx = ring::hmac::Context::with_key(&self.key);
        ctx.update(JOIN_NONCE_DOMAIN);
        ctx.update(body);
        ctx.sign()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinNonceResponse {
    pub nonce_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequest {
    pub nonce_b64: String,
    /// The joiner's one-time X25519 key.
    pub joiner_public_b64: String,
    /// The replica count the joiner was given.
    pub replicas: u64,
    /// The joiner's quote over `nonce ‖ join_binding(joiner_public, replicas)`.
    pub quote_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinResponse {
    /// The giver's quote over `nonce ‖ give_binding(...)`.
    pub quote_b64: String,
    /// The giver's one-time X25519 key.
    pub giver_public_b64: String,
    pub seal_nonce_b64: String,
    pub sealed_root_b64: String,
}

/// What the joiner's quote commits to after the nonce.
fn join_binding(joiner_public: &[u8; 32], replicas: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(JOIN_DOMAIN);
    hasher.update(joiner_public);
    hasher.update(replicas.to_be_bytes());
    hasher.finalize().into()
}

/// What the giver's quote commits to after the nonce: everything the joiner is
/// about to trust.
fn give_binding(
    joiner_public: &[u8; 32],
    giver_public: &[u8; 32],
    seal_nonce: &[u8; NONCE_LEN],
    sealed_root: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(GIVE_DOMAIN);
    hasher.update(joiner_public);
    hasher.update(giver_public);
    hasher.update(seal_nonce);
    hasher.update(sealed_root);
    hasher.finalize().into()
}

/// The AES-256-GCM key both sides derive from their X25519 exchange.
fn root_seal_key(
    secret: &[u8; 32],
    their_public: &[u8; 32],
    giver_public: &[u8; 32],
    joiner_public: &[u8; 32],
    join_nonce: &[u8; 32],
) -> Result<LessSafeKey, ServiceError> {
    let shared = Zeroizing::new(MontgomeryPoint(*their_public).mul_clamped(*secret).0);
    // A low-order point gives an all-zero secret anybody can compute.
    if shared.iter().all(|byte| *byte == 0) {
        return Err(ServiceError::InvalidAttestationRequest(
            "a cluster key is a low-order point".to_owned(),
        ));
    }
    let info: [&[u8]; 3] = [ROOT_SEAL_DOMAIN, giver_public, joiner_public];
    let prk = Salt::new(HKDF_SHA256, join_nonce).extract(shared.as_ref());
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .map_err(|_| ServiceError::KeyDerivationFailed("HKDF expansion failed".to_owned()))?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

fn seal_root(
    root: &Root,
    giver_secret: &[u8; 32],
    joiner_public: &[u8; 32],
    join_nonce: &[u8; 32],
    seal_nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, ServiceError> {
    let giver_public = MontgomeryPoint::mul_base_clamped(*giver_secret).0;
    let key = root_seal_key(
        giver_secret,
        joiner_public,
        &giver_public,
        joiner_public,
        join_nonce,
    )?;
    // Zeroizing: if sealing fails, the buffer still holds the plaintext root.
    let mut buffer = Zeroizing::new(root.as_bytes().to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(seal_nonce),
        Aad::from(ROOT_SEAL_DOMAIN),
        &mut *buffer,
    )
    .map_err(|_| ServiceError::KeyDerivationFailed("sealing the root failed".to_owned()))?;
    Ok(std::mem::take(&mut *buffer))
}

fn open_root(
    joiner_secret: &[u8; 32],
    giver_public: &[u8; 32],
    join_nonce: &[u8; 32],
    seal_nonce: [u8; NONCE_LEN],
    sealed_root: &[u8],
) -> Result<Root, ServiceError> {
    let joiner_public = MontgomeryPoint::mul_base_clamped(*joiner_secret).0;
    let key = root_seal_key(
        joiner_secret,
        giver_public,
        giver_public,
        &joiner_public,
        join_nonce,
    )?;
    let mut buffer = Zeroizing::new(sealed_root.to_vec());
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(seal_nonce),
            Aad::from(ROOT_SEAL_DOMAIN),
            buffer.as_mut(),
        )
        .map_err(|_| {
            ServiceError::KeyDerivationFailed("the sealed root does not open".to_owned())
        })?;
    Root::from_bytes(plain)
}

/// A peer on other firmware: its `(MRTD, RTMR0)` is in `PEER_ALLOWED_FIRMWARE`
/// and its RTMR1-3 equal this replica's.
fn is_listed_firmware_peer(
    theirs: &Measurements,
    own: &Measurements,
    policy: &AttestationPolicy,
) -> bool {
    theirs.rtmr1 == own.rtmr1
        && theirs.rtmr2 == own.rtmr2
        && theirs.rtmr3 == own.rtmr3
        && firmware_listed(&policy.peer_firmware, &theirs.mrtd, &theirs.rtmr0)
}

/// The "same as me" rule, over a quote that already passed cryptographic
/// verification and its report-data binding.
fn check_peer(
    verification: &VerificationResult,
    own: &Measurements,
    policy: &AttestationPolicy,
) -> Result<(), ServiceError> {
    if !verification.is_valid() {
        return Err(ServiceError::AttestationVerificationFailed(format!(
            "peer quote failed verification (signature {}, nonce {}, binding {})",
            verification.quote_verified,
            verification.nonce_verified,
            verification.application_hash_verified
        )));
    }
    let body = &verification.quote.body;
    if is_debug_td(&body.tdattributes) {
        return Err(ServiceError::AttestationVerificationFailed(
            "peer is a debug TD".to_owned(),
        ));
    }
    let status = verification.tcb_status.as_deref().ok_or_else(|| {
        ServiceError::TcbStatusRejected("peer quote has no TCB status".to_owned())
    })?;
    crate::policy::check_tcb_not_revoked(status).map_err(ServiceError::TcbStatusRejected)?;
    if !policy
        .allowed_tcb_statuses
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(status))
    {
        return Err(ServiceError::TcbStatusRejected(format!(
            "peer TCB status '{status}' is not in this image's policy"
        )));
    }
    crate::policy::check_tcb_evaluation_data(verification.tcb_evaluation_data_number)
        .map_err(ServiceError::TcbStatusRejected)?;
    let theirs = Measurements::of(body);
    if &theirs != own && !is_listed_firmware_peer(&theirs, own, policy) {
        return Err(ServiceError::MeasurementPolicyRejected(format!(
            "peer measurements differ from this replica's: {theirs:?}"
        )));
    }
    Ok(())
}

/// The count comes from unmeasured metadata: a joiner with a smaller one would
/// take fewer replicas for a majority, or, with 1, never ask the others.
fn check_replicas(theirs: u64, own: u64) -> Result<(), ServiceError> {
    if theirs == own {
        return Ok(());
    }
    Err(ServiceError::InvalidAttestationRequest(format!(
        "this cluster has {own} replicas, the joiner was given a count of {theirs}"
    )))
}

/// Verify `quote` against `nonce ‖ binding` and apply the "same as me" rule.
async fn verify_peer(
    tdx: &TdxBackend,
    policy: &AttestationPolicy,
    quote: &[u8],
    nonce: &[u8; 32],
    binding: &[u8; 32],
) -> Result<(), ServiceError> {
    let verification = if tdx.is_mock() {
        #[cfg(feature = "mock-attestation")]
        {
            let mut result = verify_mock_attestation(quote, nonce, binding)
                .map_err(|e| ServiceError::AttestationVerificationFailed(e.to_string()))?;
            // A mock quote has no TCB; accept it as the policy's first status so
            // the rest of the rule still runs.
            result.tcb_status = policy.allowed_tcb_statuses.first().cloned();
            result.tcb_evaluation_data_number =
                Some(calimero_tee_attestation::DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER);
            result
        }
        #[cfg(not(feature = "mock-attestation"))]
        unreachable!("is_mock() is false without the mock-attestation feature")
    } else {
        verify_attestation(quote, nonce, binding)
            .await
            .map_err(|e| ServiceError::AttestationVerificationFailed(e.to_string()))?
    };
    check_peer(&verification, tdx.own(), policy)
}

/// `POST /cluster/nonce`
pub(crate) async fn join_nonce_handler(
    State(state): State<AppState>,
) -> Result<Json<JoinNonceResponse>, ServiceError> {
    state.backend.with_root(|_| Ok(()))?;
    let nonce = state.join_nonces.issue(now()?);
    Ok(Json(JoinNonceResponse {
        nonce_b64: BASE64.encode(nonce),
    }))
}

/// `POST /cluster/join`
pub(crate) async fn join_handler(
    State(state): State<AppState>,
    Json(request): Json<JoinRequest>,
) -> Result<Json<JoinResponse>, ServiceError> {
    let tdx = &state.backend;
    let nonce = decode_32("nonceB64", &request.nonce_b64)?;
    let nonce_expires_at = state.join_nonces.open(&nonce, now()?)?;
    let joiner_public = decode_32("joinerPublicB64", &request.joiner_public_b64)?;
    let quote = BASE64
        .decode(&request.quote_b64)
        .map_err(|e| ServiceError::InvalidBase64(e.to_string()))?;

    verify_peer(
        tdx,
        &state.config.attestation_policy,
        &quote,
        &nonce,
        &join_binding(&joiner_public, request.replicas),
    )
    .await
    .and_then(|()| check_replicas(request.replicas, state.counters.replicas()))
    .inspect_err(|e| {
        warn!("Refused a cluster join: {e}");
        tdx.record_join_refusal(e.to_string());
    })?;
    // After verification, so only a join that verified is remembered, and
    // before the root is sealed, so a nonce gives the root at most once.
    state.join_nonces.spend(&nonce, nonce_expires_at, now()?)?;

    let giver_secret = Zeroizing::new(rand::random::<[u8; 32]>());
    let giver_public = MontgomeryPoint::mul_base_clamped(*giver_secret).0;
    let seal_nonce: [u8; NONCE_LEN] = rand::random();
    let sealed_root =
        tdx.with_root(|root| seal_root(root, &giver_secret, &joiner_public, &nonce, seal_nonce))?;

    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&nonce);
    report_data[32..].copy_from_slice(&give_binding(
        &joiner_public,
        &giver_public,
        &seal_nonce,
        &sealed_root,
    ));
    let own_quote = tdx.quote(report_data).await?;
    info!("Gave the cluster root to a replica with this replica's measurements");
    Ok(Json(JoinResponse {
        quote_b64: BASE64.encode(own_quote.quote_bytes),
        giver_public_b64: BASE64.encode(giver_public),
        seal_nonce_b64: BASE64.encode(seal_nonce),
        sealed_root_b64: BASE64.encode(sealed_root),
    }))
}

/// Get the root from one peer. `peer` is a base URL such as `http://10.0.0.5:8080`.
async fn join_from(
    client: &reqwest::Client,
    tdx: &TdxBackend,
    policy: &AttestationPolicy,
    peer: &str,
    replicas: u64,
) -> Result<Root, ServiceError> {
    let peer = peer.trim_end_matches('/');
    let fail =
        |e: reqwest::Error| ServiceError::AttestationVerificationFailed(format!("{peer}: {e}"));

    let nonce: JoinNonceResponse = client
        .post(format!("{peer}/cluster/nonce"))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(fail)?
        .json()
        .await
        .map_err(fail)?;
    let nonce = decode_32("nonceB64", &nonce.nonce_b64)?;

    let joiner_secret = Zeroizing::new(rand::random::<[u8; 32]>());
    let joiner_public = MontgomeryPoint::mul_base_clamped(*joiner_secret).0;
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&nonce);
    report_data[32..].copy_from_slice(&join_binding(&joiner_public, replicas));
    let quote = tdx.quote(report_data).await?;

    let response: JoinResponse = client
        .post(format!("{peer}/cluster/join"))
        .json(&JoinRequest {
            nonce_b64: BASE64.encode(nonce),
            joiner_public_b64: BASE64.encode(joiner_public),
            replicas,
            quote_b64: BASE64.encode(&quote.quote_bytes),
        })
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(fail)?
        .json()
        .await
        .map_err(fail)?;

    let giver_public = decode_32("giverPublicB64", &response.giver_public_b64)?;
    let seal_nonce: [u8; NONCE_LEN] = BASE64
        .decode(&response.seal_nonce_b64)
        .map_err(|e| ServiceError::InvalidBase64(e.to_string()))?
        .try_into()
        .map_err(|_| {
            ServiceError::InvalidAttestationRequest("sealNonceB64 is 12 bytes".to_owned())
        })?;
    let sealed_root = BASE64
        .decode(&response.sealed_root_b64)
        .map_err(|e| ServiceError::InvalidBase64(e.to_string()))?;
    let giver_quote = BASE64
        .decode(&response.quote_b64)
        .map_err(|e| ServiceError::InvalidBase64(e.to_string()))?;

    verify_peer(
        tdx,
        policy,
        &giver_quote,
        &nonce,
        &give_binding(&joiner_public, &giver_public, &seal_nonce, &sealed_root),
    )
    .await?;
    open_root(
        &joiner_secret,
        &giver_public,
        &nonce,
        seal_nonce,
        &sealed_root,
    )
}

/// Try every peer until one hands over the root, then keep it. Runs until it
/// succeeds: until then this replica answers `/get-key` with 503.
pub(crate) async fn join_until_ready(
    tdx: Arc<TdxBackend>,
    policy: AttestationPolicy,
    peers: Peers,
    replicas: u64,
    retry: Duration,
) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("a default reqwest client always builds");
    loop {
        for peer in peers.addresses().await {
            match join_from(&client, &tdx, &policy, &peer, replicas).await {
                Ok(root) => match tdx.set_root(root) {
                    Ok(()) => {
                        info!(%peer, "Joined the cluster");
                        return;
                    }
                    Err(e) => {
                        warn!(%peer, "Could not install the root: {e}");
                        return;
                    }
                },
                Err(e) => {
                    warn!(%peer, "Cluster join failed: {e}");
                    tdx.record_join_error(format!("{peer}: {e}"));
                }
            }
        }
        tokio::time::sleep(retry).await;
    }
}

fn now() -> Result<u64, ServiceError> {
    crate::util::unix_now_secs().map_err(|e| ServiceError::InvalidChallenge(e.to_string()))
}

fn decode_32(field: &str, value: &str) -> Result<[u8; 32], ServiceError> {
    crate::handlers::decode_fixed_b64_32(field, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{test_tdx_backend, KEY_LEN};
    use crate::test_util::zero_quote;
    use calimero_tee_attestation::DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER;

    const JOIN_NONCE: [u8; 32] = [0x11; 32];

    fn policy() -> AttestationPolicy {
        AttestationPolicy {
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            ..AttestationPolicy::default()
        }
    }

    /// A verified quote from a production (non-debug) TD with `own`'s registers.
    fn verified(own: &Measurements) -> VerificationResult {
        let mut quote = zero_quote(&[0; 64]);
        quote.body.mrtd.clone_from(&own.mrtd);
        quote.body.rtmr0.clone_from(&own.rtmr0);
        quote.body.rtmr1.clone_from(&own.rtmr1);
        quote.body.rtmr2.clone_from(&own.rtmr2);
        quote.body.rtmr3.clone_from(&own.rtmr3);
        quote.body.tdattributes = "0000001000000000".to_owned();
        VerificationResult {
            quote_verified: true,
            nonce_verified: true,
            application_hash_verified: true,
            tcb_status: Some("UpToDate".to_owned()),
            advisory_ids: Vec::new(),
            tcb_evaluation_data_number: Some(DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER),
            quote,
        }
    }

    fn own() -> Measurements {
        test_tdx_backend(None).own().clone()
    }

    #[test]
    fn a_peer_with_the_same_measurements_passes() {
        check_peer(&verified(&own()), &own(), &policy()).unwrap();
    }

    #[test]
    fn a_peer_with_any_other_register_is_refused() {
        for register in 0..5 {
            let mut result = verified(&own());
            let body = &mut result.quote.body;
            let field = match register {
                0 => &mut body.mrtd,
                1 => &mut body.rtmr0,
                2 => &mut body.rtmr1,
                3 => &mut body.rtmr2,
                _ => &mut body.rtmr3,
            };
            *field = "1".repeat(96);
            assert!(
                matches!(
                    check_peer(&result, &own(), &policy()),
                    Err(ServiceError::MeasurementPolicyRejected(_))
                ),
                "register {register} differs but the peer passed"
            );
        }
    }

    fn pair(mrtd: &str, rtmr0: &str) -> crate::measurement::FirmwarePair {
        (
            crate::measurement::HexMeasurement::parse(mrtd).unwrap(),
            crate::measurement::HexMeasurement::parse(rtmr0).unwrap(),
        )
    }

    /// A peer measuring `mrtd`/`rtmr0` and otherwise this replica's registers.
    fn peer_on_firmware(mrtd: &str, rtmr0: &str) -> VerificationResult {
        let mut result = verified(&own());
        result.quote.body.mrtd = mrtd.to_owned();
        result.quote.body.rtmr0 = rtmr0.to_owned();
        result
    }

    fn policy_listing(pairs: &[(&str, &str)]) -> AttestationPolicy {
        AttestationPolicy {
            peer_firmware: pairs.iter().map(|(m, r)| pair(m, r)).collect(),
            ..policy()
        }
    }

    #[test]
    fn a_peer_on_listed_other_firmware_with_equal_rtmr1_to_3_passes() {
        let (m, r) = ("1".repeat(96), "2".repeat(96));
        let policy = policy_listing(&[(&m, &r)]);
        check_peer(
            &peer_on_firmware(&m, &r.to_ascii_uppercase()),
            &own(),
            &policy,
        )
        .unwrap();
        // The own pair needs no listing.
        check_peer(&verified(&own()), &own(), &policy).unwrap();
    }

    #[test]
    fn a_peer_on_listed_firmware_with_another_rtmr1_to_3_is_refused() {
        let (m, r) = ("1".repeat(96), "2".repeat(96));
        let policy = policy_listing(&[(&m, &r)]);
        for register in 0..3 {
            let mut result = peer_on_firmware(&m, &r);
            let body = &mut result.quote.body;
            *[&mut body.rtmr1, &mut body.rtmr2, &mut body.rtmr3][register] = "3".repeat(96);
            assert!(
                matches!(
                    check_peer(&result, &own(), &policy),
                    Err(ServiceError::MeasurementPolicyRejected(_))
                ),
                "RTMR{} differs but the peer passed",
                register + 1
            );
        }
    }

    #[test]
    fn a_peer_on_unlisted_firmware_is_refused() {
        let (m, r) = ("1".repeat(96), "2".repeat(96));
        let policy = policy_listing(&[("4".repeat(96).as_str(), "5".repeat(96).as_str())]);
        assert!(matches!(
            check_peer(&peer_on_firmware(&m, &r), &own(), &policy),
            Err(ServiceError::MeasurementPolicyRejected(_))
        ));
    }

    #[test]
    fn a_peer_mixing_the_mrtd_and_rtmr0_of_two_listed_pairs_is_refused() {
        let [a, b, c, d] = ["1", "2", "3", "4"].map(|v| v.repeat(96));
        let policy = policy_listing(&[(&a, &b), (&c, &d)]);
        assert!(matches!(
            check_peer(&peer_on_firmware(&a, &d), &own(), &policy),
            Err(ServiceError::MeasurementPolicyRejected(_))
        ));
    }

    #[test]
    fn a_debug_peer_is_refused_even_with_equal_measurements() {
        let mut result = verified(&own());
        result.quote.body.tdattributes = "0100001000000000".to_owned();
        assert!(check_peer(&result, &own(), &policy()).is_err());
    }

    #[test]
    fn an_out_of_date_tcb_is_refused_unless_the_policy_allows_it() {
        let mut result = verified(&own());
        result.tcb_status = Some("OutOfDate".to_owned());
        assert!(matches!(
            check_peer(&result, &own(), &policy()),
            Err(ServiceError::TcbStatusRejected(_))
        ));
        let mut recovery = policy();
        recovery.allowed_tcb_statuses.push("outofdate".to_owned());
        check_peer(&result, &own(), &recovery).unwrap();
        result.tcb_status = Some("Revoked".to_owned());
        assert!(matches!(
            check_peer(&result, &own(), &policy()),
            Err(ServiceError::TcbStatusRejected(_))
        ));
    }

    #[test]
    fn a_revoked_peer_is_refused_even_when_the_policy_names_it() {
        let mut result = verified(&own());
        result.tcb_status = Some("Revoked".to_owned());
        let mut named = policy();
        named.allowed_tcb_statuses.push("revoked".to_owned());
        assert!(matches!(
            check_peer(&result, &own(), &named),
            Err(ServiceError::TcbStatusRejected(_))
        ));
    }

    #[test]
    fn a_peer_judged_on_collateral_below_the_floor_is_refused() {
        let mut result = verified(&own());
        result.tcb_evaluation_data_number = Some(DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER - 1);
        assert!(matches!(
            check_peer(&result, &own(), &policy()),
            Err(ServiceError::TcbStatusRejected(_))
        ));
        result.tcb_evaluation_data_number = None;
        assert!(check_peer(&result, &own(), &policy()).is_err());
    }

    #[test]
    fn a_quote_that_failed_verification_is_refused() {
        let mut result = verified(&own());
        result.application_hash_verified = false;
        assert!(check_peer(&result, &own(), &policy()).is_err());
    }

    #[test]
    fn the_root_round_trips_between_the_two_one_time_keys() {
        let root = Root::from_bytes(&[0x42; KEY_LEN]).unwrap();
        let giver_secret = [0x22; 32];
        let joiner_secret = [0x33; 32];
        let giver_public = MontgomeryPoint::mul_base_clamped(giver_secret).0;
        let joiner_public = MontgomeryPoint::mul_base_clamped(joiner_secret).0;
        let seal_nonce = [0x44; NONCE_LEN];
        let sealed = seal_root(
            &root,
            &giver_secret,
            &joiner_public,
            &JOIN_NONCE,
            seal_nonce,
        )
        .unwrap();
        assert_ne!(&sealed[..KEY_LEN], root.as_bytes());
        let opened = open_root(
            &joiner_secret,
            &giver_public,
            &JOIN_NONCE,
            seal_nonce,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened.as_bytes(), root.as_bytes());
    }

    #[test]
    fn a_sealed_root_opens_only_for_its_joiner_and_nonce() {
        let root = Root::from_bytes(&[0x42; KEY_LEN]).unwrap();
        let giver_secret = [0x22; 32];
        let joiner_public = MontgomeryPoint::mul_base_clamped([0x33; 32]).0;
        let giver_public = MontgomeryPoint::mul_base_clamped(giver_secret).0;
        let seal_nonce = [0x44; NONCE_LEN];
        let sealed = seal_root(
            &root,
            &giver_secret,
            &joiner_public,
            &JOIN_NONCE,
            seal_nonce,
        )
        .unwrap();
        assert!(open_root(&[0x55; 32], &giver_public, &JOIN_NONCE, seal_nonce, &sealed).is_err());
        assert!(open_root(&[0x33; 32], &giver_public, &[0x12; 32], seal_nonce, &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(open_root(
            &[0x33; 32],
            &giver_public,
            &JOIN_NONCE,
            seal_nonce,
            &tampered
        )
        .is_err());
    }

    #[test]
    fn a_low_order_joiner_key_is_refused() {
        let root = Root::from_bytes(&[0x42; KEY_LEN]).unwrap();
        assert!(seal_root(&root, &[0x22; 32], &[0; 32], &JOIN_NONCE, [0; NONCE_LEN]).is_err());
    }

    #[test]
    fn the_give_binding_covers_everything_the_joiner_trusts() {
        let base = give_binding(&[1; 32], &[2; 32], &[3; NONCE_LEN], &[4; 48]);
        assert_ne!(
            base,
            give_binding(&[9; 32], &[2; 32], &[3; NONCE_LEN], &[4; 48])
        );
        assert_ne!(
            base,
            give_binding(&[1; 32], &[9; 32], &[3; NONCE_LEN], &[4; 48])
        );
        assert_ne!(
            base,
            give_binding(&[1; 32], &[2; 32], &[9; NONCE_LEN], &[4; 48])
        );
        assert_ne!(
            base,
            give_binding(&[1; 32], &[2; 32], &[3; NONCE_LEN], &[9; 48])
        );
        assert_ne!(join_binding(&[1; 32], 3), join_binding(&[2; 32], 3));
        assert_ne!(join_binding(&[1; 32], 3), join_binding(&[1; 32], 1));
    }

    #[test]
    fn a_join_nonce_is_spent_once_and_only_by_a_verified_join() {
        let nonces = JoinNonces::default();
        let nonce = nonces.issue(1_000);
        let expires_at = nonces.open(&nonce, 1_000).unwrap();
        // Opening spends nothing: a join that then fails to verify leaves the
        // nonce usable, and leaves nothing behind.
        assert_eq!(nonces.open(&nonce, 1_001).unwrap(), expires_at);
        nonces.spend(&nonce, expires_at, 1_001).unwrap();
        assert!(nonces.spend(&nonce, expires_at, 1_002).is_err());
    }

    #[test]
    fn a_join_nonce_this_replica_did_not_issue_is_refused() {
        let nonces = JoinNonces::default();
        assert!(nonces.open(&[0; 32], 1_000).is_err());
        let mut nonce = nonces.issue(1_000);
        nonce[JOIN_NONCE_RANDOM] ^= 1;
        assert!(nonces.open(&nonce, 1_000).is_err(), "stretched expiry");
        assert!(
            JoinNonces::default()
                .open(&nonces.issue(1_000), 1_000)
                .is_err(),
            "another replica's nonce"
        );
    }

    #[test]
    fn an_expired_join_nonce_is_refused() {
        let nonces = JoinNonces::default();
        let nonce = nonces.issue(1_000);
        assert!(nonces.open(&nonce, 1_000 + JOIN_NONCE_TTL_SECS).is_ok());
        assert!(nonces.open(&nonce, 1_001 + JOIN_NONCE_TTL_SECS).is_err());
    }

    /// Issuing keeps no state, so nothing a caller does to `/cluster/nonce`
    /// can turn away a joiner.
    #[test]
    fn issuing_join_nonces_holds_nothing() {
        let nonces = JoinNonces::default();
        for _ in 0..10_000 {
            let _ = nonces.issue(1_000);
        }
        assert!(nonces.spent.lock().unwrap().is_empty());
        let nonce = nonces.issue(1_000);
        assert!(nonces.open(&nonce, 1_000).is_ok());
    }

    /// Two replicas over real HTTP: the joiner runs the whole protocol against
    /// the giver and must end up deriving the giver's keys.
    #[cfg(feature = "mock-attestation")]
    mod over_http {
        use std::net::SocketAddr;

        use super::*;
        use crate::backend::test_tdx_backend_with_rtmr3;
        use crate::counters::Counters;
        use crate::handlers::create_router_with;
        use crate::Config;

        fn config() -> Config {
            Config {
                accept_mock_attestation: true,
                attestation_policy: policy(),
                ..Config::default()
            }
        }

        async fn serve(tdx: Arc<TdxBackend>) -> SocketAddr {
            serve_one_of(1, tdx).await
        }

        async fn serve_one_of(replicas: usize, tdx: Arc<TdxBackend>) -> SocketAddr {
            let counters = Arc::new(Counters::new(replicas, Peers::default()));
            let app = create_router_with(config(), tdx, counters);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(tokio::spawn(
                async move { axum::serve(listener, app).await },
            ));
            addr
        }

        #[tokio::test]
        async fn a_replica_with_the_same_measurements_joins_and_derives_the_same_keys() {
            let giver = Arc::new(test_tdx_backend(Some(Root::generate())));
            let addr = serve(Arc::clone(&giver)).await;
            let joiner = Arc::new(test_tdx_backend(None));

            tokio::time::timeout(
                Duration::from_secs(20),
                join_until_ready(
                    Arc::clone(&joiner),
                    policy(),
                    Peers::new(vec![format!("http://{addr}")]),
                    1,
                    Duration::from_millis(100),
                ),
            )
            .await
            .expect("the joiner got the root");

            let path = "merod/storage/locked-read-only/12D3KooWPeer";
            let giver_key = giver.derive_key_hex(path).unwrap();
            let joiner_key = joiner.derive_key_hex(path).unwrap();
            assert_eq!(*giver_key, *joiner_key);
        }

        #[tokio::test]
        async fn a_replica_of_a_different_image_is_refused() {
            // The giver believes it runs another image, so the joiner's quote
            // does not match it.
            let giver = Arc::new(test_tdx_backend_with_rtmr3(
                Some(Root::generate()),
                &"1".repeat(96),
            ));
            let addr = serve(giver).await;
            let joiner = test_tdx_backend(None);
            let client = reqwest::Client::new();
            let refused =
                join_from(&client, &joiner, &policy(), &format!("http://{addr}"), 1).await;
            assert!(refused.is_err());
            assert!(!joiner.has_root());
            let health: serde_json::Value = client
                .get(format!("http://{addr}/health"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let refusal = health["lastJoinRefusal"]
                .as_str()
                .expect("the giver says why");
            assert!(refusal.contains("measurements differ"), "{refusal}");
        }

        #[tokio::test]
        async fn a_replica_given_another_count_is_refused() {
            let addr = serve_one_of(3, Arc::new(test_tdx_backend(Some(Root::generate())))).await;
            let client = reqwest::Client::new();
            for count in [1, 2, 5] {
                let joiner = test_tdx_backend(None);
                let peer = format!("http://{addr}");
                assert!(join_from(&client, &joiner, &policy(), &peer, count)
                    .await
                    .is_err());
            }
            let health = client.get(format!("http://{addr}/health")).send().await;
            let health = health.unwrap().text().await.unwrap();
            assert!(
                health.contains("3 replicas, the joiner was given a count of 5"),
                "{health}"
            );
            let joiner = test_tdx_backend(None);
            join_from(&client, &joiner, &policy(), &format!("http://{addr}"), 3)
                .await
                .unwrap();
        }

        /// The quote covers the count, so the network cannot correct a wrong one.
        #[tokio::test]
        async fn a_count_the_quote_does_not_cover_is_refused() {
            let addr = serve_one_of(3, Arc::new(test_tdx_backend(Some(Root::generate())))).await;
            let client = reqwest::Client::new();
            let nonce = client.post(format!("http://{addr}/cluster/nonce")).send();
            let nonce: JoinNonceResponse = nonce.await.unwrap().json().await.unwrap();
            let joiner_public = MontgomeryPoint::mul_base_clamped([0x33; 32]).0;
            for (quoted, passes) in [(1, false), (3, true)] {
                let mut report_data = [0u8; 64];
                report_data[..32].copy_from_slice(&decode_32("n", &nonce.nonce_b64).unwrap());
                report_data[32..].copy_from_slice(&join_binding(&joiner_public, quoted));
                let quote = test_tdx_backend(None).quote(report_data).await.unwrap();
                let request = JoinRequest {
                    nonce_b64: nonce.nonce_b64.clone(),
                    joiner_public_b64: BASE64.encode(joiner_public),
                    replicas: 3,
                    quote_b64: BASE64.encode(&quote.quote_bytes),
                };
                let join = client.post(format!("http://{addr}/cluster/join"));
                let join = join.json(&request).send().await.unwrap();
                assert_eq!(join.status().is_success(), passes, "quoted {quoted}");
            }
        }

        /// `/attest` is unauthenticated and signs with this replica's own
        /// measurements, so a quote it returns must never pass as a joiner's:
        /// otherwise anyone who can reach the port is handed the root.
        #[tokio::test]
        async fn a_quote_from_attest_is_not_a_join_quote() {
            let addr = serve(Arc::new(test_tdx_backend(Some(Root::generate())))).await;
            let client = reqwest::Client::new();
            let post = |path: &str, body: serde_json::Value| {
                client
                    .post(format!("http://{addr}{path}"))
                    .json(&body)
                    .send()
            };

            let nonce: JoinNonceResponse = post("/cluster/nonce", serde_json::json!({}))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let joiner_public = MontgomeryPoint::mul_base_clamped([0x33; 32]).0;
            let attest: serde_json::Value = post(
                "/attest",
                serde_json::json!({
                    "nonceB64": nonce.nonce_b64,
                    "bindingB64": BASE64.encode(join_binding(&joiner_public, 1)),
                }),
            )
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
            let quote_b64 = attest["quoteB64"].as_str().expect("a quote").to_owned();

            let join = post(
                "/cluster/join",
                serde_json::to_value(JoinRequest {
                    nonce_b64: nonce.nonce_b64,
                    joiner_public_b64: BASE64.encode(joiner_public),
                    replicas: 1,
                    quote_b64,
                })
                .unwrap(),
            )
            .await
            .unwrap();
            assert!(!join.status().is_success(), "{:?}", join.text().await);
        }

        #[tokio::test]
        async fn a_replica_without_a_root_gives_nothing() {
            let addr = serve(Arc::new(test_tdx_backend(None))).await;
            let joiner = test_tdx_backend(None);
            let client = reqwest::Client::new();
            assert!(
                join_from(&client, &joiner, &policy(), &format!("http://{addr}"), 1)
                    .await
                    .is_err()
            );
        }
    }
}
