//! `/get-key` endpoint: verifies node attestation/signature and derives key.

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
#[cfg(feature = "mock-attestation")]
use calimero_tee_attestation::{is_mock_quote, verify_mock_attestation};
use calimero_tee_attestation::{verify_attestation, VerificationResult};
use libp2p_identity::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::counters::session_key_info;
use crate::policy::{AttestationPolicy, Role};
use crate::sealed;
use crate::stateless_challenge;
use crate::util::unix_now_secs;
use crate::Config;

use super::challenge::validate_peer_id_shape;
use super::errors::ServiceError;
use super::AppState;

/// Request body for the get-key endpoint.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetKeyRequest {
    /// The challenge token previously obtained from `/challenge`.
    pub challenge_id: String,
    /// Base64-encoded raw TDX quote bytes with the challenge nonce in report_data.
    pub quote_b64: String,
    /// Base58-encoded libp2p peer ID of the requesting merod node.
    pub peer_id: String,
    /// Base64-encoded protobuf-serialized libp2p public key corresponding to `peer_id`.
    pub peer_public_key_b64: String,
    /// Base64-encoded signature over the canonical challenge+quote+peer payload.
    pub signature_b64: String,
    /// Base64 one-time X25519 key to seal the released key to. The quote's
    /// report data commits to it, and so does the signature.
    #[serde(default)]
    pub seal_to_b64: Option<String>,
    /// The node id (merod's `--node-id`) whose rollback counter to release with
    /// the key (`counters`). The quote and the signature both commit to it, and
    /// the answer is a sealed v2 record. Needs `sealToB64`.
    #[serde(default)]
    pub rollback_node_id: Option<u64>,
    /// Base64 one-time ML-KEM-1024 encapsulation key (`pq/v1`): the release is
    /// sealed under it and `sealToB64` together, a v3 release
    /// (`sealed::seal_v3`). The quote and the signature both commit to it.
    /// Needs `sealToB64`.
    #[serde(default)]
    pub ml_kem_encapsulation_key: Option<String>,
}

/// The longest base64 `mlKemEncapsulationKey` read: one ML-KEM-1024 key.
const MAX_ML_KEM_ENCAPSULATION_KEY_B64_LEN: usize =
    sealed::ML_KEM_ENCAPSULATION_KEY_LEN.div_ceil(3) * 4;

/// What a v2 release seals: the key, the node's counter and a session key for
/// its later `/rollback/*` calls. No `Debug`: it holds both keys.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReleaseRecord<'a> {
    key_hex: &'a str,
    epoch: u64,
    generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    mark: Option<u64>,
    session_id_b64: String,
    session_key_hex: &'a str,
}

/// Response body for the get-key endpoint.
///
/// `Debug` is written by hand and redacts `key`: this is the one type here that
/// holds a node's key in the clear, and a stray `{:?}` would otherwise put it in
/// the journal, which ships off the replica.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetKeyResponse {
    /// Derived storage encryption key, in the clear. Only for a request that did
    /// not ask for sealing, from a merod that predates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The key sealed to the request's `sealToB64` (see `sealed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_key_b64: Option<String>,
    /// The 12-byte AES-GCM nonce of `sealedKeyB64`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_nonce_b64: Option<String>,
    /// Base64 ML-KEM-1024 ciphertext to the request's `mlKemEncapsulationKey`,
    /// present on a v3 release: the node decapsulates it to open `sealedKeyB64`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ml_kem_ciphertext: Option<String>,
}

impl std::fmt::Debug for GetKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetKeyResponse")
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("sealed_key_b64", &self.sealed_key_b64)
            .field("seal_nonce_b64", &self.seal_nonce_b64)
            .field("ml_kem_ciphertext", &self.ml_kem_ciphertext)
            .finish()
    }
}

/// Key release flow: validate inputs → verify and consume the challenge →
/// verify peer signature → verify TDX attestation → enforce measurement policy
/// → derive key from the cluster root.
///
/// The challenge is consumed *before* signature/attestation checks so that a
/// request replayed to the same replica always fails on the second attempt
/// regardless of where the first attempt errored (see `stateless_challenge` for
/// why single use is per replica).
///
/// Every refusal is logged with its reason, so an operator can tell a node that
/// is refused (and why) from one that never asked. `ServiceError` messages hold
/// no key material, so they may leave the replica with the journal.
pub(crate) async fn get_key_handler(
    State(state): State<AppState>,
    Json(request): Json<GetKeyRequest>,
) -> Result<Json<GetKeyResponse>, ServiceError> {
    if let Err(e) = validate_peer_id_shape(&request.peer_id) {
        // Not the peer ID itself: it failed validation, so it may hold anything.
        warn!("Refused a key release: {e}");
        return Err(e);
    }
    info!(peer_id = %request.peer_id, "Received key release request");
    let released = release_key(&state, &request).await;
    if let Err(e) = &released {
        warn!(peer_id = %request.peer_id, "Refused a key release: {e}");
    }
    released
}

async fn release_key(
    state: &AppState,
    request: &GetKeyRequest,
) -> Result<Json<GetKeyResponse>, ServiceError> {
    let quote_bytes = BASE64
        .decode(&request.quote_b64)
        .map_err(|e| ServiceError::InvalidBase64(e.to_string()))?;
    debug!(quote_len = quote_bytes.len(), "Decoded quote");
    let seal_to = request
        .seal_to_b64
        .as_deref()
        .map(|value| super::attest::decode_fixed_b64_32("sealToB64", value))
        .transpose()?;
    if request.rollback_node_id.is_some() && seal_to.is_none() {
        return Err(ServiceError::InvalidAttestationRequest(
            "rollbackNodeId needs sealToB64".to_owned(),
        ));
    }
    let ml_kem_ek = decode_ml_kem_encapsulation_key(request.ml_kem_encapsulation_key.as_deref())?;
    if ml_kem_ek.is_some() && seal_to.is_none() {
        return Err(ServiceError::InvalidAttestationRequest(
            "mlKemEncapsulationKey needs sealToB64".to_owned(),
        ));
    }
    if seal_to.is_none() && state.config.require_sealed_key_release {
        return Err(ServiceError::InvalidAttestationRequest(
            "this KMS releases keys sealed only; the request carries no sealToB64. \
             Upgrade merod."
                .to_owned(),
        ));
    }

    let (challenge_nonce, challenge_expires_at) = open_challenge(state, request)?;

    verify_peer_signature_for(
        &request.peer_id,
        &request.peer_public_key_b64,
        &request.signature_b64,
        &request.challenge_id,
        &challenge_nonce,
        &quote_bytes,
        seal_to.as_ref(),
        request.rollback_node_id,
        ml_kem_ek.as_deref(),
    )?;

    // What the quote's report data must carry after the nonce: the peer id
    // alone for a legacy request, the peer id and the seal key for a sealed
    // one, the node id too for one that asks for its rollback counter, and
    // the ML-KEM key, under the v3 domain, for a hybrid one.
    let binding = match (&seal_to, request.rollback_node_id, &ml_kem_ek) {
        (Some(seal_to), node, Some(ek)) => {
            sealed::request_binding_v3(seal_to, ek, &request.peer_id, node)
        }
        (Some(seal_to), Some(node), None) => {
            sealed::request_binding_v2(seal_to, &request.peer_id, node)
        }
        (Some(seal_to), None, None) => sealed::request_binding(seal_to, &request.peer_id),
        (None, ..) => hash_peer_id(&request.peer_id),
    };
    let role = verify_and_enforce_attestation(
        &state.config,
        &quote_bytes,
        &challenge_nonce,
        &binding,
        &request.peer_id,
    )
    .await?;

    let key_path = key_path_for_peer(&state.config, role, &request.peer_id);
    // Read before the challenge is spent: a node refused for want of a
    // majority of replicas asks again with the same challenge.
    let counters = match request.rollback_node_id {
        Some(_) if role != Role::Node => {
            return Err(ServiceError::InvalidAttestationRequest(
                "rollback counters are kept for nodes only".to_owned(),
            ));
        }
        Some(node) => Some((node, state.counters.read(&state.backend, &key_path).await?)),
        None => None,
    };

    spend_challenge(state, request, challenge_expires_at)?;

    let key_hex = state.backend.derive_key_hex(&key_path)?;

    info!(peer_id = %request.peer_id, %role, "Key derived successfully");
    let Some(seal_to) = seal_to else {
        warn!(
            peer_id = %request.peer_id,
            "Releasing a key UNSEALED to a merod that predates sealed release"
        );
        return Ok(Json(GetKeyResponse {
            key: Some(key_hex.to_string()),
            sealed_key_b64: None,
            seal_nonce_b64: None,
            ml_kem_ciphertext: None,
        }));
    };
    let transport = state.backend.transport_key()?;
    // What a release seals: the key's hex, or with the node's counters a JSON
    // record (v2). A v3 release seals the same bytes under ML-KEM as well.
    let mut released_counters = None;
    let plaintext = match counters {
        Some((node, counters)) => {
            let entry = counters.nodes.get(&node).copied();
            let session_id: [u8; 16] = rand::random();
            let session_key = state.backend.rollback_session_key(&session_key_info(
                &key_path,
                node,
                &session_id,
            ))?;
            let session_key_hex = Zeroizing::new(hex::encode(*session_key));
            let record = ReleaseRecord {
                key_hex: &key_hex,
                epoch: counters.epoch,
                generation: entry.map_or(counters.epoch, |e| e.generation),
                mark: entry.map(|e| e.mark),
                session_id_b64: BASE64.encode(session_id),
                session_key_hex: &session_key_hex,
            };
            released_counters = Some((node, counters.epoch, entry.map(|e| e.mark)));
            Zeroizing::new(serde_json::to_vec(&record).map_err(|_| {
                ServiceError::KeyDerivationFailed("serializing the release failed".to_owned())
            })?)
        }
        None => Zeroizing::new(key_hex.as_bytes().to_vec()),
    };
    if let Some((node, epoch, mark)) = released_counters {
        info!(
            peer_id = %request.peer_id,
            node,
            epoch,
            ?mark,
            "Releasing the key with the node's rollback counter"
        );
    }
    let response = match (&ml_kem_ek, released_counters) {
        (Some(ek), _) => {
            let sealed = sealed::seal_v3(
                &transport,
                &seal_to,
                ek,
                &challenge_nonce,
                &request.peer_id,
                &plaintext,
            )?;
            info!(peer_id = %request.peer_id, "Sealed the release under X25519 and ML-KEM-1024");
            GetKeyResponse {
                key: None,
                sealed_key_b64: Some(BASE64.encode(sealed.sealed)),
                seal_nonce_b64: Some(BASE64.encode(sealed.nonce)),
                ml_kem_ciphertext: Some(BASE64.encode(sealed.ml_kem_ciphertext)),
            }
        }
        (None, Some(_)) => {
            let (seal_nonce, sealed_record) = sealed::seal_v2(
                &transport,
                &seal_to,
                &challenge_nonce,
                &request.peer_id,
                &plaintext,
            )?;
            GetKeyResponse {
                key: None,
                sealed_key_b64: Some(BASE64.encode(sealed_record)),
                seal_nonce_b64: Some(BASE64.encode(seal_nonce)),
                ml_kem_ciphertext: None,
            }
        }
        (None, None) => {
            let (seal_nonce, sealed_key) = sealed::seal(
                &transport,
                &seal_to,
                &challenge_nonce,
                &request.peer_id,
                &key_hex,
            )?;
            GetKeyResponse {
                key: None,
                sealed_key_b64: Some(BASE64.encode(sealed_key)),
                seal_nonce_b64: Some(BASE64.encode(seal_nonce)),
                ml_kem_ciphertext: None,
            }
        }
    };
    Ok(Json(response))
}

/// The request's ML-KEM-1024 encapsulation key, bounded before it is decoded.
/// Its encoding is checked when it is encapsulated to (`sealed::seal_v3`).
fn decode_ml_kem_encapsulation_key(value: Option<&str>) -> Result<Option<Vec<u8>>, ServiceError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.len() > MAX_ML_KEM_ENCAPSULATION_KEY_B64_LEN {
        return Err(ServiceError::InvalidAttestationRequest(
            "mlKemEncapsulationKey is longer than an ML-KEM-1024 encapsulation key".to_owned(),
        ));
    }
    let decoded = BASE64
        .decode(value)
        .map_err(|e| ServiceError::InvalidBase64(format!("mlKemEncapsulationKey: {e}")))?;
    if decoded.len() != sealed::ML_KEM_ENCAPSULATION_KEY_LEN {
        return Err(ServiceError::InvalidAttestationRequest(format!(
            "mlKemEncapsulationKey must be {} bytes",
            sealed::ML_KEM_ENCAPSULATION_KEY_LEN
        )));
    }
    Ok(Some(decoded))
}

/// Verify the TDX attestation quote and enforce measurement policy, returning
/// the role of the policy entry the quote matched.
///
/// Validates the quote cryptographically, checks nonce/peer-ID bindings, and
/// enforces the register-level measurement policy.
///
/// Under the default-off `mock-attestation` feature this additionally handles
/// mock quotes (skipping the measurement policy for accepted mocks). Without
/// the feature, real attestation is the only compiled path and the measurement
/// policy is always enforced — no skip path exists.
async fn verify_and_enforce_attestation(
    config: &Config,
    quote_bytes: &[u8],
    challenge_nonce: &[u8; 32],
    binding: &[u8; 32],
    peer_id: &str,
) -> Result<Role, ServiceError> {
    #[cfg(feature = "mock-attestation")]
    let is_mock = is_mock_quote(quote_bytes);
    #[cfg(feature = "mock-attestation")]
    if is_mock {
        if config.accept_mock_attestation {
            warn!(peer_id = %peer_id, "Accepting mock attestation (development mode)");
        } else {
            error!(peer_id = %peer_id, "Mock attestation rejected (production mode)");
            return Err(ServiceError::MockAttestationRejected);
        }
    }

    let peer_id_hash = *binding;
    debug!(
        peer_id = %peer_id,
        binding = %hex::encode(peer_id_hash),
        "Expected report-data binding for verification"
    );

    #[cfg(feature = "mock-attestation")]
    let verification_result = if is_mock {
        verify_mock_attestation(quote_bytes, challenge_nonce, &peer_id_hash)
            .map_err(|e| ServiceError::AttestationVerificationFailed(e.to_string()))?
    } else {
        verify_attestation(quote_bytes, challenge_nonce, &peer_id_hash)
            .await
            .map_err(|e| ServiceError::AttestationVerificationFailed(e.to_string()))?
    };
    #[cfg(not(feature = "mock-attestation"))]
    let verification_result = verify_attestation(quote_bytes, challenge_nonce, &peer_id_hash)
        .await
        .map_err(|e| ServiceError::AttestationVerificationFailed(e.to_string()))?;

    if !verification_result.is_valid() {
        error!(
            peer_id = %peer_id,
            quote_verified = verification_result.quote_verified,
            nonce_verified = verification_result.nonce_verified,
            app_hash_verified = ?verification_result.application_hash_verified,
            "Attestation verification failed"
        );

        if !verification_result.nonce_verified {
            return Err(ServiceError::InvalidChallenge(
                "Attested nonce does not match issued challenge".to_owned(),
            ));
        }

        if !verification_result.application_hash_verified {
            return Err(ServiceError::PeerIdMismatch);
        }

        return Err(ServiceError::AttestationVerificationFailed(
            "Quote cryptographic verification failed".to_string(),
        ));
    }

    info!(peer_id = %peer_id, "Attestation verified successfully");

    // A mock quote has no measurements to infer a role from; it is released
    // node keys, as before roles existed.
    #[cfg(feature = "mock-attestation")]
    if is_mock {
        warn!("Skipping measurement policy checks for accepted mock attestation");
        return Ok(Role::Node);
    }
    enforce_attestation_policy(config, &verification_result)
}

/// SHA-256 hash of the peer ID string, used as the `application_data` binding
/// in the TDX quote so the attestation is tied to a specific node identity.
pub(crate) fn hash_peer_id(peer_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(peer_id.as_bytes());
    hasher.finalize().into()
}

/// The nonce and expiry `request`'s challenge was issued with. It is
/// recomputed from the challenge itself (`stateless_challenge`), so a challenge
/// any replica of the cluster issued is accepted, and one none of them issued
/// to this peer is refused here, before any other work.
fn open_challenge(
    state: &AppState,
    request: &GetKeyRequest,
) -> Result<([u8; 32], u64), ServiceError> {
    let now = unix_now_secs().map_err(|e| ServiceError::InvalidChallenge(e.to_string()))?;
    let key = state.backend.challenge_key()?;
    stateless_challenge::open(
        &key,
        &request.challenge_id,
        &request.peer_id,
        now,
        state.config.challenge_ttl_secs,
    )
}

/// Mark `request`'s challenge used on this replica.
///
/// Only once the request has verified, so the spent-challenge cache holds
/// challenges that released a key and nothing else: neither a forged ID nor a
/// genuine one presented with a bad signature or quote can take a place in it.
/// Keyed on the lowercase ID, the form this KMS issues.
fn spend_challenge(
    state: &AppState,
    request: &GetKeyRequest,
    expires_at: u64,
) -> Result<(), ServiceError> {
    let now = unix_now_secs().map_err(|e| ServiceError::InvalidChallenge(e.to_string()))?;
    state.spent_challenges.spend(
        &request.challenge_id.to_ascii_lowercase(),
        expires_at,
        now,
        state.config.max_consumed_challenges,
    )
}

/// Build the key derivation path: `{namespace}/{profile}/{peerId}`, where the
/// namespace is the role's. This ensures each role+profile+peer combination
/// gets a unique deterministic key; node paths are unchanged from before roles.
pub(crate) fn key_path_for_peer(config: &Config, role: Role, peer_id: &str) -> String {
    let namespace = match role {
        Role::Node => &config.key_namespace_prefix,
        Role::Agent => &config.agent_key_namespace_prefix,
    };
    format!(
        "{}/{}/{}",
        namespace.trim_matches('/'),
        config.kms_profile,
        peer_id
    )
}

/// Verify that the claimed peer ID owns the supplied public key and that the
/// signature covers a deterministic payload binding the challenge, quote, and peer ID.
/// This prevents a node from requesting keys for a different peer ID.
#[cfg(test)]
pub(crate) fn verify_peer_signature(
    peer_id: &str,
    peer_public_key_b64: &str,
    signature_b64: &str,
    challenge_id: &str,
    challenge_nonce: &[u8; 32],
    quote_bytes: &[u8],
    seal_to: Option<&[u8; 32]>,
) -> Result<(), ServiceError> {
    verify_peer_signature_for(
        peer_id,
        peer_public_key_b64,
        signature_b64,
        challenge_id,
        challenge_nonce,
        quote_bytes,
        seal_to,
        None,
        None,
    )
}

/// The peer signature check, for a request that may name a node id
/// (`rollbackNodeId`) or an ML-KEM key (`mlKemEncapsulationKey`), which the
/// signed payload then covers too.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_peer_signature_for(
    peer_id: &str,
    peer_public_key_b64: &str,
    signature_b64: &str,
    challenge_id: &str,
    challenge_nonce: &[u8; 32],
    quote_bytes: &[u8],
    seal_to: Option<&[u8; 32]>,
    rollback_node_id: Option<u64>,
    ml_kem_encapsulation_key: Option<&[u8]>,
) -> Result<(), ServiceError> {
    let public_key_bytes = BASE64
        .decode(peer_public_key_b64)
        .map_err(|e| ServiceError::InvalidPeerPublicKey(e.to_string()))?;
    let signature_bytes = BASE64
        .decode(signature_b64)
        .map_err(|e| ServiceError::InvalidSignature(e.to_string()))?;

    let public_key = PublicKey::try_decode_protobuf(&public_key_bytes)
        .map_err(|e| ServiceError::InvalidPeerPublicKey(e.to_string()))?;
    let derived_peer_id = public_key.to_peer_id().to_base58();
    if derived_peer_id != peer_id {
        return Err(ServiceError::PeerIdentityMismatch);
    }

    let payload = signature_payload(
        challenge_id,
        challenge_nonce,
        quote_bytes,
        peer_id,
        seal_to,
        rollback_node_id,
        ml_kem_encapsulation_key,
    )?;
    if !public_key.verify(&payload, &signature_bytes) {
        return Err(ServiceError::InvalidSignature(
            "signature verification failed".to_owned(),
        ));
    }
    Ok(())
}

/// Canonical JSON payload that the node must sign. Includes the challenge ID,
/// nonce, SHA-256 of the quote (not the quote itself, to keep the payload small),
/// and the peer ID. Deterministic serialization via `serde_json::to_vec`.
///
/// A sealed request also signs `sealToHex`, so the seal key cannot be changed
/// without the node's identity key, on top of its quote committing to it.
#[cfg(test)]
pub(crate) fn build_signature_payload(
    challenge_id: &str,
    challenge_nonce: &[u8; 32],
    quote_bytes: &[u8],
    peer_id: &str,
    seal_to: Option<&[u8; 32]>,
) -> Result<Vec<u8>, ServiceError> {
    signature_payload(
        challenge_id,
        challenge_nonce,
        quote_bytes,
        peer_id,
        seal_to,
        None,
        None,
    )
}

/// The signed payload; a request naming `rollbackNodeId` signs it too, and
/// one carrying `mlKemEncapsulationKey` signs its SHA-256
/// (`mlKemEncapsulationKeySha256Hex`).
pub(crate) fn signature_payload(
    challenge_id: &str,
    challenge_nonce: &[u8; 32],
    quote_bytes: &[u8],
    peer_id: &str,
    seal_to: Option<&[u8; 32]>,
    rollback_node_id: Option<u64>,
    ml_kem_encapsulation_key: Option<&[u8]>,
) -> Result<Vec<u8>, ServiceError> {
    let quote_hash = Sha256::digest(quote_bytes);
    let mut payload = serde_json::json!({
        "challengeId": challenge_id,
        "challengeNonceHex": hex::encode(challenge_nonce),
        "quoteHashHex": hex::encode(quote_hash),
        "peerId": peer_id,
    });
    if let Some(seal_to) = seal_to {
        payload["sealToHex"] = serde_json::Value::String(hex::encode(seal_to));
    }
    if let Some(node) = rollback_node_id {
        payload["rollbackNodeId"] = serde_json::Value::from(node);
    }
    if let Some(ek) = ml_kem_encapsulation_key {
        payload["mlKemEncapsulationKeySha256Hex"] =
            serde_json::Value::String(hex::encode(Sha256::digest(ek)));
    }
    serde_json::to_vec(&payload)
        .map_err(|e| ServiceError::InvalidSignature(format!("failed to serialize payload: {}", e)))
}

/// Verify that the quote's TCB status is allowed and that all five TDX
/// measurement registers (MRTD, RTMR0-3) match ONE policy entry, and return
/// that entry's role. Skipped entirely when `enforce_measurement_policy` is
/// false (dev/debug only), which releases node keys as before roles existed.
///
/// On no match, the error names the first failing register of the entry that
/// matched the most registers: the one the operator most likely meant.
pub(crate) fn enforce_attestation_policy(
    config: &Config,
    verification_result: &VerificationResult,
) -> Result<Role, ServiceError> {
    let policy = &config.attestation_policy;
    if !policy.enforce_measurement_policy {
        return Ok(Role::Node);
    }

    enforce_tcb_status(policy, verification_result)?;

    let body = &verification_result.quote.body;
    let quote_registers: [&str; 5] = [
        &body.mrtd,
        &body.rtmr0,
        &body.rtmr1,
        &body.rtmr2,
        &body.rtmr3,
    ];

    let mut closest: Option<(usize, Role, String)> = None;
    for entry in &policy.entries {
        let mut matched = 0;
        let mut first_failure = None;
        for ((label, allowlist), actual) in entry.register_fields().iter().zip(quote_registers) {
            match AttestationPolicy::check_measurement(allowlist, label, actual) {
                Ok(()) => matched += 1,
                Err((_, msg)) => {
                    first_failure.get_or_insert(msg);
                }
            }
        }
        let Some(failure) = first_failure else {
            return Ok(entry.role);
        };
        if closest.as_ref().is_none_or(|(best, ..)| matched > *best) {
            closest = Some((matched, entry.role, failure));
        }
    }

    Err(ServiceError::MeasurementPolicyRejected(match closest {
        Some((_, role, failure)) => format!("{failure} (closest policy entry: {role})"),
        None => "the measurement policy has no entries".to_owned(),
    }))
}

fn enforce_tcb_status(
    policy: &AttestationPolicy,
    verification_result: &VerificationResult,
) -> Result<(), ServiceError> {
    let actual_tcb_status = verification_result.tcb_status.clone().ok_or_else(|| {
        ServiceError::TcbStatusRejected(
            "Quote verification did not provide a TCB status".to_owned(),
        )
    })?;
    let normalized = actual_tcb_status.to_ascii_lowercase();
    if !policy
        .allowed_tcb_statuses
        .iter()
        .any(|allowed| allowed == &normalized)
    {
        return Err(ServiceError::TcbStatusRejected(format!(
            "TCB status '{}' is not allowed. Allowed values: {}",
            actual_tcb_status,
            policy.allowed_tcb_statuses.join(", ")
        )));
    }
    Ok(())
}
