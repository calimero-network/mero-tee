//! Sealed key release: the key `/get-key` releases is encrypted to the node.
//!
//! Without this the key crossed the wire as plain hex inside TLS, and TLS ended
//! wherever the node's `kms-url` pointed. That URL comes from instance
//! metadata, which the node's operator writes, so an HTTPS proxy with any
//! public-CA certificate could sit in front of this service, forward every
//! request unchanged, and read every storage key it released. Every quote on
//! both sides was genuine; the transport was the hole.
//!
//! So the key is sealed end to end, TD to TD:
//!
//! * This service holds a long-lived X25519 **transport key**, derived from
//!   the cluster root ([`TRANSPORT_KEY_PATH`]) so every replica of one KMS
//!   cluster holds the same key. `/attest` returns its public half and commits to it in the quote
//!   ([`attest_binding`]), so a node knows the key belongs to a genuine KMS.
//! * A node names a one-time X25519 key in `sealToB64` and commits to it in ITS
//!   quote ([`request_binding`]), so nobody in the middle can swap it.
//! * The released key is sealed to that key ([`seal`]). Only the node can open
//!   it, and it authenticates only under the transport key the node attested, so
//!   a proxy can neither read the key nor substitute one of its own.
//!
//! Version 3 (`pq/v1`) adds ML-KEM-1024 beside X25519, so a recording of the
//! exchange stays closed to whoever later breaks X25519 (core's
//! `docs/design/post-quantum.md`, section 3). The node also sends a one-time
//! ML-KEM-1024 encapsulation key, which its quote commits to
//! ([`request_binding_v3`]); this service encapsulates to it ([`seal_v3`]) and
//! mixes the ML-KEM secret into the key that seals the release:
//!
//! ```text
//! get-key report_data = challenge_nonce || SHA256(REQUEST_DOMAIN_V3 || seal_to || ml_kem_ek || peer_id [|| node id BE])
//! (ct, ss)            = ML-KEM-1024.Encaps(ml_kem_ek)
//! aead key            = HKDF-SHA256(salt = challenge_nonce,
//!                                   ikm  = X25519(kms_sk, seal_to) || ss,
//!                                   info = SEAL_DOMAIN_V3 || kms_pk || seal_to || SHA256(ml_kem_ek) || SHA256(ct) || peer_id)
//! sealed              = AES-256-GCM(aead key, 12-byte nonce, aad = peer_id, what v1/v2 seal)
//! ```
//!
//! The wire format is merod's `kms::sealed` module, byte for byte; the vectors in
//! the tests below are repeated verbatim there.

use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::handlers::errors::ServiceError;

/// The root derivation path of the transport key. Never a peer key's path:
/// those are `{namespace}/{profile}/{peerId}` under a configured namespace.
pub(crate) const TRANSPORT_KEY_PATH: &str = "mero-kms/transport/x25519/v1";

const ATTEST_DOMAIN: &[u8] = b"mero-kms/attest-transport-key/v1";
const REQUEST_DOMAIN: &[u8] = b"mero-kms/sealed-get-key/v1";
const SEAL_DOMAIN: &[u8] = b"mero-kms/sealed-key/v1";

/// Version 2, for a release that carries the node's rollback counters
/// (`counters`): the quote names the node id, the answer is a JSON record.
const ATTEST_DOMAIN_V2: &[u8] = b"mero-kms/attest-transport-key/v2";
const REQUEST_DOMAIN_V2: &[u8] = b"mero-kms/sealed-get-key/v2";
const SEAL_DOMAIN_V2: &[u8] = b"mero-kms/sealed-key/v2";

/// Version 3, a release sealed under X25519 and ML-KEM-1024 together (`pq/v1`).
const REQUEST_DOMAIN_V3: &[u8] = b"mero-kms/sealed-get-key/v3";
const SEAL_DOMAIN_V3: &[u8] = b"mero-kms/sealed-key/v3";

/// Rollback counters and the v2 release: reported to every caller that asks for
/// capabilities, as before `pq/v1` existed.
pub(crate) const ROLLBACK_V1: &str = "rollback/v1";
/// The v3 release: reported only to a caller that names it in
/// `acceptCapabilities`, since a merod that predates it refuses a list it does
/// not know.
pub(crate) const PQ_V1: &str = "pq/v1";
/// Everything `/attest` can report when asked (`capabilities: true`), in the
/// order it reports them; the v2 attest binding commits to the list it reports,
/// joined by commas.
pub(crate) const CAPABILITIES: &[&str] = &[ROLLBACK_V1, PQ_V1];

/// An ML-KEM-1024 encapsulation key (FIPS 203).
pub(crate) const ML_KEM_ENCAPSULATION_KEY_LEN: usize = 1568;

/// The capabilities to report to a caller that accepts `accepted` beyond
/// [`ROLLBACK_V1`]: [`CAPABILITIES`] in order, without any the caller did not
/// name. Names this service does not have are ignored.
pub(crate) fn capabilities_for(accepted: &[String]) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .copied()
        .filter(|c| *c == ROLLBACK_V1 || accepted.iter().any(|a| a == c))
        .collect()
}

/// The transport keypair, from the 32 bytes the root derives at
/// [`TRANSPORT_KEY_PATH`].
pub(crate) struct TransportKey {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl TransportKey {
    pub(crate) fn from_secret(secret: &[u8; 32]) -> Self {
        let secret = Zeroizing::new(*secret);
        let public = MontgomeryPoint::mul_base_clamped(*secret).0;
        Self { secret, public }
    }

    pub(crate) fn public(&self) -> &[u8; 32] {
        &self.public
    }
}

/// The 32 bytes `/attest` puts after the nonce when it reports a transport key.
pub(crate) fn attest_binding(binding: &[u8; 32], transport_public: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ATTEST_DOMAIN);
    hasher.update(binding);
    hasher.update(transport_public);
    hasher.finalize().into()
}

/// [`attest_binding`] that also commits to the `capabilities` reported, so a
/// relay cannot strip them from the answer without the quote failing.
pub(crate) fn attest_binding_v2(
    binding: &[u8; 32],
    transport_public: &[u8; 32],
    capabilities: &[&str],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ATTEST_DOMAIN_V2);
    hasher.update(binding);
    hasher.update(transport_public);
    hasher.update(capabilities.join(",").as_bytes());
    hasher.finalize().into()
}

/// The 32 bytes a v3 request's quote carries after the challenge nonce: the
/// X25519 seal key, the ML-KEM-1024 encapsulation key, the peer id and, when it
/// asks for its rollback counters, the node id.
pub(crate) fn request_binding_v3(
    seal_to: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    peer_id: &str,
    node_id: Option<u64>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DOMAIN_V3);
    hasher.update(seal_to);
    hasher.update(ml_kem_encapsulation_key);
    hasher.update(peer_id.as_bytes());
    if let Some(node) = node_id {
        hasher.update(node.to_be_bytes());
    }
    hasher.finalize().into()
}

/// A v3 seal: the 12-byte nonce, the ML-KEM ciphertext the node decapsulates
/// and the sealed bytes.
pub(crate) struct SealedV3 {
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) ml_kem_ciphertext: Vec<u8>,
    pub(crate) sealed: Vec<u8>,
}

/// Seal `plaintext` (what a v1 or v2 release seals) to `seal_to` and to the
/// node's ML-KEM-1024 `ml_kem_encapsulation_key`.
pub(crate) fn seal_v3(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    plaintext: &[u8],
) -> Result<SealedV3, ServiceError> {
    let (ml_kem_ciphertext, ml_kem_secret) = encapsulate(ml_kem_encapsulation_key)?;
    let nonce: [u8; NONCE_LEN] = rand::random();
    let sealed = seal_bytes_v3(
        transport,
        seal_to,
        ml_kem_encapsulation_key,
        &ml_kem_ciphertext,
        &ml_kem_secret,
        challenge_nonce,
        peer_id,
        nonce,
        plaintext,
    )?;
    Ok(SealedV3 {
        nonce,
        ml_kem_ciphertext,
        sealed,
    })
}

/// ML-KEM-1024 encapsulation to the node's key: the ciphertext and the secret.
fn encapsulate(
    ml_kem_encapsulation_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), ServiceError> {
    let refused = || {
        ServiceError::InvalidAttestationRequest(format!(
            "mlKemEncapsulationKey must be an ML-KEM-1024 encapsulation key \
             ({ML_KEM_ENCAPSULATION_KEY_LEN} bytes)"
        ))
    };
    if ml_kem_encapsulation_key.len() != ML_KEM_ENCAPSULATION_KEY_LEN {
        return Err(refused());
    }
    // FIPS 203's check of the encoding (every coefficient below q) refuses a
    // malformed key here or at encapsulation; either way it is the caller's.
    let key =
        EncapsulationKey::new(&ML_KEM_1024, ml_kem_encapsulation_key).map_err(|_| refused())?;
    let (ciphertext, secret) = key.encapsulate().map_err(|_| refused())?;
    let secret = secret.as_ref();
    if secret.len() != 32 {
        return Err(ServiceError::KeyDerivationFailed(
            "ML-KEM secret is not 32 bytes".to_owned(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(secret);
    Ok((ciphertext.as_ref().to_vec(), out))
}

/// HKDF output of exactly one AES-256 key.
struct AeadKeyLen;

impl KeyType for AeadKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// The v3 AEAD key: HKDF-SHA256 over both secrets, bound to both keys of the
/// node and to the ML-KEM ciphertext.
#[allow(clippy::too_many_arguments)]
fn aead_key_v3(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    ml_kem_ciphertext: &[u8],
    ml_kem_secret: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
) -> Result<Zeroizing<[u8; 32]>, ServiceError> {
    let shared = Zeroizing::new(MontgomeryPoint(*seal_to).mul_clamped(*transport.secret).0);
    // A low-order point gives an all-zero secret anybody can compute.
    if shared.iter().all(|byte| *byte == 0) {
        return Err(ServiceError::InvalidAttestationRequest(
            "sealToB64 is a low-order point".to_owned(),
        ));
    }
    derive_v3(
        &shared,
        &transport.public,
        seal_to,
        ml_kem_encapsulation_key,
        ml_kem_ciphertext,
        ml_kem_secret,
        challenge_nonce,
        peer_id,
    )
}

/// The v3 HKDF from the X25519 secret either side computes.
#[allow(clippy::too_many_arguments)]
fn derive_v3(
    shared: &[u8; 32],
    transport_public: &[u8; 32],
    seal_to: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    ml_kem_ciphertext: &[u8],
    ml_kem_secret: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
) -> Result<Zeroizing<[u8; 32]>, ServiceError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(shared);
    ikm[32..].copy_from_slice(ml_kem_secret);
    let ek_hash = Sha256::digest(ml_kem_encapsulation_key);
    let ct_hash = Sha256::digest(ml_kem_ciphertext);
    let info: [&[u8]; 6] = [
        SEAL_DOMAIN_V3,
        transport_public,
        seal_to,
        &ek_hash,
        &ct_hash,
        peer_id.as_bytes(),
    ];
    let prk = Salt::new(HKDF_SHA256, challenge_nonce).extract(ikm.as_ref());
    let mut key = Zeroizing::new([0u8; 32]);
    prk.expand(&info, AeadKeyLen)
        .and_then(|okm| okm.fill(key.as_mut()))
        .map_err(|_| ServiceError::KeyDerivationFailed("HKDF expansion failed".to_owned()))?;
    Ok(key)
}

#[allow(clippy::too_many_arguments)]
fn seal_bytes_v3(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    ml_kem_ciphertext: &[u8],
    ml_kem_secret: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let key = aead_key_v3(
        transport,
        seal_to,
        ml_kem_encapsulation_key,
        ml_kem_ciphertext,
        ml_kem_secret,
        challenge_nonce,
        peer_id,
    )?;
    let key = UnboundKey::new(&AES_256_GCM, key.as_ref())
        .map(LessSafeKey::new)
        .map_err(|_| ServiceError::KeyDerivationFailed("AES-256-GCM key".to_owned()))?;
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(peer_id.as_bytes()),
        &mut *buffer,
    )
    .map_err(|_| ServiceError::KeyDerivationFailed("sealing the key failed".to_owned()))?;
    Ok(std::mem::take(&mut *buffer))
}

/// The 32 bytes a v2 request's quote carries after the challenge nonce: the
/// seal key, the peer id and the node id whose counters it asks for.
pub(crate) fn request_binding_v2(seal_to: &[u8; 32], peer_id: &str, node_id: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DOMAIN_V2);
    hasher.update(seal_to);
    hasher.update(peer_id.as_bytes());
    hasher.update(node_id.to_be_bytes());
    hasher.finalize().into()
}

/// Seal a v2 release's record (`plaintext`, JSON) to `seal_to`.
pub(crate) fn seal_v2(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), ServiceError> {
    let nonce: [u8; NONCE_LEN] = rand::random();
    let ciphertext = seal_bytes(
        SEAL_DOMAIN_V2,
        transport,
        seal_to,
        challenge_nonce,
        peer_id,
        nonce,
        plaintext,
    )?;
    Ok((nonce, ciphertext))
}

/// The 32 bytes a sealed request's quote carries after the challenge nonce.
pub(crate) fn request_binding(seal_to: &[u8; 32], peer_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DOMAIN);
    hasher.update(seal_to);
    hasher.update(peer_id.as_bytes());
    hasher.finalize().into()
}

/// Seal `key_hex` to `seal_to`. Returns the 12-byte nonce and the ciphertext.
pub(crate) fn seal(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    key_hex: &str,
) -> Result<([u8; NONCE_LEN], Vec<u8>), ServiceError> {
    let nonce: [u8; NONCE_LEN] = rand::random();
    let ciphertext = seal_with_nonce(transport, seal_to, challenge_nonce, peer_id, nonce, key_hex)?;
    Ok((nonce, ciphertext))
}

fn seal_with_nonce(
    transport: &TransportKey,
    seal_to: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    nonce: [u8; NONCE_LEN],
    key_hex: &str,
) -> Result<Vec<u8>, ServiceError> {
    seal_bytes(
        SEAL_DOMAIN,
        transport,
        seal_to,
        challenge_nonce,
        peer_id,
        nonce,
        key_hex.as_bytes(),
    )
}

/// X25519 to `seal_to`, HKDF-SHA256 (salt: the challenge nonce; info: `domain`,
/// the transport key, `seal_to`, the peer id), AES-256-GCM with the peer id as
/// associated data. v1 and v2 differ only in `domain` and in what they seal.
fn seal_bytes(
    domain: &[u8],
    transport: &TransportKey,
    seal_to: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let shared = Zeroizing::new(MontgomeryPoint(*seal_to).mul_clamped(*transport.secret).0);
    // A low-order point gives an all-zero secret anybody can compute.
    if shared.iter().all(|byte| *byte == 0) {
        return Err(ServiceError::InvalidAttestationRequest(
            "sealToB64 is a low-order point".to_owned(),
        ));
    }
    let info: [&[u8]; 4] = [domain, &transport.public, seal_to, peer_id.as_bytes()];
    let prk = Salt::new(HKDF_SHA256, challenge_nonce).extract(shared.as_ref());
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .map_err(|_| ServiceError::KeyDerivationFailed("HKDF expansion failed".to_owned()))?;
    let key = LessSafeKey::new(UnboundKey::from(okm));
    // Zeroizing: if sealing fails, the buffer still holds the plaintext key.
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(peer_id.as_bytes()),
        &mut *buffer,
    )
    .map_err(|_| ServiceError::KeyDerivationFailed("sealing the key failed".to_owned()))?;
    Ok(std::mem::take(&mut *buffer))
}

/// What merod does with a v2 release: open the record sealed to `node_secret`.
#[cfg(test)]
pub(crate) fn open_v2(
    node_secret: &[u8; 32],
    transport_public: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    seal_nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let node_public = MontgomeryPoint::mul_base_clamped(*node_secret).0;
    let shared = MontgomeryPoint(*transport_public)
        .mul_clamped(*node_secret)
        .0;
    let info: [&[u8]; 4] = [
        SEAL_DOMAIN_V2,
        transport_public,
        &node_public,
        peer_id.as_bytes(),
    ];
    let prk = Salt::new(HKDF_SHA256, challenge_nonce).extract(&shared);
    let okm = prk
        .expand(&info, &AES_256_GCM)
        .map_err(|_| ServiceError::KeyDerivationFailed("HKDF".to_owned()))?;
    let key = LessSafeKey::new(UnboundKey::from(okm));
    let mut buffer = ciphertext.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(*seal_nonce),
            Aad::from(peer_id.as_bytes()),
            &mut buffer,
        )
        .map_err(|_| ServiceError::KeyDerivationFailed("does not open".to_owned()))?;
    Ok(plain.to_vec())
}

/// What merod does with a v3 release: decapsulate with `ml_kem`, then open
/// the bytes sealed to `node_secret` and to it.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_v3(
    node_secret: &[u8; 32],
    ml_kem: &aws_lc_rs::kem::DecapsulationKey<aws_lc_rs::kem::AlgorithmId>,
    transport_public: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    ml_kem_ciphertext: &[u8],
    seal_nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let failed = || ServiceError::KeyDerivationFailed("does not open".to_owned());
    let ek = ml_kem
        .encapsulation_key()
        .and_then(|ek| ek.key_bytes())
        .map_err(|_| failed())?;
    let secret = ml_kem
        .decapsulate(aws_lc_rs::kem::Ciphertext::from(ml_kem_ciphertext))
        .map_err(|_| failed())?;
    let secret: [u8; 32] = secret.as_ref().try_into().map_err(|_| failed())?;
    open_v3_with_secret(
        node_secret,
        ek.as_ref(),
        &secret,
        transport_public,
        challenge_nonce,
        peer_id,
        ml_kem_ciphertext,
        seal_nonce,
        ciphertext,
    )
}

/// [`open_v3`] with the ML-KEM secret already in hand (the published vectors
/// fix it).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn open_v3_with_secret(
    node_secret: &[u8; 32],
    ml_kem_encapsulation_key: &[u8],
    ml_kem_secret: &[u8; 32],
    transport_public: &[u8; 32],
    challenge_nonce: &[u8; 32],
    peer_id: &str,
    ml_kem_ciphertext: &[u8],
    seal_nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let node_public = MontgomeryPoint::mul_base_clamped(*node_secret).0;
    let shared = MontgomeryPoint(*transport_public)
        .mul_clamped(*node_secret)
        .0;
    let key = derive_v3(
        &shared,
        transport_public,
        &node_public,
        ml_kem_encapsulation_key,
        ml_kem_ciphertext,
        ml_kem_secret,
        challenge_nonce,
        peer_id,
    )?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.as_ref())
            .map_err(|_| ServiceError::KeyDerivationFailed("AES key".to_owned()))?,
    );
    let mut buffer = ciphertext.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(*seal_nonce),
            Aad::from(peer_id.as_bytes()),
            &mut buffer,
        )
        .map_err(|_| ServiceError::KeyDerivationFailed("does not open".to_owned()))?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: &str = "12D3KooWPeer";
    const NONCE: [u8; 32] = [0x11; 32];
    const KMS_SECRET: [u8; 32] = [0x22; 32];
    const NODE_SECRET: [u8; 32] = [0x33; 32];
    const SEAL_NONCE: [u8; NONCE_LEN] = [0x44; NONCE_LEN];
    const KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// Fixed vectors, repeated verbatim in merod's `kms::sealed` tests: the two
    /// sides are separate implementations of one wire format, and these are
    /// what keep them the same format.
    #[test]
    fn the_wire_format_matches_the_published_vectors() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        assert_eq!(
            hex::encode(attest_binding(&[0x77; 32], transport.public())),
            ATTEST_BINDING_VECTOR
        );
        assert_eq!(
            hex::encode(request_binding(&node_public, PEER)),
            REQUEST_BINDING_VECTOR
        );
        let sealed =
            seal_with_nonce(&transport, &node_public, &NONCE, PEER, SEAL_NONCE, KEY_HEX).unwrap();
        assert_eq!(hex::encode(sealed), SEALED_KEY_VECTOR);
    }

    /// The v2 wire format, repeated verbatim in merod's `kms::sealed` tests.
    #[test]
    fn the_v2_wire_format_matches_the_published_vectors() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        assert_eq!(
            hex::encode(attest_binding_v2(
                &[0x77; 32],
                transport.public(),
                &[ROLLBACK_V1]
            )),
            ATTEST_BINDING_V2_VECTOR
        );
        assert_eq!(
            hex::encode(request_binding_v2(&node_public, PEER, 3)),
            REQUEST_BINDING_V2_VECTOR
        );
        let sealed = seal_bytes(
            SEAL_DOMAIN_V2,
            &transport,
            &node_public,
            &NONCE,
            PEER,
            SEAL_NONCE,
            RECORD_V2.as_bytes(),
        )
        .unwrap();
        assert_eq!(hex::encode(&sealed), SEALED_RECORD_V2_VECTOR);
        let opened = open_v2(
            &NODE_SECRET,
            transport.public(),
            &NONCE,
            PEER,
            &SEAL_NONCE,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened, RECORD_V2.as_bytes());
        assert_ne!(
            attest_binding_v2(&[0x77; 32], transport.public(), &[ROLLBACK_V1]),
            attest_binding(&[0x77; 32], transport.public())
        );
    }

    #[test]
    fn a_v2_record_does_not_open_as_v1() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        let v1 =
            seal_with_nonce(&transport, &node_public, &NONCE, PEER, SEAL_NONCE, KEY_HEX).unwrap();
        assert!(open_v2(
            &NODE_SECRET,
            transport.public(),
            &NONCE,
            PEER,
            &SEAL_NONCE,
            &v1
        )
        .is_err());
    }

    /// The v3 wire format, repeated verbatim in merod's `kms::sealed` tests and
    /// reproduced with Python's `cryptography` (X25519, HKDF, AESGCM). Only
    /// SHA-256 of the ML-KEM key and ciphertext enters the key, so the vector
    /// fixes them (`[0x88; 1568]`, `[0x99; 1568]`) and the ML-KEM secret
    /// (`[0xaa; 32]`); FIPS 203's own vectors pin ML-KEM itself.
    #[test]
    fn the_v3_wire_format_matches_the_published_vectors() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        assert_eq!(
            hex::encode(attest_binding_v2(
                &[0x77; 32],
                transport.public(),
                &[ROLLBACK_V1, PQ_V1]
            )),
            ATTEST_BINDING_PQ_VECTOR
        );
        assert_eq!(
            hex::encode(request_binding_v3(&node_public, &EK_V3, PEER, Some(3))),
            REQUEST_BINDING_V3_VECTOR
        );
        assert_eq!(
            hex::encode(request_binding_v3(&node_public, &EK_V3, PEER, None)),
            REQUEST_BINDING_V3_NO_NODE_VECTOR
        );
        let key = aead_key_v3(
            &transport,
            &node_public,
            &EK_V3,
            &CT_V3,
            &SS_V3,
            &NONCE,
            PEER,
        )
        .unwrap();
        assert_eq!(hex::encode(*key), AEAD_KEY_V3_VECTOR);
        let sealed = seal_bytes_v3(
            &transport,
            &node_public,
            &EK_V3,
            &CT_V3,
            &SS_V3,
            &NONCE,
            PEER,
            SEAL_NONCE,
            RECORD_V2.as_bytes(),
        )
        .unwrap();
        assert_eq!(hex::encode(&sealed), SEALED_RECORD_V3_VECTOR);
        let opened = open_v3_with_secret(
            &NODE_SECRET,
            &EK_V3,
            &SS_V3,
            transport.public(),
            &NONCE,
            PEER,
            &CT_V3,
            &SEAL_NONCE,
            &sealed,
        )
        .unwrap();
        assert_eq!(opened, RECORD_V2.as_bytes());
        assert!(
            open_v2(
                &NODE_SECRET,
                transport.public(),
                &NONCE,
                PEER,
                &SEAL_NONCE,
                &sealed
            )
            .is_err(),
            "a v3 record does not open as v2"
        );
    }

    /// A real ML-KEM-1024 exchange: the release opens for the key pair whose
    /// encapsulation key it was sealed to, and for nothing that differs.
    #[test]
    fn a_v3_release_opens_only_for_its_ml_kem_key_and_ciphertext() {
        use aws_lc_rs::kem::DecapsulationKey;

        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        let ml_kem = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let ek = ml_kem.encapsulation_key().unwrap().key_bytes().unwrap();
        let sealed = seal_v3(
            &transport,
            &node_public,
            ek.as_ref(),
            &NONCE,
            PEER,
            KEY_HEX.as_bytes(),
        )
        .unwrap();
        assert_eq!(sealed.ml_kem_ciphertext.len(), 1568);
        let open = |dk: &DecapsulationKey<_>, ct: &[u8]| {
            open_v3(
                &NODE_SECRET,
                dk,
                transport.public(),
                &NONCE,
                PEER,
                ct,
                &sealed.nonce,
                &sealed.sealed,
            )
        };
        assert_eq!(
            open(&ml_kem, &sealed.ml_kem_ciphertext).unwrap(),
            KEY_HEX.as_bytes()
        );
        let mut tampered = sealed.ml_kem_ciphertext.clone();
        tampered[0] ^= 1;
        assert!(open(&ml_kem, &tampered).is_err(), "a changed ciphertext");
        let other = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        assert!(
            open(&other, &sealed.ml_kem_ciphertext).is_err(),
            "another ML-KEM key"
        );
    }

    #[test]
    fn a_malformed_ml_kem_key_is_refused() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        let node_public = MontgomeryPoint::mul_base_clamped(NODE_SECRET).0;
        let seal = |ek: &[u8]| seal_v3(&transport, &node_public, ek, &NONCE, PEER, b"key");
        assert!(seal(&[0u8; 100]).is_err(), "short");
        // Coefficients past q: not an encoding FIPS 203 accepts.
        assert!(seal(&[0xff; ML_KEM_ENCAPSULATION_KEY_LEN]).is_err());
    }

    #[test]
    fn capabilities_beyond_rollback_are_reported_only_to_callers_that_accept_them() {
        assert_eq!(capabilities_for(&[]), [ROLLBACK_V1]);
        assert_eq!(
            capabilities_for(&["future/v9".to_owned()]),
            [ROLLBACK_V1],
            "names this KMS does not know are ignored"
        );
        assert_eq!(capabilities_for(&[PQ_V1.to_owned()]), [ROLLBACK_V1, PQ_V1]);
    }

    #[test]
    fn a_low_order_seal_key_is_refused() {
        let transport = TransportKey::from_secret(&KMS_SECRET);
        assert!(seal(&transport, &[0; 32], &NONCE, PEER, KEY_HEX).is_err());
    }

    const RECORD_V2: &str = r#"{"keyHex":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","epoch":1,"generation":1,"mark":42,"sessionIdB64":"VVVVVVVVVVVVVVVVVVVVVQ==","sessionKeyHex":"6666666666666666666666666666666666666666666666666666666666666666"}"#;
    // Reproduced with Python's `cryptography` (X25519, HKDF, AESGCM).
    const ATTEST_BINDING_V2_VECTOR: &str =
        "e9f2764915d498666e849eda69ad2c777c72c96e159299a9c63af03f9e267927";
    const REQUEST_BINDING_V2_VECTOR: &str =
        "9bd31a7facb1d0bbba66d7ae2666da4c2ab890fec25f2a72f898210a6d9e817b";
    const SEALED_RECORD_V2_VECTOR: &str =
        "38acc754447ef35f7e3431a32e7ac8e7217ef54b502c439df6e30cae28b4dcf1\
        c230cdd1c6f0dea421897ed196bf420a17209551fadabc39fb3eb89a94d279ef\
        f1e039003090b29538fbe6aa12465bf53a0e72a3ae7e69b67bfd73b976e68959\
        d71cfbe14c2809e393d5571bd2231b2ad3e34ab9f1c5797b4108ddf7669f501a\
        a7bfe509131090684b55c3a7ce60577491957333cf4bf8e8811c501b4969137f\
        88d50f88c98c13fd8d72911e94f8aa5f82852e42069b61baf5429d8b3b4fc009\
        e207e8b45bc0be76919d5d5263800972249ef38779de66d5ab34ee413bcd04c8\
        e7a9ea2c4b47a48013ee19f1090317bf1502de8d9bc0e33d84aae53696";

    const EK_V3: [u8; ML_KEM_ENCAPSULATION_KEY_LEN] = [0x88; ML_KEM_ENCAPSULATION_KEY_LEN];
    const CT_V3: [u8; 1568] = [0x99; 1568];
    const SS_V3: [u8; 32] = [0xaa; 32];
    const ATTEST_BINDING_PQ_VECTOR: &str =
        "238e9e16563ae0d2b2eab124895bfdb7b1d362e048058b84058650ad1e0a3d4d";
    const REQUEST_BINDING_V3_VECTOR: &str =
        "32ffe50877e0a52880917bd186d13426199420139a1f66e736ed5d51cac992cf";
    const REQUEST_BINDING_V3_NO_NODE_VECTOR: &str =
        "cb0bfc32426666f497dd516ae28f92745de13fcd55ea82cf4162f41423c04d11";
    const AEAD_KEY_V3_VECTOR: &str =
        "8ea7335ad9b36cfb0bafd5097a7a589507c2560ef69bd09ace121de6a9308f7b";
    const SEALED_RECORD_V3_VECTOR: &str =
        "511da8b3241795fd38a0016ae7824b6f6ece7e1e3934b0d00f6ddf283184f643\
        8def0e86298e506a455f888f940df9b78da8ca5452dc142b6760a9555db6b74b\
        01933848c2c51bfe8f50f8791bb4fc6a90025154e210ed7634022cdcc4c52a8d\
        bedf8a695a9fd1d0cb36911e2d76c06373a27cbebea47f2bd7a4e0c5d9a84091\
        507aee2f047c2e54d989a63a66fa49ca8d8df679c15d4bd92b1399b7bd9304e1\
        e4da20c34d2c41a9934c9aa55bf0c6ead691de40c992da7e90aaf8b52398dae6\
        0dd1e01bbf1bd3509f29f88df8989a44eb0621faa19ab885ab8fcee22a8a8bed\
        32cfed3d93c32281cf06f66298b2044beda68995dc78b375e444899527";

    // Also reproduced independently with Python's `cryptography` (X25519, HKDF,
    // AESGCM), so the format is standard and not merely self-consistent.
    const ATTEST_BINDING_VECTOR: &str =
        "9554b7960a1e1e3493ba075885680dc2c8c17f3c0caf7c5fc97a80400703acf7";
    const REQUEST_BINDING_VECTOR: &str =
        "9ef1ee8c46f5fa7b8ed4bcec0255cd88ec847674a6c6aca13eb5076c85af9f17";
    const SEALED_KEY_VECTOR: &str = "ebb35e8aa078b188ac8118d8a5c57f63ebe9431c41d887a1df61425b18d8f6b1\
        7287f6c7e3d81ea1af1ce06ce3cdc9ccce726b637498bf43c290a1dce1d9231a201a46995aa2dcc60f1224f553c29730";
}
