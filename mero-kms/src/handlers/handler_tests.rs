//! Integration tests for the HTTP handler layer.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use libp2p_identity::Keypair;
use tower::util::ServiceExt;

use crate::backend::{test_tdx_backend, Root, TdxBackend, KEY_LEN};
use crate::measurement::HexMeasurement;
use crate::policy::{PolicyEntry, Role};
use crate::test_util::read_json_body;
use crate::AttestationPolicy;

use super::errors::ServiceError;
use super::*;

/// A replica holding the root `[seed; 32]`; two replicas with the same seed
/// are one cluster.
fn replica(seed: u8) -> Arc<TdxBackend> {
    Arc::new(test_tdx_backend(Some(
        Root::from_bytes(&[seed; KEY_LEN]).expect("32-byte root"),
    )))
}

fn post_json_request(uri: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .method("POST")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request should build")
}

/// Build a `VerificationResult` fixture for exercising the *real* measurement
/// policy machinery (`enforce_attestation_policy`).
///
/// This is deliberately built by hand from `calimero_tee_attestation` quote types
/// rather than via core's `verify_mock_attestation`, so that the policy tests
/// below stay compiled and running in the default (no-`mock-attestation`) build.
/// All measurement registers are zeroed, matching what a mock quote produced.
fn policy_verification_result(nonce_seed: u8) -> calimero_tee_attestation::VerificationResult {
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&[nonce_seed; 32]);
    let quote = crate::test_util::zero_quote(&report_data);

    calimero_tee_attestation::VerificationResult {
        quote_verified: true,
        nonce_verified: true,
        application_hash_verified: true,
        tcb_status: Some("Mock".to_owned()),
        advisory_ids: Vec::new(),
        tcb_evaluation_data_number: Some(
            calimero_tee_attestation::DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER,
        ),
        quote,
    }
}

#[test]
fn test_hash_peer_id() {
    let peer_id = "12D3KooWAbcdefghijklmnopqrstuvwxyz";
    let hash = get_key::hash_peer_id(peer_id);
    assert_eq!(hash.len(), 32);

    let hash2 = get_key::hash_peer_id(peer_id);
    assert_eq!(hash, hash2);

    let hash3 = get_key::hash_peer_id("12D3KooWDifferentPeerId");
    assert_ne!(hash, hash3);
}

#[test]
fn test_error_response_serialization() {
    let error = errors::ErrorResponse {
        error: "test_error".to_string(),
        details: Some("Test details".to_string()),
    };
    let json = serde_json::to_string(&error).unwrap();
    assert!(json.contains("test_error"));
    assert!(json.contains("Test details"));

    let error_no_details = errors::ErrorResponse {
        error: "test_error".to_string(),
        details: None,
    };
    let json = serde_json::to_string(&error_no_details).unwrap();
    assert!(!json.contains("details"));
}

#[test]
fn test_error_response_display_with_details() {
    let error = errors::ErrorResponse {
        error: "rate_limited".to_string(),
        details: Some("Too many requests".to_string()),
    };
    assert_eq!(error.to_string(), "rate_limited: Too many requests");
}

#[test]
fn test_error_response_display_without_details() {
    let error = errors::ErrorResponse {
        error: "not_found".to_string(),
        details: None,
    };
    assert_eq!(error.to_string(), "not_found");
}

#[test]
fn test_policy_rejects_tcb_status() {
    let mut verification = policy_verification_result(0x11);
    verification.tcb_status = Some("OutOfDate".to_owned());

    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(result, Err(ServiceError::TcbStatusRejected(_))));
}

#[test]
fn test_policy_rejects_collateral_below_the_evaluation_floor() {
    let mut verification = policy_verification_result(0x44);
    verification.tcb_status = Some("UpToDate".to_owned());
    verification.tcb_evaluation_data_number =
        Some(calimero_tee_attestation::DEFAULT_MIN_TCB_EVALUATION_DATA_NUMBER - 1);
    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(result, Err(ServiceError::TcbStatusRejected(_))));
}

#[test]
fn test_policy_rejects_revoked_even_when_the_allowlist_names_it() {
    let mut verification = policy_verification_result(0x55);
    verification.tcb_status = Some("Revoked".to_owned());
    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned(), "revoked".to_owned()],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(result, Err(ServiceError::TcbStatusRejected(_))));
}

#[test]
fn test_policy_rejects_untrusted_mrtd() {
    let mut verification = policy_verification_result(0x22);
    verification.tcb_status = Some("UpToDate".to_owned());

    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![PolicyEntry {
                allowed_firmware: vec![(
                    HexMeasurement::parse(&"1".repeat(96)).unwrap(),
                    HexMeasurement::parse(&"0".repeat(96)).unwrap(),
                )],
                ..PolicyEntry::new(Role::Node)
            }],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(
        result,
        Err(ServiceError::MeasurementPolicyRejected(_))
    ));
}

#[test]
fn test_policy_accepts_allowlisted_measurements() {
    let mut verification = policy_verification_result(0x33);
    verification.tcb_status = Some("UpToDate".to_owned());
    let zero_48b = HexMeasurement::parse(&"0".repeat(96)).unwrap();

    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![entry_of(Role::Node, &zero_48b, &zero_48b)],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(result, Ok(Role::Node)));
}

#[test]
fn test_key_path_for_peer_includes_namespace_profile_and_peer_id() {
    let config = Config {
        key_namespace_prefix: "merod/storage".to_string(),
        kms_profile: "locked-read-only".to_string(),
        ..Config::default()
    };
    let path = get_key::key_path_for_peer(&config, Role::Node, "12D3KooWTestPeer");
    assert_eq!(path, "merod/storage/locked-read-only/12D3KooWTestPeer");
}

/// An entry for `role` whose MRTD..RTMR2 allow `base` and whose RTMR3 allows
/// `rtmr3`: two images built from one template differ only in RTMR3 (the role
/// string) and RTMR2 (the role on the kernel command line).
fn entry_of(role: Role, base: &HexMeasurement, rtmr3: &HexMeasurement) -> PolicyEntry {
    PolicyEntry {
        role,
        allowed_firmware: vec![(base.clone(), base.clone())],
        allowed_rtmr1: vec![base.clone()],
        allowed_rtmr2: vec![base.clone()],
        allowed_rtmr3: vec![rtmr3.clone()],
    }
}

/// A node policy entry and an agent one, as a KMS serving both is built. The
/// zeroed fixture quote matches the entry whose registers are all zero.
fn node_and_agent_config(node_rtmr3: &str, agent_rtmr3: &str) -> Config {
    let zero_48b = HexMeasurement::parse(&"0".repeat(96)).unwrap();
    Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![
                entry_of(
                    Role::Node,
                    &zero_48b,
                    &HexMeasurement::parse(node_rtmr3).unwrap(),
                ),
                entry_of(
                    Role::Agent,
                    &zero_48b,
                    &HexMeasurement::parse(agent_rtmr3).unwrap(),
                ),
            ],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    }
}

#[test]
fn a_node_quote_is_released_the_node_key_path() {
    let mut verification = policy_verification_result(0x41);
    verification.tcb_status = Some("UpToDate".to_owned());
    let config = node_and_agent_config(&"0".repeat(96), &"a".repeat(96));

    let role = get_key::enforce_attestation_policy(&config, &verification)
        .expect("the node entry matches");
    assert_eq!(role, Role::Node);
    assert_eq!(
        get_key::key_path_for_peer(&config, role, "12D3KooWTestPeer"),
        "merod/storage/locked-read-only/12D3KooWTestPeer"
    );
}

#[test]
fn an_agent_quote_is_released_the_agent_key_path() {
    let mut verification = policy_verification_result(0x42);
    verification.tcb_status = Some("UpToDate".to_owned());
    let config = node_and_agent_config(&"a".repeat(96), &"0".repeat(96));

    let role = get_key::enforce_attestation_policy(&config, &verification)
        .expect("the agent entry matches");
    assert_eq!(role, Role::Agent);
    assert_eq!(
        get_key::key_path_for_peer(&config, role, "12D3KooWTestPeer"),
        "mero-agent/storage/locked-read-only/12D3KooWTestPeer"
    );
}

/// Before roles, each register was checked against its own pooled list, so a
/// node's MRTD..RTMR2 with an agent's RTMR3 would pass. No released image
/// produces that quote; it must match no entry.
#[test]
fn a_quote_mixing_node_and_agent_registers_is_rejected() {
    let zero_48b = HexMeasurement::parse(&"0".repeat(96)).unwrap();
    let other = HexMeasurement::parse(&"b".repeat(96)).unwrap();
    let mut verification = policy_verification_result(0x43);
    verification.tcb_status = Some("UpToDate".to_owned());
    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![
                // Node: the quote's MRTD..RTMR2, another RTMR3.
                entry_of(Role::Node, &zero_48b, &other),
                // Agent: the quote's RTMR3, another MRTD..RTMR2.
                entry_of(Role::Agent, &other, &zero_48b),
            ],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    let Err(ServiceError::MeasurementPolicyRejected(message)) = result else {
        panic!("a mixed quote must be rejected, got {result:?}");
    };
    // The node entry matched four registers, the agent one only RTMR3.
    assert!(message.contains("RTMR3"), "{message}");
    assert!(message.contains("closest policy entry: node"), "{message}");
}

/// A node entry listing two firmware pairs and the zeroed fixture quote's RTMR1-3.
fn two_firmware_config(pairs: [(&str, &str); 2]) -> Config {
    let zero_48b = HexMeasurement::parse(&"0".repeat(96)).unwrap();
    let parse = |c: &str| HexMeasurement::parse(&c.repeat(96)).unwrap();
    Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![PolicyEntry {
                allowed_firmware: pairs.map(|(m, r)| (parse(m), parse(r))).to_vec(),
                ..entry_of(Role::Node, &zero_48b, &zero_48b)
            }],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    }
}

fn quote_on_firmware(mrtd: &str, rtmr0: &str) -> calimero_tee_attestation::VerificationResult {
    let mut verification = policy_verification_result(0x46);
    verification.tcb_status = Some("UpToDate".to_owned());
    verification.quote.body.mrtd = mrtd.repeat(96);
    verification.quote.body.rtmr0 = rtmr0.repeat(96);
    verification
}

#[test]
fn a_quote_on_any_listed_firmware_pair_is_released_a_key() {
    let config = two_firmware_config([("1", "2"), ("3", "4")]);
    for (mrtd, rtmr0) in [("1", "2"), ("3", "4")] {
        let verification = quote_on_firmware(mrtd, rtmr0);
        assert!(matches!(
            get_key::enforce_attestation_policy(&config, &verification),
            Ok(Role::Node)
        ));
    }
}

/// MRTD and RTMR0 each appear in a listed pair, but never together: no
/// firmware produces that quote, so it must not be released a key.
#[test]
fn a_quote_mixing_the_mrtd_and_rtmr0_of_two_listed_pairs_is_refused() {
    let config = two_firmware_config([("1", "2"), ("3", "4")]);
    for (mrtd, rtmr0) in [("1", "4"), ("3", "2")] {
        let verification = quote_on_firmware(mrtd, rtmr0);
        let result = get_key::enforce_attestation_policy(&config, &verification);
        let Err(ServiceError::MeasurementPolicyRejected(message)) = result else {
            panic!("a mixed pair must be rejected, got {result:?}");
        };
        assert!(
            message.contains(&format!("MRTD {}", mrtd.repeat(12))),
            "{message}"
        );
        assert!(
            message.contains(&format!("RTMR0 {}", rtmr0.repeat(12))),
            "{message}"
        );
        assert!(message.contains("matched as a pair"), "{message}");
    }
}

#[test]
fn a_listed_pair_with_an_unlisted_rtmr1_is_refused() {
    let config = two_firmware_config([("1", "2"), ("3", "4")]);
    let mut verification = quote_on_firmware("1", "2");
    verification.quote.body.rtmr1 = "9".repeat(96);
    let result = get_key::enforce_attestation_policy(&config, &verification);
    let Err(ServiceError::MeasurementPolicyRejected(message)) = result else {
        panic!("an unlisted RTMR1 must be rejected, got {result:?}");
    };
    assert!(message.contains("RTMR1"), "{message}");
}

#[test]
fn a_policy_with_no_entries_rejects_every_quote() {
    let mut verification = policy_verification_result(0x44);
    verification.tcb_status = Some("UpToDate".to_owned());
    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: Vec::new(),
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    let result = get_key::enforce_attestation_policy(&config, &verification);
    assert!(matches!(
        result,
        Err(ServiceError::MeasurementPolicyRejected(_))
    ));
}

#[test]
fn test_signature_payload_is_deterministic() {
    let challenge_id = "abc123abc123abc123abc123abc12345";
    let nonce = [0x5a; 32];
    let quote = b"quote-bytes";
    let peer_id = "12D3KooWAbcdefghijklmnopqrstuvwxyz";

    let payload1 =
        get_key::build_signature_payload(challenge_id, &nonce, quote, peer_id, None).unwrap();
    let payload2 =
        get_key::build_signature_payload(challenge_id, &nonce, quote, peer_id, None).unwrap();
    assert_eq!(payload1, payload2);
}

/// A merod that predates sealing signs the legacy payload. A proxy that adds a
/// `sealToB64` of its own to such a request, hoping to have the key sealed to
/// itself, changes the payload the signature must cover and is refused.
#[test]
fn a_seal_key_added_to_a_request_the_node_did_not_sign_is_refused() {
    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    let peer_public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(keypair.public().encode_protobuf());
    let challenge_id = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d6";
    let challenge_nonce = [0x7c; 32];
    let quote_bytes = b"quote-bytes-for-seal";
    let signed_seal = [0x10; 32];
    let payload = get_key::build_signature_payload(
        challenge_id,
        &challenge_nonce,
        quote_bytes,
        &peer_id,
        Some(&signed_seal),
    )
    .unwrap();
    let signature_b64 =
        base64::engine::general_purpose::STANDARD.encode(keypair.sign(&payload).unwrap());

    let verify = |seal_to: Option<&[u8; 32]>| {
        get_key::verify_peer_signature(
            &peer_id,
            &peer_public_key_b64,
            &signature_b64,
            challenge_id,
            &challenge_nonce,
            quote_bytes,
            seal_to,
        )
    };
    assert!(verify(Some(&signed_seal)).is_ok());
    assert!(matches!(
        verify(Some(&[0x20; 32])),
        Err(ServiceError::InvalidSignature(_))
    ));
    assert!(matches!(
        verify(None),
        Err(ServiceError::InvalidSignature(_))
    ));
}

#[test]
fn test_decode_fixed_b64_32_rejects_invalid_length() {
    let bad = base64::engine::general_purpose::STANDARD.encode([0u8; 31]);
    let err = attest::decode_fixed_b64_32("nonceB64", &bad).unwrap_err();
    assert!(matches!(err, ServiceError::InvalidAttestationRequest(_)));
}

#[test]
fn test_validate_peer_id_shape_rejects_non_base58() {
    let err = challenge::validate_peer_id_shape("not-valid-peer-id-0OIl").unwrap_err();
    assert!(matches!(err, ServiceError::InvalidPeerId(_)));
}

#[test]
fn test_validate_peer_id_shape_accepts_valid_base58_peer_id() {
    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    assert!(challenge::validate_peer_id_shape(&peer_id).is_ok());
}

#[test]
fn test_validate_peer_id_shape_rejects_empty() {
    let err = challenge::validate_peer_id_shape("").unwrap_err();
    assert!(matches!(err, ServiceError::InvalidPeerId(_)));
}

#[test]
fn test_validate_peer_id_shape_rejects_surrounding_whitespace() {
    // The raw value is logged before any authentication; a newline in it would
    // forge a log line.
    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    for padded in [
        format!("{peer_id}\n"),
        format!(" {peer_id}"),
        format!("{peer_id}\r\n"),
    ] {
        let err = challenge::validate_peer_id_shape(&padded).unwrap_err();
        assert!(matches!(err, ServiceError::InvalidPeerId(_)));
    }
}

#[test]
fn test_get_key_response_debug_redacts_the_key() {
    let response = get_key::GetKeyResponse {
        key: Some("00112233445566778899aabbccddeeff".to_owned()),
        sealed_key_b64: Some("c2VhbGVk".to_owned()),
        seal_nonce_b64: None,
    };
    let printed = format!("{response:?}");
    assert!(
        !printed.contains("00112233445566778899aabbccddeeff"),
        "{printed}"
    );
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(
        printed.contains("c2VhbGVk"),
        "ciphertext is not secret: {printed}"
    );
}

#[test]
fn test_resolve_attestation_binding_defaults_to_domain_separator() {
    let binding = attest::resolve_attestation_binding(None).unwrap();
    assert_eq!(binding.len(), 32);
    assert_ne!(binding, [0u8; 32]);

    let binding2 = attest::resolve_attestation_binding(None).unwrap();
    assert_eq!(binding, binding2);
}

#[test]
fn test_build_attestation_report_data_layout() {
    let nonce = [0x11; 32];
    let binding = [0x22; 32];
    let report_data = attest::build_attestation_report_data(&nonce, &binding);
    assert_eq!(&report_data[..32], &nonce);
    assert_eq!(&report_data[32..], &binding);
}

#[test]
fn test_verify_peer_signature_accepts_matching_peer_identity() {
    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    let peer_public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(keypair.public().encode_protobuf());
    let challenge_id = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";
    let challenge_nonce = [0x7b; 32];
    let quote_bytes = b"quote-bytes-for-signature";
    let payload = get_key::build_signature_payload(
        challenge_id,
        &challenge_nonce,
        quote_bytes,
        &peer_id,
        None,
    )
    .unwrap();
    let signature = keypair.sign(&payload).unwrap();
    let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);

    let result = get_key::verify_peer_signature(
        &peer_id,
        &peer_public_key_b64,
        &signature_b64,
        challenge_id,
        &challenge_nonce,
        quote_bytes,
        None,
    );
    assert!(result.is_ok());
}

#[test]
fn test_verify_peer_signature_rejects_spoofed_peer_id() {
    let attacker = Keypair::generate_ed25519();
    let victim = Keypair::generate_ed25519();
    let claimed_peer_id = victim.public().to_peer_id().to_base58();
    let attacker_public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(attacker.public().encode_protobuf());

    let challenge_id = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d5";
    let challenge_nonce = [0x42; 32];
    let quote_bytes = b"quote-bytes-for-spoof";
    let payload = get_key::build_signature_payload(
        challenge_id,
        &challenge_nonce,
        quote_bytes,
        &claimed_peer_id,
        None,
    )
    .unwrap();
    let attacker_signature_b64 =
        base64::engine::general_purpose::STANDARD.encode(attacker.sign(&payload).unwrap());

    let result = get_key::verify_peer_signature(
        &claimed_peer_id,
        &attacker_public_key_b64,
        &attacker_signature_b64,
        challenge_id,
        &challenge_nonce,
        quote_bytes,
        None,
    );
    assert!(matches!(result, Err(ServiceError::PeerIdentityMismatch)));
}

#[tokio::test]
async fn test_health_endpoint_response() {
    let app = create_router(Config::default(), replica(7));
    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .method("GET")
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("request should succeed");

    assert_eq!(response.status(), StatusCode::OK);
    let payload = read_json_body(response).await;
    assert_eq!(payload["status"], "alive");
    assert_eq!(payload["service"], "mero-kms");
    assert_eq!(payload["clusterRootReady"], true);
}

/// A locked replica has no console: `/health` is where an operator reads why
/// it has not joined, and the error goes once the replica holds the root.
#[tokio::test]
async fn health_reports_the_last_join_error_until_the_replica_holds_the_root() {
    let health = |backend: Arc<TdxBackend>| async move {
        let response = create_router(Config::default(), backend)
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .method("GET")
                    .body(Body::empty())
                    .expect("request should build"),
            )
            .await
            .expect("request should succeed");
        read_json_body(response).await
    };

    let joining = Arc::new(test_tdx_backend(None));
    joining.record_join_error("http://10.0.0.2:8080: peer TCB status 'revoked'".to_owned());
    let payload = health(Arc::clone(&joining)).await;
    assert_eq!(payload["clusterRootReady"], false);
    assert_eq!(
        payload["lastJoinError"],
        "http://10.0.0.2:8080: peer TCB status 'revoked'"
    );

    let joined = replica(7);
    joined.record_join_error("an earlier failure".to_owned());
    let payload = health(joined).await;
    assert_eq!(payload["clusterRootReady"], true);
    assert!(payload.get("lastJoinError").is_none(), "{payload}");
}

#[tokio::test]
async fn test_attest_endpoint_rejects_invalid_nonce_length() {
    let app = create_router(Config::default(), replica(7));
    let bad_nonce_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 31]);
    let body = serde_json::json!({
        "nonceB64": bad_nonce_b64
    });

    let response = app
        .oneshot(post_json_request("/attest", &body))
        .await
        .expect("request should succeed");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload = read_json_body(response).await;
    assert_eq!(payload["error"], "invalid_attestation_request");
}

/// The event log is opt-in, and a TD without one says so instead of returning a
/// quote with nothing beside it.
#[cfg(feature = "mock-attestation")]
#[tokio::test]
async fn the_attest_event_log_is_opt_in() {
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let app = create_router(Config::default(), replica(7));
    let response = app
        .oneshot(post_json_request(
            "/attest",
            &serde_json::json!({ "nonceB64": nonce_b64 }),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    let payload = read_json_body(response).await;
    assert!(payload.get("eventLogB64").is_none(), "{payload}");

    let app = create_router(Config::default(), replica(7));
    let response = app
        .oneshot(post_json_request(
            "/attest",
            &serde_json::json!({ "nonceB64": nonce_b64, "eventLog": true }),
        ))
        .await
        .expect("request should succeed");
    let payload = read_json_body(response).await;
    assert_eq!(payload["error"], "attestation_verification_failed");
}

/// Whatever binding a caller names, `/attest` never signs it verbatim, with or
/// without a transport key: every other quote this TD signs carries a hash a
/// caller can compute, so a verbatim binding would let a caller pick one.
#[cfg(feature = "mock-attestation")]
#[tokio::test]
async fn attest_never_signs_the_callers_binding_verbatim() {
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let binding = [0x5a; 32];
    for transport_key in [false, true] {
        let response = create_router(Config::default(), replica(7))
            .oneshot(post_json_request(
                "/attest",
                &serde_json::json!({
                    "nonceB64": nonce_b64,
                    "bindingB64": base64::engine::general_purpose::STANDARD.encode(binding),
                    "transportKey": transport_key,
                }),
            ))
            .await
            .expect("request should succeed");
        assert_eq!(response.status(), StatusCode::OK);
        let payload = read_json_body(response).await;
        let report_data = hex::decode(payload["reportDataHex"].as_str().unwrap()).unwrap();
        assert_eq!(&report_data[..32], &[7u8; 32]);
        assert_ne!(
            &report_data[32..],
            &binding,
            "transportKey: {transport_key}"
        );
    }
}

#[tokio::test]
async fn test_policy_not_ready_error_maps_to_service_unavailable() {
    let response =
        ServiceError::PolicyNotReady("replica has not joined".to_string()).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let payload = read_json_body(response).await;
    assert_eq!(payload["error"], "policy_not_ready");
}

#[tokio::test]
async fn a_request_that_fails_verification_does_not_spend_its_challenge() {
    let app = create_router(Config::default(), replica(7));
    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    let challenge_body = serde_json::json!({
        "peerId": peer_id
    });

    let challenge_response = app
        .clone()
        .oneshot(post_json_request("/challenge", &challenge_body))
        .await
        .expect("request should succeed");
    assert_eq!(challenge_response.status(), StatusCode::OK);
    let challenge_payload = read_json_body(challenge_response).await;

    let challenge_id = challenge_payload["challengeId"]
        .as_str()
        .expect("challengeId should be a string");
    let quote_b64 = base64::engine::general_purpose::STANDARD.encode(b"dummy-quote");
    let bad_public_key_b64 = base64::engine::general_purpose::STANDARD.encode(b"not-protobuf");
    let bad_signature_b64 = base64::engine::general_purpose::STANDARD.encode(b"bad-signature");

    let request_body = serde_json::json!({
        "challengeId": challenge_id,
        "quoteB64": quote_b64,
        "peerId": peer_id,
        "peerPublicKeyB64": bad_public_key_b64,
        "signatureB64": bad_signature_b64,
        "sealToB64": base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
    });

    let first = app
        .clone()
        .oneshot(post_json_request("/get-key", &request_body))
        .await
        .expect("request should succeed");

    assert_eq!(first.status(), StatusCode::BAD_REQUEST);
    let first_payload = read_json_body(first).await;
    assert_eq!(first_payload["error"], "invalid_peer_public_key");

    let second = app
        .oneshot(post_json_request("/get-key", &request_body))
        .await
        .expect("request should succeed");

    // Refused on the same check again, not as a spent challenge: a request that
    // fails verification takes no place in the spent-challenge cache.
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    let second_payload = read_json_body(second).await;
    assert_eq!(second_payload["error"], "invalid_peer_public_key");
}

/// Sealed release is the default: a request that does not name a key to seal
/// to (a merod older than 0.11.0-rc.47) is refused, because the key would cross
/// the wire readable by whatever terminates TLS in front of this service.
#[tokio::test]
async fn an_unsealed_key_request_is_refused_by_default() {
    let config = Config::default();
    assert!(config.require_sealed_key_release);
    let app = create_router(config, replica(7));
    let request_body = serde_json::json!({
        "challengeId": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d7",
        "quoteB64": base64::engine::general_purpose::STANDARD.encode(b"quote"),
        "peerId": Keypair::generate_ed25519().public().to_peer_id().to_base58(),
        "peerPublicKeyB64": "",
        "signatureB64": ""
    });

    let response = app
        .oneshot(post_json_request("/get-key", &request_body))
        .await
        .expect("request should succeed");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let payload = read_json_body(response).await;
    assert_eq!(payload["error"], "invalid_attestation_request");
    assert!(
        payload["details"]
            .as_str()
            .unwrap_or_default()
            .contains("sealed only"),
        "{payload}"
    );
}

/// Ask `app` for a challenge for `peer_id` and return its token.
async fn issue_challenge(app: &Router, peer_id: &str) -> String {
    let response = app
        .clone()
        .oneshot(post_json_request(
            "/challenge",
            &serde_json::json!({ "peerId": peer_id }),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::OK);
    read_json_body(response).await["challengeId"]
        .as_str()
        .expect("challengeId should be a string")
        .to_owned()
}

/// A `/get-key` request that passes every check before the challenge and fails
/// the first one after it (the peer public key), so its error tells whether
/// the challenge was accepted.
async fn get_key_error(app: &Router, challenge_id: &str, peer_id: &str) -> String {
    let body = serde_json::json!({
        "challengeId": challenge_id,
        "quoteB64": base64::engine::general_purpose::STANDARD.encode(b"dummy-quote"),
        "peerId": peer_id,
        "peerPublicKeyB64": base64::engine::general_purpose::STANDARD.encode(b"not-protobuf"),
        "signatureB64": base64::engine::general_purpose::STANDARD.encode(b"bad-signature"),
        "sealToB64": base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
    });
    let response = app
        .clone()
        .oneshot(post_json_request("/get-key", &body))
        .await
        .expect("request should succeed");
    read_json_body(response).await["error"]
        .as_str()
        .expect("error should be a string")
        .to_owned()
}

/// Replicas share no storage: a challenge one replica issued must pass on any
/// other replica of the same cluster. (Another cluster, holding another root,
/// refuses its tag; `stateless_challenge`'s tests cover that binding.)
#[tokio::test]
async fn a_challenge_from_one_replica_is_accepted_by_another_of_the_same_cluster() {
    let peer_id = Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_base58();
    let replica_a = create_router(Config::default(), replica(7));
    let replica_b = create_router(Config::default(), replica(7));

    let challenge_id = issue_challenge(&replica_a, &peer_id).await;
    assert_eq!(challenge_id.len(), crate::stateless_challenge::ID_HEX_LEN);
    assert_eq!(
        get_key_error(&replica_b, &challenge_id, &peer_id).await,
        "invalid_peer_public_key"
    );
    assert_eq!(
        get_key_error(
            &create_router(Config::default(), replica(8)),
            &challenge_id,
            &peer_id
        )
        .await,
        "invalid_challenge",
        "another cluster"
    );
}

/// A well-formed, in-window ID this cluster did not issue is refused before
/// any other check, so made-up IDs cost a MAC and take no cache place.
#[tokio::test]
async fn a_made_up_challenge_is_refused_first() {
    let peer_id = Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_base58();
    let app = create_router(Config::default(), replica(7));
    let mut made_up = issue_challenge(&app, &peer_id).await;
    // Keep the random part and the expiry; replace the tag.
    made_up.replace_range(
        48..,
        &"0".repeat(crate::stateless_challenge::ID_HEX_LEN - 48),
    );
    assert_eq!(
        get_key_error(&app, &made_up, &peer_id).await,
        "invalid_challenge"
    );
}

/// The whole release, over a mock quote: a challenge releases a key once, and
/// only a request that verified spends it. The cache holds one entry, so a
/// failed request that spent its challenge would leave no room for the good one.
#[cfg(feature = "mock-attestation")]
#[tokio::test]
async fn a_challenge_releases_a_key_once_and_only_a_verified_request_spends_it() {
    use curve25519_dalek::montgomery::MontgomeryPoint;

    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id().to_base58();
    let config = Config {
        accept_mock_attestation: true,
        max_consumed_challenges: 1,
        ..Config::default()
    };
    let app = create_router(config, replica(7));

    let challenge = app
        .clone()
        .oneshot(post_json_request(
            "/challenge",
            &serde_json::json!({ "peerId": peer_id }),
        ))
        .await
        .expect("request should succeed");
    let challenge = read_json_body(challenge).await;
    let challenge_id = challenge["challengeId"]
        .as_str()
        .expect("challengeId")
        .to_owned();
    let nonce: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(challenge["nonceB64"].as_str().expect("nonceB64"))
        .expect("base64 nonce")
        .try_into()
        .expect("32-byte nonce");

    let seal_to = MontgomeryPoint::mul_base_clamped([0x33; 32]).0;
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&nonce);
    report_data[32..].copy_from_slice(&crate::sealed::request_binding(&seal_to, &peer_id));
    let quote = calimero_tee_attestation::generate_mock_attestation(report_data).quote_bytes;
    let payload =
        get_key::build_signature_payload(&challenge_id, &nonce, &quote, &peer_id, Some(&seal_to))
            .expect("payload");
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let request = |signature: Vec<u8>| {
        serde_json::json!({
            "challengeId": challenge_id,
            "quoteB64": b64(&quote),
            "peerId": peer_id,
            "peerPublicKeyB64": b64(&keypair.public().encode_protobuf()),
            "signatureB64": b64(&signature),
            "sealToB64": b64(&seal_to),
        })
    };
    let get_key = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            app.oneshot(post_json_request("/get-key", &body))
                .await
                .expect("request should succeed")
        }
    };

    let refused = get_key(request(vec![0; 64])).await;
    assert_eq!(read_json_body(refused).await["error"], "invalid_signature");

    let signature = keypair.sign(&payload).expect("sign");
    let released = get_key(request(signature.clone())).await;
    assert_eq!(released.status(), StatusCode::OK);
    assert!(read_json_body(released).await["sealedKeyB64"].is_string());

    let replayed = get_key(request(signature)).await;
    assert_eq!(read_json_body(replayed).await["error"], "invalid_challenge");
}

#[tokio::test]
async fn an_expired_challenge_is_refused() {
    let peer_id = Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_base58();
    let app = create_router(Config::default(), replica(7));
    let mut challenge_id = issue_challenge(&app, &peer_id).await;
    // Set the expiry (bytes 16..24) to the epoch.
    challenge_id.replace_range(32..48, &"0".repeat(16));
    assert_eq!(
        get_key_error(&app, &challenge_id, &peer_id).await,
        "invalid_challenge"
    );
}

#[tokio::test]
async fn a_tampered_challenge_is_refused() {
    let peer_id = Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_base58();
    let app = create_router(Config::default(), replica(7));
    let mut challenge_id = issue_challenge(&app, &peer_id).await;
    // Push the expiry (bytes 16..24) far past anything this KMS issues.
    challenge_id.replace_range(32..34, "ff");
    assert_eq!(
        get_key_error(&app, &challenge_id, &peer_id).await,
        "invalid_challenge"
    );
}

#[tokio::test]
async fn a_malformed_challenge_id_is_refused() {
    let peer_id = Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_base58();
    let app = create_router(Config::default(), replica(7));
    assert_eq!(
        get_key_error(&app, &"a".repeat(32), &peer_id).await,
        "invalid_challenge"
    );
}

/// The challenge key comes from the root, so a replica that has not joined its
/// cluster yet can neither issue nor check one.
#[tokio::test]
async fn a_replica_without_a_root_issues_no_challenge() {
    let app = create_router(Config::default(), Arc::new(test_tdx_backend(None)));
    let response = app
        .oneshot(post_json_request(
            "/challenge",
            &serde_json::json!({
                "peerId": Keypair::generate_ed25519().public().to_peer_id().to_base58()
            }),
        ))
        .await
        .expect("request should succeed");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(read_json_body(response).await["error"], "policy_not_ready");
}

/// The production KMS (`locked-read-only`) must refuse a node running a debug
/// image. GCP never sets TDATTRIBUTES.DEBUG on a TD, so the KMS cannot tell a
/// debug image from the TD attribute on `/get-key` (it checks that bit only on
/// itself and its peers); it tells them apart by measurement alone. The KMS
/// image bakes `.profiles["locked-read-only"]` of the node release's
/// published-mrtds.json as its single node entry
/// (scripts/release/kms/extract-node-allowlist.sh, kms.env.j2), and a quote
/// must match all five registers of one entry. A `debug` or `debug-read-only`
/// node shares MRTD and RTMR0 with it and differs in RTMR1..3.
///
/// Built from a real signed release file (mero-tee-v2.3.169), so if a release
/// ever published a locked allowlist that admits a debug image's registers,
/// the same construction here would accept it.
#[test]
fn the_locked_kms_refuses_debug_image_measurements() {
    const PUBLISHED: &str = include_str!("../../tests/fixtures/published-mrtds-2.3.169.json");
    let published: serde_json::Value = serde_json::from_str(PUBLISHED).expect("fixture parses");
    let profile = |name: &str| &published["profiles"][name];
    let list = |name: &str, register: &str| -> Vec<String> {
        profile(name)[format!("allowed_{register}")]
            .as_array()
            .unwrap_or_else(|| panic!("{name} has allowed_{register}"))
            .iter()
            .map(|v| v.as_str().expect("hex string").to_owned())
            .collect()
    };
    let registers = ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"];
    let parse = |values: Vec<String>| -> Vec<HexMeasurement> {
        values
            .iter()
            .map(|v| HexMeasurement::parse(v).expect("96 hex"))
            .collect()
    };

    // The policy a locked-read-only KMS image is built with.
    let locked = "locked-read-only";
    let config = Config {
        attestation_policy: AttestationPolicy {
            enforce_measurement_policy: true,
            allowed_tcb_statuses: vec!["uptodate".to_owned()],
            entries: vec![PolicyEntry {
                allowed_firmware: parse(list(locked, "mrtd"))
                    .into_iter()
                    .zip(parse(list(locked, "rtmr0")))
                    .collect(),
                allowed_rtmr1: parse(list(locked, "rtmr1")),
                allowed_rtmr2: parse(list(locked, "rtmr2")),
                allowed_rtmr3: parse(list(locked, "rtmr3")),
                ..PolicyEntry::new(Role::Node)
            }],
            ..AttestationPolicy::default()
        },
        ..Config::default()
    };

    // A quote carrying `name`'s published registers (every combination of
    // them, when a profile lists more than one value per register).
    let quotes_of = |name: &str| {
        let mut quotes = vec![[
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ]];
        for (i, register) in registers.iter().enumerate() {
            quotes = quotes
                .into_iter()
                .flat_map(|q| {
                    list(name, register).into_iter().map(move |v| {
                        let mut q = q.clone();
                        q[i] = v;
                        q
                    })
                })
                .collect();
        }
        quotes
    };
    let verdict = |regs: &[String; 5]| {
        let mut verification = policy_verification_result(0x5a);
        verification.tcb_status = Some("UpToDate".to_owned());
        let body = &mut verification.quote.body;
        body.mrtd = regs[0].clone();
        body.rtmr0 = regs[1].clone();
        body.rtmr1 = regs[2].clone();
        body.rtmr2 = regs[3].clone();
        body.rtmr3 = regs[4].clone();
        get_key::enforce_attestation_policy(&config, &verification)
    };

    // Positive control: the locked image's own registers are released node keys.
    for regs in quotes_of(locked) {
        assert!(
            matches!(verdict(&regs), Ok(Role::Node)),
            "locked image refused"
        );
    }
    for debug in ["debug", "debug-read-only"] {
        let quotes = quotes_of(debug);
        assert!(
            !quotes.is_empty(),
            "{debug} profile missing from the fixture"
        );
        for regs in quotes {
            assert!(
                matches!(
                    verdict(&regs),
                    Err(ServiceError::MeasurementPolicyRejected(_))
                ),
                "the locked KMS accepted a {debug} image's measurements"
            );
        }
    }
}
