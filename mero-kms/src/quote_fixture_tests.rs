//! A real TDX quote through the core pin's quote reader.
//!
//! The KMS never parses a quote itself: `calimero-tee-attestation` does, and
//! the KMS compares what it reports (`Quote::body`'s registers, `tdattributes`,
//! the report data) with its policy. Core 1.0 replaced the AGPL crates that
//! read quotes (`tdx-quote`) with its own reader, so these tests pin, on a real
//! production quote (`tests/fixtures`), that the reader the KMS links agrees
//! with the `Quote` JSON the KMS's policy code was written against: same
//! registers, same `tdattributes` byte order, same report data.

use calimero_tee_attestation::{
    quote_report_data, verify_evidence, AttestationError, Quote, QuoteCollateralV3,
};

use crate::backend::Measurements;
use crate::measurement::{is_debug_td, HexMeasurement};
use crate::policy::AttestationPolicy;

const QUOTE: &[u8] = include_bytes!("../tests/fixtures/tdx_quote");
const QUOTE_JSON: &[u8] = include_bytes!("../tests/fixtures/tdx_quote.json");
const COLLATERAL: &[u8] = include_bytes!("../tests/fixtures/tdx_quote_collateral.json");

/// Inside the fixture collateral's validity window (2025-06-27).
const ATTESTED_AT: u64 = 1_751_000_000;

fn collateral() -> QuoteCollateralV3 {
    serde_json::from_slice(COLLATERAL).expect("fixture collateral parses")
}

/// The quote as core's `Quote` JSON, the shape the KMS reads.
fn quote_json() -> Quote {
    serde_json::from_slice(QUOTE_JSON).expect("fixture Quote JSON parses")
}

fn binding() -> [u8; 32] {
    let report_data = quote_report_data(QUOTE).expect("the fixture quote parses");
    report_data[32..].try_into().expect("32 bytes")
}

#[test]
fn the_report_data_read_from_the_quote_is_the_one_its_json_names() {
    let report_data = quote_report_data(QUOTE).expect("the fixture quote parses");
    assert_eq!(hex::encode(report_data), quote_json().body.reportdata);
}

#[test]
fn a_real_quote_verifies_and_reports_the_registers_the_policy_compares() {
    let verdict = verify_evidence(QUOTE, Some(&collateral()), ATTESTED_AT, &binding())
        .expect("a genuine production quote verifies against its collateral");
    assert!(!verdict.is_mock);
    assert!(!verdict.tcb_status.is_empty());

    let read = Measurements {
        mrtd: verdict.mrtd.to_ascii_lowercase(),
        rtmr0: verdict.rtmr0.to_ascii_lowercase(),
        rtmr1: verdict.rtmr1.to_ascii_lowercase(),
        rtmr2: verdict.rtmr2.to_ascii_lowercase(),
        rtmr3: verdict.rtmr3.to_ascii_lowercase(),
    };
    assert_eq!(read, Measurements::of(&quote_json().body));
}

#[test]
fn the_policy_admits_the_quotes_registers_and_nothing_one_bit_off() {
    let body = quote_json().body;
    for (label, raw) in [
        ("MRTD", &body.mrtd),
        ("RTMR0", &body.rtmr0),
        ("RTMR1", &body.rtmr1),
        ("RTMR2", &body.rtmr2),
        ("RTMR3", &body.rtmr3),
    ] {
        let allowed = [HexMeasurement::parse(raw).expect("a 48-byte register")];
        assert_eq!(
            AttestationPolicy::check_measurement(&allowed, label, raw),
            Ok(())
        );

        let mut flipped = hex::decode(raw).expect("hex");
        flipped[0] ^= 1;
        assert!(
            AttestationPolicy::check_measurement(&allowed, label, &hex::encode(flipped)).is_err(),
            "{label} one bit off must not match"
        );
    }
}

#[test]
fn a_production_tds_attributes_do_not_read_as_debug() {
    // The KMS reads DEBUG as bit 0 of the first byte of the hex the reader
    // reports, so the reader must keep reporting the field in quote byte
    // order. This TD has SEPT_VE_DISABLE (bit 28) set and DEBUG clear.
    let body = quote_json().body;
    assert_eq!(body.tdattributes, "0000001000000000");
    assert!(!is_debug_td(&body.tdattributes));
}

#[test]
fn a_tampered_quote_does_not_verify() {
    let mut tampered = QUOTE.to_vec();
    // Inside the TD report body (header is 48 bytes): MRTD's first byte.
    let mrtd_offset = 48 + 16 + 48 + 48 + 8 + 8 + 8;
    tampered[mrtd_offset] ^= 1;
    assert!(matches!(
        verify_evidence(&tampered, Some(&collateral()), ATTESTED_AT, &binding()),
        Err(AttestationError::QuoteVerificationFailed(_))
    ));
}

#[test]
fn a_quote_binding_another_key_is_refused() {
    assert!(matches!(
        verify_evidence(QUOTE, Some(&collateral()), ATTESTED_AT, &[0x42; 32]),
        Err(AttestationError::ApplicationHashMismatch { .. })
    ));
}
