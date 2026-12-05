# Quote fixtures

Copied unchanged from `calimero-network/core` at `1.0.0-rc.42`
(`crates/tee-attestation/tests/fixtures/`), which took them from dcap-qvl's
own test samples (MIT, Phala Network):

- `tdx_quote`: a real production TDX quote (v4, TD 1.0 body, from a TD with
  `SEPT_VE_DISABLE` set and the debug bit clear).
- `tdx_quote_collateral.json`: the Intel PCS collateral served for it in June
  2025, valid at `1_751_000_000` (2025-06-27).
- `tdx_quote.json`: core's `Quote` JSON for that quote. Core's own tests pin
  its parser's output to this file byte for byte.

`src/quote_fixture_tests.rs` uses them to check that the quote reader core
1.0 ships (its own, replacing the AGPL `tdx-quote` and `configfs-tsm`
crates) gives the KMS the registers and attributes its policy compares.
When the core pin moves, copy the three files again from the new tag.
