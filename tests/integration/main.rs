//! Unified library-only integration test binary for FrameAssembly.
//!
//! Consolidates syntax and semantic validation, Layer 2–4 and Layer 7/SNMP wire synthesis,
//! PCAP/PCAPNG reverse decompilation round-trips, and repository/grammar contracts into one
//! shared binary without subprocess CLI binary dependencies.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;
mod parser_and_semantics;
mod repo_contracts;
mod reverse_roundtrip;
mod v4_features;
mod wire_l2_l3_l4;
mod wire_l7_and_snmp;
