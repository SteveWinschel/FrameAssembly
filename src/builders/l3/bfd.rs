//! Bidirectional Forwarding Detection (BFD, RFC 5880 / RFC 5881 / S-BFD RFC 7880) Layer 3 wire builder.
//!
//! Serializes a [`BfdSpec`] into a 24-byte RFC 5880 BFD Version 1 Control or RFC 7880 Seamless
//! BFD packet carried over UDP destination port `3784` (single-hop, RFC 5881), `7784` (S-BFD,
//! RFC 7880), or custom multihop ports (`4784`, RFC 5883). Byte 0 packs `Vers` (`1`) and `Diag`;
//! byte 1 encodes 2-bit `State` and 6-bit BFD/S-BFD `flags`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b bfd [sbfd] [state <0..3>] [diag <0..31>] [mydisc <u32>] [yourdisc <u32>] [mintx <u32>] [minrx <u32>] [mult <u8>] [flags <u8>]`

use crate::ast::*;
use alloc::vec::Vec;

/// Builds an RFC 5880 BFD or RFC 7880 S-BFD packet payload over UDP port `3784` or `7784`.
pub fn build_bfd_payload(spec: &BfdSpec, payload: &[u8]) -> (Vec<u8>, u16) {
    let state = spec.state.unwrap_or(3) & 0x03; // 3 = Up
    let diag = spec.diag.unwrap_or(0) & 0x1F;
    let flags = spec.flags.unwrap_or(0) & 0x3F;
    let b0 = (1_u8 << 5) | diag; // Vers 1, Diag
    let b1 = (state << 6) | flags; // State + 6-bit flags

    let mut bfd = Vec::with_capacity(24 + payload.len());
    bfd.push(b0);
    bfd.push(b1);
    bfd.push(spec.mult.unwrap_or(3)); // Detect Mult
    bfd.push(24); // Length 24
    bfd.extend_from_slice(&spec.my_disc.unwrap_or(1).to_be_bytes());
    bfd.extend_from_slice(&spec.your_disc.unwrap_or(0).to_be_bytes());
    bfd.extend_from_slice(&spec.min_tx.unwrap_or(1_000_000).to_be_bytes());
    bfd.extend_from_slice(&spec.min_rx.unwrap_or(1_000_000).to_be_bytes());
    bfd.extend_from_slice(&0_u32.to_be_bytes()); // Required Min Echo RX
    bfd.extend_from_slice(payload);

    let dport = if spec.sbfd { 7784 } else { 3784 };
    (bfd, dport)
}
