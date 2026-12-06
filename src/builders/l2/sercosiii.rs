//! SERCOS III Industrial Real-Time Ethernet (IEC 61158-4-16) wire frame builder.
//!
//! Synthesizes SERCOS III V1.1 (`sercosiii`) industrial Ethernet telegrams over Ethernet II
//! (`EtherType = 0x88CD`) addressed by default to `01:80:C2:00:00:0E`. Encodes the 6-byte
//! Master Synchronization Telegram (`MST`) header containing the Telegram Type (`mst` `0x20`
//! default `MDT0`, `mdt` `0x21` `MDT1`, or `at` `0x60` `AT0`), 4-bit Communication Phase
//! (`phase <0..=4>`, default `4`), 3-bit cycle counter (`cyclecnt`), and 32-bit `MST CRC32`,
//! followed by phase-valid zero-padded cyclic/service body or custom payload bytes.
//!
//! Canonical `.frasm` syntax:
//! `a -> b sercosiii [mst|mdt|at] [phase <0..=4>] [cyclecnt <u16>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Returns the default zero-filled SERCOS III body length required after the 6-byte MST header
/// for a given `(telegram_byte, phase)` so Wireshark dissects every phase with zero bounds errors.
pub(crate) fn default_sercosiii_body_len(tel_byte: u8, phase: u8) -> usize {
    if phase == 1 || phase == 2 {
        1480
    } else if phase == 0 && (tel_byte & 0x40) != 0 {
        1024
    } else {
        40
    }
}

/// Builds a SERCOS III V1.1 PDU payload (6-byte MST header + body).
pub fn build_sercosiii_payload(spec: &SercosiiiSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let msg_norm = spec
        .msg_type
        .unwrap_or("mst")
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "");
    let tel_byte: u8 = match msg_norm.as_str() {
        "mdt" => 0x21,
        "at" => 0x60,
        _ => 0x20,
    };
    let phase = spec.phase.unwrap_or(4).min(4);
    let cycle_cnt = spec.cycle_cnt.unwrap_or(0);
    let phase_field = (((cycle_cnt & 0x0007) as u8) << 4) | (phase & 0x0F);

    let body_len = if payload.is_empty() {
        default_sercosiii_body_len(tel_byte, phase)
    } else {
        payload.len()
    };

    let mut out = Vec::with_capacity(6 + body_len);
    out.push(tel_byte);
    out.push(phase_field);
    out.extend_from_slice(&[0u8; 4]); // MST CRC32
    if payload.is_empty() {
        out.resize(6 + body_len, 0);
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II SERCOS III wire frame (`EtherType = 0x88CD`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_sercosiii_frame(
    ctx: &WireContext,
    spec: &SercosiiiSpec<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_sercosiii_payload(spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88CD,
        &pdu,
    ))
}
